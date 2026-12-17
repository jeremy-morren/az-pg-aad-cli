package pg

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Live is a DB backed by real connections, one per database, opened on first use.
type Live struct {
	cfg   ConnConfig
	conns map[string]*liveConn
}

// liveConn is a connection and the notices the server sent while the last statement ran.
type liveConn struct {
	c       *pgx.Conn
	version int
	notices []*pgconn.Notice
}

// NewLive returns a DB that connects lazily using cfg.
func NewLive(cfg ConnConfig) *Live {
	return &Live{cfg: cfg, conns: map[string]*liveConn{}}
}

// ParseConfig builds the pgx config for database, including the TLS trust settings.
func (l *Live) ParseConfig(database string) (*pgx.ConnConfig, error) {
	cc, err := pgx.ParseConfig(l.cfg.ConnString(database))
	if err != nil {
		return nil, err
	}
	cc.User = l.cfg.User
	cc.Password = l.cfg.Password // fallbacks (allow/prefer) share the main config's credentials
	if l.cfg.RootPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(l.cfg.RootPEM)) {
			return nil, errors.New("sslrootcert: no certificates found in PEM data")
		}
		// pgx's verify-ca callback reads RootCAs from this same *tls.Config at handshake
		// time, so setting it here covers verify-ca, verify-full and require-as-verify-ca.
		if cc.TLSConfig != nil {
			cc.TLSConfig.RootCAs = pool
		}
		for _, fb := range cc.Fallbacks {
			if fb.TLSConfig != nil {
				fb.TLSConfig.RootCAs = pool
			}
		}
	}
	// No RootPEM: RootCAs stays nil, so Go uses the platform verifier (on Windows the
	// CryptoAPI chain engine Schannel uses, including AutoRoot). Never replace it with a
	// loaded pool: that would switch to Go's own verifier and lose AutoRoot.
	return cc, nil
}

// In returns a session for database, connecting if needed.
func (l *Live) In(ctx context.Context, database string) (Session, error) {
	if lc, ok := l.conns[database]; ok {
		return liveSession{lc}, nil
	}
	cc, err := l.ParseConfig(database)
	if err != nil {
		return nil, err
	}
	lc := &liveConn{}
	cc.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) { lc.notices = append(lc.notices, n) }
	c, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		if e := AsError(err); e != nil {
			return nil, fmt.Errorf("connect to database %q: %w", database, e)
		}
		var unknownCA x509.UnknownAuthorityError
		if errors.As(err, &unknownCA) || strings.Contains(err.Error(), "certificate signed by unknown authority") {
			hint := "the server's certificate isn't trusted by this machine's trust store: install the ca-certificates package (or the OS equivalent), or log in again with --sslrootcert <pem-file>"
			if l.cfg.RootPEM != "" {
				hint = "the server's certificate isn't signed by a CA in the --sslrootcert file given at login"
			}
			return nil, fmt.Errorf("connect to database %q: %w\nhint: %s", database, err, hint)
		}
		return nil, fmt.Errorf("connect to database %q: %w", database, err)
	}
	lc.c = c
	lc.version = ParseServerVersion(c.PgConn().ParameterStatus("server_version"))
	l.conns[database] = lc
	return liveSession{lc}, nil
}

// Close closes every open connection.
func (l *Live) Close() {
	for _, lc := range l.conns {
		_ = lc.c.Close(context.Background())
	}
}

type liveSession struct{ lc *liveConn }

func (s liveSession) ServerVersion() int { return s.lc.version }

func (s liveSession) Query(ctx context.Context, sql string, args ...any) (*Rows, error) {
	return query(ctx, s.lc.c, sql, args...)
}

func (s liveSession) Exec(ctx context.Context, sql string, args ...any) error {
	s.lc.notices = nil
	_, err := s.lc.c.Exec(ctx, sql, args...)
	return s.lc.check(ctx, err)
}

func (s liveSession) Tx(ctx context.Context, fn func(Executor) error) error {
	tx, err := s.lc.c.Begin(ctx)
	if err != nil {
		return normalize(err)
	}
	if err := fn(liveTx{tx, s.lc}); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return normalize(tx.Commit(ctx))
}

type liveTx struct {
	tx pgx.Tx
	lc *liveConn
}

func (t liveTx) Query(ctx context.Context, sql string, args ...any) (*Rows, error) {
	return query(ctx, t.tx, sql, args...)
}

func (t liveTx) Exec(ctx context.Context, sql string, args ...any) error {
	t.lc.notices = nil
	_, err := t.tx.Exec(ctx, sql, args...)
	return t.lc.check(ctx, err)
}

// check reports the WARNINGs the server sent while the statement ran (e.g. "no privileges
// were granted", when the current user isn't the owner or a member of the owner) to the
// context's handler (see WithWarnings), which may fail the statement.
func (lc *liveConn) check(ctx context.Context, err error) error {
	notices := lc.notices
	lc.notices = nil
	if err != nil {
		return normalize(err)
	}
	var ws []*Error
	for _, n := range notices {
		if n.SeverityUnlocalized == "WARNING" || (n.SeverityUnlocalized == "" && n.Severity == "WARNING") {
			ws = append(ws, &Error{Code: n.Code, Message: n.Message, Detail: n.Detail, Hint: n.Hint})
		}
	}
	return ReportWarnings(ctx, lc.version, ws)
}

type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// query reads the whole result set. pgx decodes each value to its Go type (text -> string,
// int4 -> int32, bool, text[] -> []any, NULL -> nil, ...), which is then JSON-encoded.
func query(ctx context.Context, q rowsQuerier, sql string, args ...any) (*Rows, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, normalize(err)
	}
	defer rows.Close()
	out := &Rows{Columns: []string{}, Rows: [][]json.RawMessage{}}
	for _, fd := range rows.FieldDescriptions() {
		out.Columns = append(out.Columns, fd.Name)
	}
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, normalize(err)
		}
		row := make([]json.RawMessage, len(vals))
		for i, v := range vals {
			b, err := json.Marshal(v)
			if err != nil {
				return nil, fmt.Errorf("encode column %s: %w", out.Columns[i], err)
			}
			row[i] = b
		}
		out.Rows = append(out.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return nil, normalize(err)
	}
	return out, nil
}
