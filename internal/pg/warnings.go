package pg

import (
	"context"
	"strconv"
	"strings"
)

// WarningHandler receives a WARNING the server sent while a statement ran (e.g. "no
// privileges were granted", SQLSTATE 01007), with the server's version (as
// server_version_num, 0 if unknown). A non-nil error fails the statement instead.
type WarningHandler func(serverVersion int, w *Error) error

type warningKey struct{}

// WithWarnings returns a context whose statements report server warnings to h.
func WithWarnings(ctx context.Context, h WarningHandler) context.Context {
	return context.WithValue(ctx, warningKey{}, h)
}

// Warnings returns the handler set by WithWarnings, or nil.
func Warnings(ctx context.Context) WarningHandler {
	h, _ := ctx.Value(warningKey{}).(WarningHandler)
	return h
}

// ReportWarnings passes ws to the context's handler, stopping at the first error.
func ReportWarnings(ctx context.Context, serverVersion int, ws []*Error) error {
	h := Warnings(ctx)
	if h == nil {
		return nil
	}
	for _, w := range ws {
		if err := h(serverVersion, w); err != nil {
			return err
		}
	}
	return nil
}

// ParseServerVersion turns a server_version parameter ("16.4", "17.2 (Debian …)",
// "18beta1") into the server_version_num form (160004), or 0.
func ParseServerVersion(s string) int {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] == '.' || (s[end] >= '0' && s[end] <= '9')) {
		end++
	}
	parts := strings.Split(s[:end], ".")
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 10 {
		return 0 // before PostgreSQL 10 the numbering was different; not supported
	}
	minor := 0
	if len(parts) > 1 {
		minor, _ = strconv.Atoi(parts[1])
	}
	return major*10000 + minor
}
