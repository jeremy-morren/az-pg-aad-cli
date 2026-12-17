package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jeremy-morren/az-pg-aad-cli/internal/pg"
)

// applySpec is the desired state for 'apply'.
type applySpec struct {
	Principals []specPrincipal `json:"principals"`
	// Databases holds settings per database (its owner).
	Databases map[string]*specDatabase `json:"databases"`
}

type specDatabase struct {
	// Owner is made the owner of the database and everything in its non-system schemas,
	// as 'owner reassign' does.
	Owner string `json:"owner"`
}

type specPrincipal struct {
	principal
	// Roles the principal is a member of (e.g. pg_read_all_data).
	Roles []string `json:"roles"`
	// Databases maps a database name to the principal's access there.
	Databases map[string]*specDBAccess `json:"databases"`
}

// specDBAccess is a principal's access to one database: in JSON either an array of
// database privileges (CONNECT, CREATE, TEMPORARY or ALL) or an object that can also
// manage schema and default privileges.
type specDBAccess struct {
	Privileges []string `json:"privileges"`
	// Schemas maps a schema name, or "*" for every non-system schema, to USAGE, CREATE
	// or ALL. nil (not given): the principal's schema privileges aren't managed.
	Schemas map[string][]string `json:"schemas"`
	// DefaultPrivileges are the default privileges the principal gets on objects that
	// other roles create. nil (not given): not managed.
	DefaultPrivileges *[]specDefault `json:"defaultPrivileges"`
}

type specDefault struct {
	// On is tables, sequences or functions.
	On         string   `json:"on"`
	Privileges []string `json:"privileges"`
	// ForRoles are the roles whose new objects get the privileges.
	ForRoles []string `json:"forRoles"`
	// Schemas limits the default to these schemas; empty means every schema (including
	// ones created later).
	Schemas []string `json:"schemas"`
}

func (d *specDBAccess) UnmarshalJSON(b []byte) error {
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		*d = specDBAccess{}
		return json.Unmarshal(t, &d.Privileges)
	}
	type plain specDBAccess
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode((*plain)(d))
}

// applyChange is one line of the diff, and one statement.
type applyChange struct {
	// Op is + (create or grant), - (revoke or drop) or ~ (relabel, recreate, change an
	// owner, or a temporary membership).
	Op        string `json:"op"`
	Principal string `json:"principal"`
	// Database is set for statements that run in a database other than postgres.
	Database string `json:"database,omitempty"`
	What     string `json:"what"`
	SQL      string `json:"sql"`
	exec     func(ctx context.Context, ex pg.Executor) error
	// drop marks DROP ROLE of an unlisted principal (--prune drop), pruned every change
	// to an unlisted principal.
	drop, pruned bool
	// onDatabase is the database a GRANT/REVOKE … ON DATABASE is about (its owner's
	// membership is needed).
	onDatabase string
}

var (
	allDBPrivileges     = []string{"CONNECT", "CREATE", "TEMPORARY"}
	allSchemaPrivileges = []string{"USAGE", "CREATE"}
)

const applyLong = `Brings Microsoft Entra principals, their role memberships and their database, schema and
default privileges, and database owners, to the state described by --spec. Prints the
changes as a diff (op, principal, database, what, sql):
  +  create a principal, grant a membership or privilege
  -  revoke, or drop a principal (--prune)
  ~  relabel or recreate a principal whose object ID changed (--on-conflict), change an
     owner, or join a role for the duration of the transaction

--spec is JSON (inline, @file or @- for stdin):
  {"principals": [
    {"name": "my-app", "oid": "<object ID>", "type": "service",
     "admin": false, "mfa": false,
     "roles": ["pg_read_all_data"],
     "databases": {"appdb": ["CONNECT", "TEMPORARY"]}},
    {"name": "my-migrations", "oid": "<object ID>", "type": "service",
     "databases": {"appdb": {
       "privileges": ["CONNECT", "CREATE"],
       "schemas": {"*": ["USAGE", "CREATE"]},
       "defaultPrivileges": []}}},
    {"name": "my-api", "oid": "<object ID>", "type": "service",
     "databases": {"appdb": {
       "privileges": ["CONNECT"],
       "schemas": {"*": ["USAGE"]},
       "defaultPrivileges": [{"on": "tables", "privileges": ["SELECT", "INSERT", "UPDATE", "DELETE"],
                              "forRoles": ["my-migrations"]},
                             {"on": "sequences", "privileges": ["USAGE", "SELECT"],
                              "forRoles": ["my-migrations"]}]}}}
  ],
   "databases": {"appdb": {"owner": "my-migrations"}}}

principals: name, oid and type are required; the rest default to false/none.
  databases: an array is the database privileges (CONNECT, CREATE, TEMPORARY or ALL). The
    object form has "privileges" (the same), and optionally:
    schemas: schema name, or "*" for every non-system schema, to USAGE, CREATE or ALL.
      Named schemas must exist. Schemas the principal owns are skipped (owners have every
      privilege), and so are Azure-managed ones (pgbouncer, or owned by an azure* role
      other than azure_pg_admin) unless named: --prune leaves those alone too.
    defaultPrivileges: what the principal gets on objects that the forRoles create later
      (ALTER DEFAULT PRIVILEGES FOR ROLE …): "on" tables, sequences or functions,
      "privileges" (as for 'default-privileges grant'), "forRoles" (required), and
      "schemas" (optional: without it, in every schema, including ones created later).
    Leaving "schemas" or "defaultPrivileges" out leaves those privileges alone; an empty
    {} or [] means none (so --prune revokes them).
databases: "owner" makes that role the owner of the database and everything in its
  non-system schemas (as 'owner reassign'), before any privileges are granted there.
  Objects owned by azure* roles (Azure-managed) keep their owner: a database an azure*
  role owns (e.g. postgres) isn't transferred, which apply says, so the new owner gets
  the database privileges the spec lists for it there. A database that is transferred
  needs none: its explicit privileges are left alone.

The spec is normalized: privilege names are case-insensitive, TEMP means TEMPORARY, ALL
PRIVILEGES means ALL, ALL expands to every privilege of its kind, and duplicate privileges
and roles are removed. Object IDs are accepted in any .NET Guid format. Unknown fields are
an error. Only direct grants count: privileges a principal gets through PUBLIC or a role
membership aren't compared or revoked, and table privileges of listed principals aren't
managed (use default privileges for tables created later, or 'table grant').

Without --prune nothing is taken away: missing principals are created and missing
memberships and privileges granted (a batch grant for many principals in one run).
--prune revoke also revokes what the spec doesn't list:
  - from listed principals: memberships, database privileges in every database, and
    schema and default privileges where the spec manages them;
  - from Entra principals the spec doesn't list: memberships, database privileges, and,
    in each database the spec names, all their schema, table, sequence, routine and
    default privileges (including default privileges they defined for others).
--prune drop does the same, but drops the unlisted principals instead of revoking their
memberships. A drop still fails if they own objects (set the database's "owner", or see
'owner reassign') or hold privileges in databases the spec doesn't name (see 'role
revoke-all'); then nothing in that transaction is changed.
Pruning never touches the logged-in user, Entra admins (isAdmin), built-in principals
(names starting with ` + builtinPrefix + `), memberships in Azure-managed roles (azure_pg_admin and
other azure* roles, replication), or principals named by --exclude-prefix/--exclude-prefixes.
--managed-prefix/--managed-prefixes limit pruning of unlisted principals to names with
those prefixes (e.g. when several teams or tools share a server). It asks for confirmation
unless --yes.

` + docOnConflict + `

Transactions: principals, memberships and database privileges change in one transaction
in the postgres database. Schema and default privileges and owners live in each database,
so each database the spec needs to change gets its own transaction after that one, and
drops (--prune drop) happen at the end of the last. If one fails, the transactions before
it stay committed and the rest aren't run; fix the problem and run apply again (it only
does what's still missing). A spec without schemas, defaultPrivileges or owners, run
without --prune, is a single transaction.

Changing schema or default privileges on another role's objects, and changing owners,
needs membership of the owning roles.
` + docTempMembership + `

--dry-run runs every transaction and rolls it back, so the server checks object IDs, role,
database and schema names, and whether drops would succeed. A database whose changes need
principals that the run would create can't be checked (they don't exist yet); it says so.

Result: the diff, as an array of {op, principal, database (for statements that don't run
in postgres), what, sql}, in the order the statements run. Diagnostics go to stderr.`

func (a *App) applyCommand() *cobra.Command {
	var specArg, prune, onConflict string
	var dryRun, yes bool
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply a desired state for Entra principals, memberships, privileges and owners",
		Long:  applyLong,
		Example: `  azpgaad apply --spec @roles.json --dry-run
  azpgaad apply --spec @roles.json
  azpgaad apply --spec @roles.json --prune drop --managed-prefix app_ --yes`,
		Args: cobra.NoArgs,
	}
	cmd.Flags().StringVar(&specArg, "spec", "", "desired state as JSON, or @file / @- (see --help)")
	cmd.Flags().StringVar(&prune, "prune", "", "also remove what the spec doesn't list: revoke, or drop (unlisted principals are dropped)")
	cmd.Flags().StringVar(&onConflict, "on-conflict", "error", "when a listed role exists with another object ID or isn't an Entra role: error, skip, relabel or recreate")
	exclude := a.addList(cmd, "exclude-prefix", "exclude-prefixes", "name prefix", "principals with a matching name prefix are never pruned (e.g. ones managed elsewhere)", false)
	managed := a.addList(cmd, "managed-prefix", "managed-prefixes", "name prefix", "with --prune, only unlisted principals with a matching name prefix are pruned", false)
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "make the changes in transactions and roll back: the server checks everything, nothing changes")
	cmd.Flags().BoolVar(&yes, "yes", false, "don't ask for confirmation before revoking or dropping (--prune)")
	_ = cmd.MarkFlagRequired("spec")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		ctx := cmd.Context()
		if prune != "" && prune != "revoke" && prune != "drop" {
			return usageErrorf("--prune must be revoke or drop")
		}
		if !contains(onConflictValues, onConflict) {
			return usageErrorf("--on-conflict must be one of %s", strings.Join(onConflictValues, ", "))
		}
		raw, err := a.readArg(specArg)
		if err != nil {
			return usageErrorf("--spec: %v", err)
		}
		spec, err := parseApplySpec(raw)
		if err != nil {
			return err
		}
		prefixes, _, err := a.listValues(cmd, exclude)
		if err != nil {
			return err
		}
		managedPrefixes, _, err := a.listValues(cmd, managed)
		if err != nil {
			return err
		}
		s, err := a.session(ctx, aadDatabase)
		if err != nil {
			return err
		}
		state, err := readApplyState(ctx, s, spec)
		if err != nil {
			return err
		}
		plan, err := a.planApply(spec, state, prune, onConflict, prefixes, managedPrefixes)
		if err != nil {
			return err
		}
		dbPhases, err := a.planDatabases(ctx, spec, plan, prune != "")
		if err != nil {
			return err
		}
		phases, err := a.assemblePhases(ctx, spec, state, plan, dbPhases, prune == "drop")
		if err != nil {
			return err
		}
		var changes []applyChange
		for _, p := range phases {
			changes = append(changes, p.changes...)
		}
		if !dryRun {
			removals := 0
			for _, c := range changes {
				if c.Op == "-" {
					removals++
				}
			}
			if removals > 0 {
				if err := a.confirm(yes, fmt.Sprintf("Apply %d change(s), %d of them revokes or drops?", len(changes), removals)); err != nil {
					return err
				}
			}
		}
		switch {
		case len(changes) == 0:
			a.info("no changes")
		case dryRun:
			if err := a.dryRunPhases(ctx, phases, plan.pending); err != nil {
				return err
			}
			a.info(fmt.Sprintf("%d change(s) checked and rolled back (--dry-run)", len(changes)))
		default:
			if err := a.runPhases(ctx, phases); err != nil {
				return err
			}
			a.info(fmt.Sprintf("%d change(s) applied", len(changes)))
		}
		if changes == nil {
			changes = []applyChange{}
		}
		return a.print(changes)
	}
	return cmd
}

// applyPhase is one transaction of an apply run.
type applyPhase struct {
	database string
	changes  []applyChange
	// need are the roles whose membership the statements need (see membership.go).
	need []string
	// needsPending: some statement needs a principal the postgres phase creates.
	needsPending bool
}

// assemblePhases puts the transactions in order: postgres, then each database. With
// --prune drop and database transactions, everything done to unlisted principals moves to
// the end of the last one, so their revokes and drops commit (and --dry-run checks them)
// together. Each transaction then gets the temporary memberships it needs.
func (a *App) assemblePhases(ctx context.Context, spec *applySpec, st *applyState, plan *serverPlan, dbPhases []applyPhase, drop bool) ([]applyPhase, error) {
	phases := append([]applyPhase{{database: aadDatabase, changes: plan.changes}}, dbPhases...)
	if drop && len(dbPhases) > 0 {
		var keep, moved []applyChange
		for _, c := range plan.changes {
			if c.pruned {
				moved = append(moved, c)
			} else {
				keep = append(keep, c)
			}
		}
		phases[0].changes = keep
		last := &phases[len(phases)-1]
		last.changes = append(last.changes, moved...)
	}

	// GRANT/REVOKE … ON DATABASE need membership of the database's owner: its current
	// owner in the postgres transaction, and the spec's owner, if any, later (each
	// database's own transaction changes its owner first, and moved changes run last).
	dbOwners := st.dbOwners
	for i := range phases {
		p := &phases[i]
		if len(p.changes) == 0 {
			continue
		}
		roles := append([]string{}, p.need...)
		for _, c := range p.changes {
			if c.onDatabase == "" {
				continue
			}
			owner := dbOwners[c.onDatabase]
			if d := spec.Databases[c.onDatabase]; i > 0 && d != nil {
				owner = d.Owner
			}
			roles = append(roles, owner)
		}
		var check []string
		for _, r := range dedupe(roles) {
			if r != "" && r != st.currentUser {
				check = append(check, r)
			}
		}
		var temp []string
		if len(check) > 0 {
			s, err := a.session(ctx, p.database)
			if err != nil {
				return nil, err
			}
			if temp, err = tempMemberships(ctx, s, check, plan.pending); err != nil {
				return nil, fmt.Errorf("database %s: %w", p.database, err)
			}
		}
		if len(temp) > 0 {
			// Drops come after the memberships are given up (one may be in the dropped role).
			var wrapped, drops []applyChange
			for _, sqlText := range tempGrants(temp) {
				wrapped = append(wrapped, stmtChange("~", st.currentUser, "temporary membership ("+sqlText+")", sqlText))
			}
			for _, c := range p.changes {
				if c.drop {
					drops = append(drops, c)
				} else {
					wrapped = append(wrapped, c)
				}
			}
			for _, sqlText := range tempRevokes(temp) {
				wrapped = append(wrapped, stmtChange("~", st.currentUser, "temporary membership ("+sqlText+")", sqlText))
			}
			p.changes = append(wrapped, drops...)
		}
		for _, r := range temp {
			p.needsPending = p.needsPending || plan.pending[r]
		}
		if i == 0 {
			continue
		}
		for j := range p.changes {
			c := &p.changes[j]
			c.Database = p.database
			p.needsPending = p.needsPending || plan.pending[c.Principal]
		}
	}
	return phases, nil
}

func runChanges(ctx context.Context, ex pg.Executor, changes []applyChange) error {
	for _, c := range changes {
		if err := c.exec(ctx, ex); err != nil {
			err = fmt.Errorf("%s %s: %s: %w", c.Op, c.Principal, c.What, err)
			if pe := pg.AsError(err); pe != nil && pe.Code == "2BP01" {
				err = fmt.Errorf("%w\nThe role still owns objects or holds privileges in some database: see 'azpgaad owner reassign' and 'azpgaad role revoke-all'", err)
			}
			return err
		}
	}
	return nil
}

func (a *App) runPhases(ctx context.Context, phases []applyPhase) error {
	var done []string
	for _, p := range phases {
		if len(p.changes) == 0 {
			continue
		}
		s, err := a.session(ctx, p.database)
		if err == nil {
			err = s.Tx(ctx, func(ex pg.Executor) error { return runChanges(ctx, ex, p.changes) })
		}
		if err != nil {
			if len(done) > 0 {
				return fmt.Errorf("%w\nThe changes in %s were committed; nothing was changed in %s or later. Run apply again once this is fixed: it only does what's still missing",
					err, strings.Join(done, ", "), p.database)
			}
			return err
		}
		done = append(done, p.database)
	}
	return nil
}

func (a *App) dryRunPhases(ctx context.Context, phases []applyPhase, pending map[string]bool) error {
	dbPhases := 0
	for _, p := range phases[1:] {
		if len(p.changes) > 0 {
			dbPhases++
		}
	}
	for i, p := range phases {
		changes := p.changes
		if len(changes) == 0 {
			continue
		}
		if p.needsPending {
			a.info(fmt.Sprintf("not checked in database %s: the statements need principals that --dry-run doesn't create", p.database))
			a.echoNotRun(p.database, changeSQL(changes))
			continue
		}
		if i > 0 && dbPhases > 1 {
			// A drop depends on every database's revokes, which are rolled back
			// separately: only the last transaction would see its own.
			var keep, drops []applyChange
			for _, c := range changes {
				if c.drop {
					drops = append(drops, c)
				} else {
					keep = append(keep, c)
				}
			}
			if len(drops) > 0 {
				a.info(fmt.Sprintf("not checked: %d drop(s), which need the revokes in every database to be committed", len(drops)))
				a.echoNotRun(p.database, changeSQL(drops))
				changes = keep
			}
		}
		s, err := a.session(ctx, p.database)
		if err != nil {
			return err
		}
		if err := dryRunTx(ctx, s, func(ex pg.Executor) error { return runChanges(ctx, ex, changes) }); err != nil {
			return err
		}
	}
	return nil
}

func changeSQL(changes []applyChange) []string {
	out := make([]string, len(changes))
	for i, c := range changes {
		out[i] = c.SQL
	}
	return out
}

func parseApplySpec(raw []byte) (*applySpec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var spec applySpec
	if err := dec.Decode(&spec); err != nil {
		return nil, usageErrorf(`--spec: expected {"principals": [{"name", "oid", "type", "roles", "databases"}]}: %v`, err)
	}
	seen := map[string]bool{}
	for i := range spec.Principals {
		p := &spec.Principals[i]
		if p.Name == "" {
			return nil, usageErrorf("--spec: principal %d: name is required", i)
		}
		if seen[p.Name] {
			return nil, usageErrorf("--spec: principal %q is listed twice", p.Name)
		}
		seen[p.Name] = true
		oid, err := normalizeOID("spec: "+p.Name+": oid", p.OID)
		if err != nil {
			return nil, err
		}
		p.OID = oid
		if err := checkType("spec: "+p.Name+": type", p.Type); err != nil {
			return nil, err
		}
		for _, r := range p.Roles {
			if r == "" {
				return nil, usageErrorf("--spec: principal %q: empty role name", p.Name)
			}
		}
		p.Roles = dedupe(p.Roles)
		for _, db := range sortedKeys(p.Databases) {
			acc := p.Databases[db]
			if db == "" {
				return nil, usageErrorf("--spec: principal %q: empty database name", p.Name)
			}
			if err := normalizeDBAccess("spec: "+p.Name+": databases: "+db, acc); err != nil {
				return nil, err
			}
		}
	}
	for _, db := range sortedKeys(spec.Databases) {
		d := spec.Databases[db]
		if db == "" {
			return nil, usageErrorf("--spec: databases: empty database name")
		}
		if d == nil || d.Owner == "" {
			return nil, usageErrorf("--spec: databases: %s: owner is required", db)
		}
	}
	return &spec, nil
}

func normalizeDBAccess(where string, acc *specDBAccess) error {
	if acc == nil {
		return usageErrorf("--%s: expected an array of privileges or an object", where)
	}
	norm, err := normalizePrivileges(where, acc.Privileges, dbPrivileges)
	if err != nil {
		return err
	}
	if contains(norm, "ALL") {
		norm = allDBPrivileges
	}
	acc.Privileges = norm
	for _, s := range sortedKeys(acc.Schemas) {
		privs := acc.Schemas[s]
		if s == "" {
			return usageErrorf("--%s: schemas: empty schema name", where)
		}
		n, err := normalizePrivileges(where+": schemas: "+s, privs, schemaPrivileges)
		if err != nil {
			return err
		}
		if contains(n, "ALL") {
			n = allSchemaPrivileges
		}
		acc.Schemas[s] = n
	}
	if acc.DefaultPrivileges == nil {
		return nil
	}
	for i := range *acc.DefaultPrivileges {
		d := &(*acc.DefaultPrivileges)[i]
		w := fmt.Sprintf("%s: defaultPrivileges[%d]", where, i)
		allowed, ok := defaultObjects[d.On]
		if !ok {
			return usageErrorf("--%s: on must be tables, sequences or functions, not %q", w, d.On)
		}
		n, err := normalizePrivileges(w+": privileges", d.Privileges, allowed)
		if err != nil {
			return err
		}
		if contains(n, "ALL") {
			n = minus(allowed, []string{"ALL"})
		}
		if len(n) == 0 {
			return usageErrorf("--%s: privileges is required", w)
		}
		d.Privileges = n
		if len(d.ForRoles) == 0 {
			return usageErrorf("--%s: forRoles is required: the roles that will create the objects", w)
		}
		for _, r := range d.ForRoles {
			if r == "" {
				return usageErrorf("--%s: forRoles: empty role name", w)
			}
		}
		d.ForRoles = dedupe(d.ForRoles)
		for _, s := range d.Schemas {
			if s == "" || s == "*" {
				return usageErrorf("--%s: schemas: name the schemas, or leave schemas out for every schema", w)
			}
		}
		d.Schemas = dedupe(d.Schemas)
	}
	return nil
}

// specDatabases is every database the spec names, sorted.
func (spec *applySpec) specDatabases() []string {
	set := map[string]bool{}
	for db := range spec.Databases {
		set[db] = true
	}
	for _, p := range spec.Principals {
		for db := range p.Databases {
			set[db] = true
		}
	}
	return sortedKeys(set)
}

// applyState is what exists on the server, for the listed names and every Entra principal.
type applyState struct {
	currentUser string
	entra       map[string]entraPrincipal // Entra principals by name
	entraNames  []string                  // in the server's order (by name)
	roles       map[string]*string        // listed names that exist -> object ID (nil: not Entra)
	memberOf    map[string][]string       // role -> roles it's a member of (not azure*)
	dbPrivs     map[string]map[string][]string
	dbOwners    map[string]string // database -> owner
}

type entraPrincipal struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	ObjectID string `json:"objectId"`
	IsMFA    bool   `json:"isMfa"`
	IsAdmin  bool   `json:"isAdmin"`
}

func readApplyState(ctx context.Context, ex pg.Executor, spec *applySpec) (*applyState, error) {
	st := &applyState{entra: map[string]entraPrincipal{}, roles: map[string]*string{},
		memberOf: map[string][]string{}, dbPrivs: map[string]map[string][]string{}, dbOwners: map[string]string{}}
	var who struct {
		CurrentUser string `json:"currentUser"`
	}
	if err := queryInto(ctx, ex, &who, sqlLoginCheck); err != nil {
		return nil, err
	}
	st.currentUser = who.CurrentUser
	var principals []entraPrincipal
	if err := queryInto(ctx, ex, &principals, sqlPrincipals, false, []string{}); err != nil {
		return nil, err
	}
	for _, p := range principals {
		st.entra[p.Name] = p
		st.entraNames = append(st.entraNames, p.Name)
	}
	// entraNames keep the server's order (by name): sorting them again here would differ
	// between real names and the placeholders recordings replace them with.

	names := make([]string, 0, len(spec.Principals))
	for _, p := range spec.Principals {
		names = append(names, p.Name)
	}
	var existing []struct {
		Name     string  `json:"name"`
		ObjectID *string `json:"objectId"`
	}
	if err := queryInto(ctx, ex, &existing, sqlExistingRoles, names); err != nil {
		return nil, err
	}
	for _, r := range existing {
		st.roles[r.Name] = r.ObjectID
	}

	all := dedupe(append(append([]string{}, names...), st.entraNames...))
	var members []struct {
		Member string   `json:"member"`
		Roles  []string `json:"roles"`
	}
	if err := queryInto(ctx, ex, &members, sqlMembershipsOf, all); err != nil {
		return nil, err
	}
	for _, m := range members {
		st.memberOf[m.Member] = m.Roles
	}
	var grants []struct {
		Role       string   `json:"role"`
		Database   string   `json:"database"`
		Privileges []string `json:"privileges"`
	}
	if err := queryInto(ctx, ex, &grants, sqlDatabaseGrants, all); err != nil {
		return nil, err
	}
	for _, g := range grants {
		if st.dbPrivs[g.Role] == nil {
			st.dbPrivs[g.Role] = map[string][]string{}
		}
		st.dbPrivs[g.Role][g.Database] = g.Privileges
	}
	var dbs []namedOwner
	if err := queryInto(ctx, ex, &dbs, sqlDatabases); err != nil {
		return nil, err
	}
	for _, d := range dbs {
		st.dbOwners[d.Name] = d.Owner
	}
	return st, nil
}

// serverPlan is what changes in the postgres database.
type serverPlan struct {
	// changes in execution order: principals (create, relabel, recreate), grants, then
	// revokes and drops.
	changes []applyChange
	// pending are the principals the changes create (they don't exist before).
	pending map[string]bool
	// unlisted are the Entra principals --prune removes (empty without --prune).
	unlisted []string
}

func stmtChange(op, who, what, sql string) applyChange {
	return applyChange{Op: op, Principal: who, What: what, SQL: sql,
		exec: func(ctx context.Context, ex pg.Executor) error { return ex.Exec(ctx, sql) }}
}

// planApply works out the changes to principals, memberships and database privileges.
func (a *App) planApply(spec *applySpec, st *applyState, prune, onConflict string, excludePrefixes, managedPrefixes []string) (*serverPlan, error) {
	plan := &serverPlan{pending: map[string]bool{}}
	for _, db := range sortedKeys(spec.Databases) {
		if owner, ok := st.dbOwners[db]; ok && owner != spec.Databases[db].Owner && !transfersOwnership(owner) {
			a.info(fmt.Sprintf("database %s is owned by %s (Azure-managed), so it keeps that owner; its schemas and objects (except Azure-managed ones) go to %s, which gets the database privileges the spec lists",
				db, owner, spec.Databases[db].Owner))
		}
	}
	var create, grant, remove []applyChange
	createChange := func(p principal) applyChange {
		return applyChange{Op: "+", Principal: p.Name, What: fmt.Sprintf("principal (%s %s)", p.Type, p.OID),
			SQL: createStatement(p),
			exec: func(ctx context.Context, ex pg.Executor) error {
				return ex.Exec(ctx, sqlCreatePrincipal, p.Name, p.OID, p.Type, p.Admin, p.MFA)
			}}
	}
	revokeDBs := func(op, name string, current map[string][]string, keep map[string][]string) []applyChange {
		var out []applyChange
		for _, db := range sortedKeys(current) {
			extra := minus(current[db], keep[db])
			if len(extra) == 0 {
				continue
			}
			c := stmtChange(op, name, strings.Join(extra, ", ")+" on database "+db,
				fmt.Sprintf("REVOKE %s ON DATABASE %s FROM %s", strings.Join(extra, ", "), pg.Ident(db), pg.Ident(name)))
			c.onDatabase = db
			out = append(out, c)
		}
		return out
	}

	listed := map[string]bool{}
	for _, sp := range spec.Principals {
		p := sp.principal
		listed[p.Name] = true
		wantDBs := map[string][]string{}
		owned := map[string]bool{} // databases p owns, now or once this run transfers them
		// A database's owner has every privilege: skip the ones it owns now, or will once
		// this run transfers the database (not when an azure* role owns it: that is left
		// alone, so the principal needs the privileges the spec lists).
		// Its explicit privileges there are left as they are (a revoke before the transfer
		// would leave it with less if the transfer then failed).
		for db := range st.dbOwners {
			if st.dbOwners[db] == p.Name || (spec.Databases[db] != nil && spec.Databases[db].Owner == p.Name && transfersOwnership(st.dbOwners[db])) {
				owned[db] = true
			}
		}
		for db, acc := range sp.Databases {
			if owned[db] {
				continue
			}
			wantDBs[db] = acc.Privileges
		}
		curRoles, curDBs := st.memberOf[p.Name], st.dbPrivs[p.Name]
		oid, exists := st.roles[p.Name]
		switch {
		case !exists:
			create = append(create, createChange(p))
			plan.pending[p.Name] = true
			curRoles, curDBs = nil, nil
		case oid != nil && strings.EqualFold(*oid, p.OID):
			if e, ok := st.entra[p.Name]; ok && e.IsAdmin != p.Admin {
				if err := a.warn(fmt.Sprintf("%s: admin is %v on the server but %v in the spec; not changed (relabel or recreate the role to change it)", p.Name, e.IsAdmin, p.Admin)); err != nil {
					return nil, err
				}
			}
		default:
			was := "is not a Microsoft Entra role"
			if oid != nil {
				was = "has object ID " + *oid
			}
			switch onConflict {
			case "error":
				return nil, fmt.Errorf("role %q already exists and %s, not %s (see --on-conflict)", p.Name, was, p.OID)
			case "skip":
				if err := a.warn(fmt.Sprintf("role %q %s, not %s; left as is (--on-conflict skip)", p.Name, was, p.OID)); err != nil {
					return nil, err
				}
			case "relabel":
				create = append(create, stmtChange("~", p.Name, fmt.Sprintf("relabel (%s %s; it %s)", p.Type, p.OID, was), labelStatement(p)))
			case "recreate":
				// Database privileges would block DROP ROLE; memberships go with the role.
				create = append(create, revokeDBs("~", p.Name, curDBs, nil)...)
				create = append(create, stmtChange("~", p.Name, "drop (it "+was+")", "DROP ROLE "+pg.Ident(p.Name)))
				c := createChange(p)
				c.Op = "~"
				create = append(create, c)
				plan.pending[p.Name] = true
				curRoles, curDBs = nil, nil
			}
		}

		if add := minus(sp.Roles, curRoles); len(add) > 0 {
			grant = append(grant, stmtChange("+", p.Name, "member of "+strings.Join(add, ", "),
				fmt.Sprintf("GRANT %s TO %s", pg.Idents(add), pg.Ident(p.Name))))
		}
		for _, db := range sortedKeys(wantDBs) {
			if add := minus(wantDBs[db], curDBs[db]); len(add) > 0 {
				c := stmtChange("+", p.Name, strings.Join(add, ", ")+" on database "+db,
					fmt.Sprintf("GRANT %s ON DATABASE %s TO %s", strings.Join(add, ", "), pg.Ident(db), pg.Ident(p.Name)))
				c.onDatabase = db
				grant = append(grant, c)
			}
		}
		if prune != "" {
			if extra := minus(curRoles, sp.Roles); len(extra) > 0 {
				remove = append(remove, stmtChange("-", p.Name, "member of "+strings.Join(extra, ", "),
					fmt.Sprintf("REVOKE %s FROM %s", pg.Idents(extra), pg.Ident(p.Name))))
			}
			notOwned := map[string][]string{}
			for db, privs := range curDBs {
				if !owned[db] {
					notOwned[db] = privs
				}
			}
			remove = append(remove, revokeDBs("-", p.Name, notOwned, wantDBs)...)
		}
	}

	if prune != "" {
		var keptAdmins []string
		for _, name := range st.entraNames {
			if listed[name] || name == st.currentUser || isBuiltinPrincipal(name) || hasAnyPrefix(name, excludePrefixes) ||
				(len(managedPrefixes) > 0 && !hasAnyPrefix(name, managedPrefixes)) {
				continue
			}
			if st.entra[name].IsAdmin {
				keptAdmins = append(keptAdmins, name)
				continue
			}
			plan.unlisted = append(plan.unlisted, name)
			first := len(remove)
			if prune == "revoke" {
				if roles := st.memberOf[name]; len(roles) > 0 {
					remove = append(remove, stmtChange("-", name, "member of "+strings.Join(roles, ", "),
						fmt.Sprintf("REVOKE %s FROM %s", pg.Idents(roles), pg.Ident(name))))
				}
			}
			remove = append(remove, revokeDBs("-", name, st.dbPrivs[name], nil)...)
			if prune == "drop" {
				c := stmtChange("-", name, "drop principal", "DROP ROLE "+pg.Ident(name))
				c.drop = true
				remove = append(remove, c)
			}
			for i := first; i < len(remove); i++ {
				remove[i].pruned = true
			}
		}
		if len(keptAdmins) > 0 {
			a.info("not pruned (Entra admins): " + strings.Join(keptAdmins, ", "))
		}
	}
	plan.changes = append(append(create, grant...), remove...)
	return plan, nil
}

// dbState is what exists in one database, for the principals apply manages there.
type dbState struct {
	owner        string                         // the database's owner
	schemas      []namedOwner                   // non-system schemas
	schemaGrants map[string]map[string][]string // role -> schema -> privileges
	defaults     []defaultACL
	objectGrants []objectGrant
	objects      []ownedObject // read when the spec sets an owner or object grants are revoked
}

type defaultACL struct {
	Owner      string   `json:"owner"`
	Schema     *string  `json:"schema"`
	ObjectType string   `json:"objectType"`
	Grantee    string   `json:"grantee"`
	Privileges []string `json:"privileges"`
}

type objectGrant struct {
	Role   string `json:"role"`
	Schema string `json:"schema"`
	Kind   string `json:"kind"` // tables, sequences or routines
}

// readDBState reads schema and default privileges of roles, object grants of unlisted, and
// (withObjects, or when unlisted hold object grants) the owners of every object.
func readDBState(ctx context.Context, ex pg.Executor, roles, unlisted []string, withObjects bool) (*dbState, error) {
	st := &dbState{schemaGrants: map[string]map[string][]string{}}
	if err := queryInto(ctx, ex, &st.owner, sqlDatabaseOwner); err != nil {
		return nil, err
	}
	if err := queryInto(ctx, ex, &st.schemas, sqlSchemas, false); err != nil {
		return nil, err
	}
	if len(roles) > 0 {
		var grants []struct {
			Role       string   `json:"role"`
			Schema     string   `json:"schema"`
			Privileges []string `json:"privileges"`
		}
		if err := queryInto(ctx, ex, &grants, sqlSchemaGrants, roles); err != nil {
			return nil, err
		}
		for _, g := range grants {
			if st.schemaGrants[g.Role] == nil {
				st.schemaGrants[g.Role] = map[string][]string{}
			}
			st.schemaGrants[g.Role][g.Schema] = g.Privileges
		}
		if err := queryInto(ctx, ex, &st.defaults, sqlDefaultACLs, roles); err != nil {
			return nil, err
		}
	}
	if len(unlisted) > 0 {
		if err := queryInto(ctx, ex, &st.objectGrants, sqlObjectGrants, unlisted); err != nil {
			return nil, err
		}
	}
	if withObjects || len(st.objectGrants) > 0 {
		if err := queryInto(ctx, ex, &st.objects, sqlOwners); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// managesDB reports whether the spec manages p's schema or default privileges in db.
func (sp *specPrincipal) managesDB(db string) bool {
	acc := sp.Databases[db]
	return acc != nil && (acc.Schemas != nil || acc.DefaultPrivileges != nil)
}

// planDatabases reads and plans each database that needs changes there: an owner, managed
// schema or default privileges, or (with prune) unlisted principals' privileges.
func (a *App) planDatabases(ctx context.Context, spec *applySpec, plan *serverPlan, prune bool) ([]applyPhase, error) {
	var phases []applyPhase
	for _, db := range spec.specDatabases() {
		var roles []string
		for _, sp := range spec.Principals {
			if sp.managesDB(db) && !plan.pending[sp.Name] {
				roles = append(roles, sp.Name)
			}
		}
		var unlisted []string
		if prune {
			unlisted = plan.unlisted
		}
		roles = append(roles, unlisted...)
		withOwner := spec.Databases[db] != nil
		managed := false
		for _, sp := range spec.Principals {
			managed = managed || sp.managesDB(db)
		}
		if !withOwner && !managed && len(unlisted) == 0 {
			continue
		}
		s, err := a.session(ctx, db)
		if err != nil {
			return nil, err
		}
		dst, err := readDBState(ctx, s, roles, unlisted, withOwner)
		if err != nil {
			return nil, err
		}
		changes, memberOf, err := planDatabase(spec, db, dst, prune, unlisted)
		if err != nil {
			return nil, err
		}
		if len(changes) == 0 {
			continue
		}
		phases = append(phases, applyPhase{database: db, changes: changes, need: memberOf})
	}
	return phases, nil
}

// defaultKey identifies default privileges: for objects that owner creates (in schema, or
// in every schema if empty), of one object type.
type defaultKey struct{ owner, schema, on string }

func (k defaultKey) clause() string {
	s := "ALTER DEFAULT PRIVILEGES FOR ROLE " + pg.Ident(k.owner)
	if k.schema != "" {
		s += " IN SCHEMA " + pg.Ident(k.schema)
	}
	return s
}

func (k defaultKey) describe() string {
	s := k.on + " created by " + k.owner
	if k.schema != "" {
		s += " in schema " + k.schema
	}
	return s
}

// planDatabase works out the changes in one database, in execution order: owners, grants,
// revokes. memberOf are the roles whose membership the statements need.
func planDatabase(spec *applySpec, db string, dst *dbState, prune bool, unlisted []string) (changes []applyChange, memberOf []string, err error) {
	var reassign, grant, remove []applyChange
	// need keeps first-appearance order (see reassignPlan on why not sorted).
	var need []string
	addNeed := func(r string) {
		if r != "" {
			need = append(need, r)
		}
	}
	// allSchemas is what "*" means: every non-system schema except the Azure-managed ones,
	// which apply never grants or revokes on unless the spec names them.
	schemaOwner := map[string]string{}
	managed := map[string]bool{}
	var allSchemas []string
	for _, s := range dst.schemas {
		schemaOwner[s.Name] = s.Owner
		if azureManagedSchema(s) {
			managed[s.Name] = true
		} else {
			allSchemas = append(allSchemas, s.Name)
		}
	}
	newOwner := ""
	if d := spec.Databases[db]; d != nil {
		newOwner = d.Owner
	}
	// ownerAtRun is who owns something when the grants run: owners are changed first.
	ownerAtRun := func(owner string) string {
		if newOwner != "" && transfersOwnership(owner) {
			return newOwner
		}
		if owner == "pg_database_owner" {
			return dst.owner
		}
		return owner
	}
	needSchema := func(s string) { addNeed(ownerAtRun(schemaOwner[s])) }

	if newOwner != "" {
		todo, roles := reassignPlan(dst.objects, newOwner)
		for _, o := range todo {
			name := o.Name
			if o.Schema != nil && o.Type != "schema" {
				name = *o.Schema + "." + name
			}
			if o.Args != nil {
				name += "(" + *o.Args + ")"
			}
			reassign = append(reassign, stmtChange("~", newOwner, fmt.Sprintf("owner of %s %s (was %s)", o.Type, name, o.Owner), alterStatement(o, newOwner)))
		}
		if len(todo) > 0 {
			for _, r := range roles {
				addNeed(r)
			}
		}
	}

	for _, sp := range spec.Principals {
		acc := sp.Databases[db]
		if acc == nil {
			continue
		}
		p := sp.Name
		if acc.Schemas != nil {
			want := map[string][]string{}
			for _, s := range sortedKeys(acc.Schemas) {
				targets := []string{s}
				if s == "*" {
					targets = allSchemas
				} else if _, ok := schemaOwner[s]; !ok {
					return nil, nil, fmt.Errorf("--spec: %s: databases: %s: schema %q does not exist", p, db, s)
				}
				for _, t := range targets {
					if ownerAtRun(schemaOwner[t]) != p {
						want[t] = dedupe(append(want[t], acc.Schemas[s]...))
					}
				}
			}
			cur := dst.schemaGrants[p]
			for _, s := range sortedKeys(want) {
				if add := ordered(minus(want[s], cur[s]), allSchemaPrivileges); len(add) > 0 {
					grant = append(grant, stmtChange("+", p, strings.Join(add, ", ")+" on schema "+s,
						fmt.Sprintf("GRANT %s ON SCHEMA %s TO %s", strings.Join(add, ", "), pg.Ident(s), pg.Ident(p))))
					needSchema(s)
				}
			}
			if prune {
				for _, s := range sortedKeys(cur) {
					if managed[s] && want[s] == nil {
						continue // not named in the spec: left alone
					}
					if extra := ordered(minus(cur[s], want[s]), allSchemaPrivileges); len(extra) > 0 {
						remove = append(remove, stmtChange("-", p, strings.Join(extra, ", ")+" on schema "+s,
							fmt.Sprintf("REVOKE %s ON SCHEMA %s FROM %s", strings.Join(extra, ", "), pg.Ident(s), pg.Ident(p))))
						needSchema(s)
					}
				}
			}
		}
		if acc.DefaultPrivileges != nil {
			want := map[defaultKey][]string{}
			var keys []defaultKey
			for _, d := range *acc.DefaultPrivileges {
				schemas := d.Schemas
				if len(schemas) == 0 {
					schemas = []string{""}
				}
				for _, r := range d.ForRoles {
					for _, s := range schemas {
						if _, ok := schemaOwner[s]; s != "" && !ok {
							return nil, nil, fmt.Errorf("--spec: %s: databases: %s: defaultPrivileges: schema %q does not exist", p, db, s)
						}
						k := defaultKey{r, s, d.On}
						if _, ok := want[k]; !ok {
							keys = append(keys, k)
						}
						want[k] = dedupe(append(want[k], d.Privileges...))
					}
				}
			}
			cur := map[defaultKey][]string{}
			var curKeys []defaultKey
			for _, e := range dst.defaults {
				if e.Grantee != p {
					continue
				}
				k := defaultKey{e.Owner, deref(e.Schema), e.ObjectType}
				cur[k] = e.Privileges
				curKeys = append(curKeys, k)
			}
			for _, k := range keys {
				if add := minus(want[k], cur[k]); len(add) > 0 {
					grant = append(grant, stmtChange("+", p, "default "+strings.Join(add, ", ")+" on "+k.describe(),
						fmt.Sprintf("%s GRANT %s ON %s TO %s", k.clause(), strings.Join(add, ", "), strings.ToUpper(k.on), pg.Ident(p))))
					addNeed(k.owner)
				}
			}
			if prune {
				for _, k := range curKeys {
					if extra := minus(cur[k], want[k]); len(extra) > 0 {
						remove = append(remove, stmtChange("-", p, "default "+strings.Join(extra, ", ")+" on "+k.describe(),
							fmt.Sprintf("%s REVOKE %s ON %s FROM %s", k.clause(), strings.Join(extra, ", "), strings.ToUpper(k.on), pg.Ident(p))))
						addNeed(k.owner)
					}
				}
			}
		}
	}

	if prune {
		seen := map[string]bool{}
		add := func(c applyChange) {
			if !seen[c.SQL] {
				seen[c.SQL] = true
				remove = append(remove, c)
			}
		}
		for _, r := range unlisted {
			for _, s := range sortedKeys(dst.schemaGrants[r]) {
				if managed[s] {
					continue
				}
				add(stmtChange("-", r, "all on schema "+s, fmt.Sprintf("REVOKE ALL ON SCHEMA %s FROM %s", pg.Ident(s), pg.Ident(r))))
				needSchema(s)
			}
			for _, g := range dst.objectGrants {
				if g.Role != r || managed[g.Schema] {
					continue
				}
				add(stmtChange("-", r, "all on "+g.Kind+" in schema "+g.Schema,
					fmt.Sprintf("REVOKE ALL ON ALL %s IN SCHEMA %s FROM %s", strings.ToUpper(g.Kind), pg.Ident(g.Schema), pg.Ident(r))))
				for _, o := range dst.objects {
					if o.Schema != nil && *o.Schema == g.Schema && o.Type != "schema" {
						addNeed(ownerAtRun(o.Owner))
					}
				}
			}
			for _, e := range dst.defaults {
				k := defaultKey{e.Owner, deref(e.Schema), e.ObjectType}
				switch {
				case e.Grantee == r:
					add(stmtChange("-", r, "default privileges on "+k.describe(),
						fmt.Sprintf("%s REVOKE ALL ON %s FROM %s", k.clause(), strings.ToUpper(k.on), pg.Grantee(r))))
					addNeed(e.Owner)
				case e.Owner == r:
					add(stmtChange("-", r, "its default privileges on "+k.describe()+" for "+e.Grantee,
						fmt.Sprintf("%s REVOKE ALL ON %s FROM %s", k.clause(), strings.ToUpper(k.on), pg.Grantee(e.Grantee))))
					addNeed(r)
				}
			}
		}
	}

	return append(append(reassign, grant...), remove...), dedupe(need), nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ordered returns privs in the order of canonical (then any others, as given).
func ordered(privs, canonical []string) []string {
	var out []string
	for _, c := range canonical {
		if contains(privs, c) {
			out = append(out, c)
		}
	}
	for _, p := range privs {
		if !contains(canonical, p) {
			out = append(out, p)
		}
	}
	return out
}

// minus returns the values of a not in b, in a's order.
func minus(a, b []string) []string {
	var out []string
	for _, v := range a {
		if !contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
