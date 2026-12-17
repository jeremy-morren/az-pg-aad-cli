package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/jeremy-morren/az-pg-aad-cli/internal/pg"
)

// Azure administrators aren't superusers. Changing an owner, changing default privileges
// FOR ROLE r, and granting or revoking on another role's objects all require membership
// of the owning role (on PostgreSQL 16+ with the SET option). Commands that need it grant
// the missing memberships to the logged-in user at the start of their transaction and
// revoke them at the end, so nothing is left behind.

// docTempMembership is the help text for commands that do this.
const docTempMembership = `Azure administrators aren't superusers, so any of those memberships the logged-in
user lacks (on PostgreSQL 16+: with INHERIT and SET) are granted to it at the start of the
transaction and revoked at the end. That GRANT needs ADMIN OPTION on the role, which a
CREATEROLE user has on the roles it created.`

// needsNoMembership reports roles that can't or needn't be joined: Azure-managed roles,
// predefined pg_* roles (e.g. pg_database_owner, which can't have explicit members) and
// PUBLIC.
func needsNoMembership(role string) bool {
	return strings.HasPrefix(role, "azure") || strings.HasPrefix(role, "pg_") || strings.EqualFold(role, "public")
}

// tempMemberships returns the roles, in the given order, that the logged-in user isn't a
// member of and so has to join for the duration of a transaction. Roles that don't exist
// are an error, unless pending says they will by the time the statements run (e.g.
// principals that apply creates first).
func tempMemberships(ctx context.Context, ex pg.Executor, roles []string, pending map[string]bool) ([]string, error) {
	var check []string
	for _, r := range dedupe(roles) {
		if !needsNoMembership(r) {
			check = append(check, r)
		}
	}
	if len(check) == 0 {
		return nil, nil
	}
	var rows []struct {
		Role   string `json:"role"`
		Member bool   `json:"member"`
	}
	if err := queryInto(ctx, ex, &rows, sqlMembership, check); err != nil {
		return nil, err
	}
	member := map[string]bool{}
	for _, m := range rows {
		member[m.Role] = m.Member
	}
	var temp []string
	for _, r := range check {
		isMember, exists := member[r]
		switch {
		case !exists && pending[r]:
			temp = append(temp, r)
		case !exists:
			return nil, fmt.Errorf("role %q does not exist", r)
		case !isMember:
			temp = append(temp, r)
		}
	}
	return temp, nil
}

func tempGrants(roles []string) []string {
	var out []string
	for _, r := range roles {
		out = append(out, fmt.Sprintf("GRANT %s TO CURRENT_USER", pg.Ident(r)))
	}
	return out
}

func tempRevokes(roles []string) []string {
	var out []string
	for _, r := range roles {
		out = append(out, fmt.Sprintf("REVOKE %s FROM CURRENT_USER", pg.Ident(r)))
	}
	return out
}

// withTempMemberships wraps stmts in the GRANT … TO CURRENT_USER / REVOKE … FROM
// CURRENT_USER pairs for temp.
func withTempMemberships(temp, stmts []string) []string {
	if len(stmts) == 0 {
		return stmts
	}
	out := append(tempGrants(temp), stmts...)
	return append(out, tempRevokes(temp)...)
}

// ownerMemberships returns the temporary memberships needed to grant or revoke on objects
// (in the order given, which comes from the server: see reassignPlan on why not sorted)
// in database owned by owners. pg_database_owner (the owner of schema public since
// PostgreSQL 15) stands for the database's owner.
func (a *App) ownerMemberships(ctx context.Context, database string, owners []string) ([]string, error) {
	if len(owners) == 0 {
		return nil, nil
	}
	s, err := a.session(ctx, database)
	if err != nil {
		return nil, err
	}
	var roles []string
	for _, o := range dedupe(owners) {
		if o == "pg_database_owner" {
			var dbOwner string
			if err := queryInto(ctx, s, &dbOwner, sqlDatabaseOwner); err != nil {
				return nil, err
			}
			o = dbOwner
		}
		roles = append(roles, o)
	}
	return tempMemberships(ctx, s, dedupe(roles), nil)
}

// databaseOwner returns the owner of database ("" if there is no such database).
func (a *App) databaseOwner(ctx context.Context, database string) (string, error) {
	s, err := a.session(ctx, aadDatabase)
	if err != nil {
		return "", err
	}
	var dbs []namedOwner
	if err := queryInto(ctx, s, &dbs, sqlDatabases); err != nil {
		return "", err
	}
	for _, d := range dbs {
		if d.Name == database {
			return d.Owner, nil
		}
	}
	return "", nil
}

// schemaOwners returns the owners of the named schemas in database.
func (a *App) schemaOwners(ctx context.Context, database string, schemas []string) ([]string, error) {
	all, err := a.listSchemas(ctx, database, true)
	if err != nil {
		return nil, err
	}
	var owners []string
	for _, s := range all {
		if contains(schemas, s.Name) {
			owners = append(owners, s.Owner)
		}
	}
	return owners, nil
}

// withTableOwners wraps stmts in temporary memberships of the owners of the tables (and
// views …) in database that match.
func (a *App) withTableOwners(ctx context.Context, database string, stmts []string, match func(schema, name string) bool) ([]string, error) {
	if len(stmts) == 0 {
		return stmts, nil
	}
	objs, err := a.owners(ctx, database)
	if err != nil {
		return nil, err
	}
	var owners []string
	for _, o := range objs {
		switch o.Type {
		case "table", "view", "materialized view", "foreign table":
			if o.Schema != nil && match(*o.Schema, o.Name) {
				owners = append(owners, o.Owner)
			}
		}
	}
	temp, err := a.ownerMemberships(ctx, database, owners)
	if err != nil {
		return nil, err
	}
	return withTempMemberships(temp, stmts), nil
}
