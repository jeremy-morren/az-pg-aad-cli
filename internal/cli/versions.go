package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/jeremy-morren/az-pg-aad-cli/internal/pg"
)

// PostgreSQL behaviour that differs by version, and the warnings that explain it.
// Versions are server_version_num values (160004 = 16.4); 0 means unknown (e.g. a
// recording made before versions were recorded).

const (
	pg15 = 150000 // public schema owned by pg_database_owner; PUBLIC no longer has CREATE on it
	pg16 = 160000 // CREATEROLE users get only ADMIN OPTION on roles they create; SET option
	pg17 = 170000 // MAINTAIN table privilege (part of ALL)
)

func versionName(v int) string { return fmt.Sprintf("%d.%d", v/10000, v%10000) }

// warningHint explains a server warning for the server's version.
func warningHint(v int, w *pg.Error) string {
	switch w.Code {
	case "01007", "01006": // privilege_not_granted, privilege_not_revoked
		base := "the server ignored this because the logged-in user isn't the object's owner, a member of its owner, or given the privilege WITH GRANT OPTION"
		switch {
		case v >= pg16:
			return base + ". On PostgreSQL 16 and later (this server is " + versionName(v) +
				") a CREATEROLE user only gets ADMIN OPTION on the roles it creates, not their privileges, so it can't act as their owner until it joins them (GRANT <owner> TO CURRENT_USER). apply, owner reassign and the grant/revoke commands do that for the owners they know of"
		case v > 0:
			return base + " (on PostgreSQL " + versionName(v) + " membership of the owner is enough)"
		}
		return base
	}
	return ""
}

// warnPublicSchemaCreate warns, before PostgreSQL 15, that PUBLIC (every role) can create
// objects in schema public unless that was revoked: revoking CREATE from a role doesn't
// stop it.
func (a *App) warnPublicSchemaCreate(v int, database string) error {
	if v == 0 || v >= pg15 {
		return nil
	}
	return a.warn(fmt.Sprintf("on PostgreSQL %s every role can create objects in schema public by default (PostgreSQL 15 changed that), so revoking CREATE on it from a role doesn't stop it (to change that: azpgaad schema revoke --name PUBLIC --privilege CREATE --schema public --database %s)",
		versionName(v), shellQuote(database)))
}

// publicSchemaWarning is warnPublicSchemaCreate when schemas include public.
func (a *App) publicSchemaWarning(ctx context.Context, database string, schemas []string) error {
	if !contains(schemas, "public") {
		return nil
	}
	s, err := a.session(ctx, database)
	if err != nil {
		return err
	}
	return a.warnPublicSchemaCreate(s.ServerVersion(), database)
}

// azureManagedSchema reports a schema that Azure creates and manages, which an Azure
// administrator can't grant or revoke on: pgbouncer (created in the postgres database when
// the built-in PgBouncer is enabled, owned by azuresu), and any schema owned by an azure*
// role other than azure_pg_admin (whose members are the administrators). "Every non-system
// schema" (the default of the schema, table and default-privileges commands, revoke-all,
// and "*" in an apply spec) leaves them out; naming one explicitly still targets it.
func azureManagedSchema(s namedOwner) bool {
	return s.Name == "pgbouncer" || (strings.HasPrefix(s.Owner, "azure") && s.Owner != "azure_pg_admin")
}

// withoutAzureManaged returns schemas without the Azure-managed ones.
func withoutAzureManaged(schemas []namedOwner) []namedOwner {
	out := make([]namedOwner, 0, len(schemas))
	for _, s := range schemas {
		if !azureManagedSchema(s) {
			out = append(out, s)
		}
	}
	return out
}
