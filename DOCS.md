# azpgaad documentation

The full reference for `azpgaad`. The [README](README.md) has the short version; `azpgaad <command> --help` has the details of each command, including the fields it prints.

- [Installation](#installation)
- [Logging in](#logging-in)
- [Commands](#commands)
- [Common options](#common-options)
- [Output and results](#output-and-results)
- [Warnings and errors](#warnings-and-errors)
- [Permissions and PostgreSQL versions](#permissions-and-postgresql-versions)
- [Desired state with `apply`](#desired-state-with-apply)
- [Deployment script example](#deployment-script-example)
- [Command reference](#command-reference)
- [Development](#development)

## Installation

There are download scripts in the repository that get the latest release (or the one pinned with `--version`/`-Version`) for the current platform. In pipelines, pin a version.

`shell` (POSIX):

```sh
# Linux / macOS (sh, bash, dash, busybox ash, zsh): saves ./azpgaad
# Git Bash/MSYS2/Cygwin: saves .\azpgaad.exe
curl --fail --silent --show-error --location "https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.sh" | sh
# options: --output PATH, --version vX.Y.Z (pin a release, e.g. in pipelines), --require-attestation
curl --fail --silent --show-error --location "https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.sh" | sh -s -- --output /usr/local/bin/azpgaad --version v0.1.0
```

PowerShell (`powershell.exe` and `pwsh` both supported):

```powershell
# Windows PowerShell 5.1 or PowerShell 7 (Windows/Linux/macOS): saves .\azpgaad.exe (or ./azpgaad)
(Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.ps1').Content | Invoke-Expression
# with parameters: -OutFile, -Version, -RequireAttestation
& ([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.ps1').Content)) -OutFile .\tools\azpgaad.exe
```

`cmd.exe` (batch):

```bat
rem cmd.exe / batch files (Windows 10+ includes curl.exe); runs download.ps1 via Windows PowerShell
curl.exe --fail --silent --show-error --location --output download.cmd "https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.cmd"
call download.cmd --output tools\azpgaad.exe
del download.cmd
if errorlevel 1 exit /b 1
rem options: --output PATH, --version vX.Y.Z, --require-attestation; exit 0 ok, 1 failed, 2 bad arguments
```

Or download a binary or a versioned `.tar.gz` from [Releases](https://github.com/jeremy-morren/az-pg-aad-cli/releases). Releases are immutable, built reproducibly and have GitHub build attestations (`--require-attestation` checks them with `gh attestation verify`).

## Logging in

`login` checks/acquires the credentials and writes a **token file**. Every other command reads it from `--token-file` or from the `PGAADTOKENFILE` environment variable, which holds the path to the token file.

```sh
export PGAADTOKENFILE="$(mktemp)"        # PowerShell: $env:PGAADTOKENFILE = (New-TemporaryFile)
azpgaad login --server myserver --azure  # myserver is automatically normalized to myserver.postgres.database.azure.com
azpgaad login show                       # what the token file holds (never the token or password)
```

| Option | Meaning |
|---|---|
| `--azure [--username U]` | Microsoft Entra token from `DefaultAzureCredential`: environment service principal, workload identity, managed identity (user-assigned: set `AZURE_CLIENT_ID`), az CLI, azd. The token is stored in the token file and refreshed automatically within 10 minutes of expiry. If `--username` is omitted, the Postgres role name is looked up in Microsoft Graph: `/me` for users or `servicePrincipals/{oid}` for managed identities and service principals, which needs no Graph permissions. If Graph isn't available it falls back to the token's `upn` claim. |
| `--pg-username PG-USER [--pg-pass-env-var VAR]` | Plain Postgres authentication. The password is read from the environment variable `VAR` (default `PGPASSWORD`, like psql). If the default variable isn't set you're prompted; a variable you name explicitly must be set. |
| `--sslmode` | `disable`, `allow`, `prefer`, `require`, `verify-ca` or `verify-full` (**default `verify-full`**), with the same meaning as for `psql` (see [SSL Mode Descriptions](https://www.postgresql.org/docs/current/libpq-ssl.html#LIBPQ-SSL-PROTECTION)). |
| `--sslrootcert` | `system` (default): the machine's trust store (CryptoAPI on Windows). Alternatively, a CA PEM file: only those are trusted, and the PEM is copied into the token file. |

The token file is plain JSON, containing everything later commands need to connect. `login` reports what it is about to do on stderr (`logging into server myserver.postgres.database.azure.com:5432 (database postgres, sslmode verify-full) as alice@contoso.com with a Microsoft Entra token (DefaultAzureCredential)`).

`login show` prints the token file's settings without contacting the server:

```
source:      token file
tokenFile:   /tmp/tmp.Xb3kq9
server:      myserver.postgres.database.azure.com
port:        5432
database:    postgres
user:        alice@contoso.com
method:      azure
sslmode:     verify-full
sslrootcert: system
expires:     2026-11-11 14:38:28 +10:00
```

`sslrootcert` is `system` or `embedded` (a PEM copied in at login, listed by certificate subject in `sslrootcertSubjects`).

### Without a token file

For short-lived CI containers, skip `login` and set `PGAADSERVER` instead. Every command then gets its own Microsoft Entra token from `DefaultAzureCredential` and nothing is written to disk:

```sh
export PGAADSERVER=myserver            # required
export PGAADUSER=my-pipeline-identity  # optional: else looked up in Microsoft Graph by every command
azpgaad role list
```

Optional: `PGAADDATABASE` (default `postgres`), `PGAADSSLMODE` (default `verify-full`), `PGAADSSLROOTCERT` (default `system`, or a PEM file). A token file named by `--token-file` or `PGAADTOKENFILE` takes precedence. `login show` reports these settings with `source: environment (PGAADSERVER)`.

## Commands

```
azpgaad version | login | login show | server info | report [--database D]
azpgaad db list [--with-schemas] | schema list --database D
azpgaad principal list [--exclude-self] [--exclude-names JSON] [--include-builtin]
azpgaad role list [--database D] | role create [--on-conflict relabel] | role enable-oid | role drop
azpgaad role grant|revoke --names JSON --roles JSON          # role membership
azpgaad role revoke-all --names JSON --database D [--memberships]
azpgaad db|schema|table|default-privileges grant|revoke --names JSON --privileges JSON --database D
azpgaad privileges list --database D [--level db|schema|table|default]
azpgaad owner list|reassign --database D [--to R]
azpgaad apply --spec @state.json [--prune revoke|drop] [--dry-run]   # desired state
```

The `pgaadauth_*` functions live in the `postgres` database, so the tool always runs them there regardless of which database you're working on.

## Common options

Every command takes the global flags `--token-file F` (default `$PGAADTOKENFILE`), `-o tsv|json|jsonc`, `--query EXPR`, `--echo`, `--echo-file F`, `--warnings-as-errors`, `--errors-only` and `--debug`.

- **List inputs**: parameters that take a singular value (e.g. `--name 'odd[name'`, never parsed) also take a plural form as a JSON array (e.g. `--names '["a","b"]'`), or `@file` / `@-` to read the array from a file or stdin. `[]` is a no-op.
- **Batches are atomic.** `GRANT … TO "a", "b"` and `DROP ROLE "a", "b"` are single statements, and everything else in a command runs in one transaction (`apply` may use one per database, see below).
- **Idempotency**: `role create --if-not-exists`, `role drop --if-exists`, and `--if-exists` on every revoke-type command. Postgres already treats repeated grants as no-ops.
- **`--dry-run`**: on every command that changes something, prints the SQL without running it. `role create`, `role enable-oid` and `apply` run the statements and roll them back, so the server checks object IDs and names without changing anything.
- **Object IDs** are accepted in any .NET `Guid` format (`D`, `N`, `{B}`, `(P)`, any case) and sent to the server in lowercase hyphenated form.
- **Privilege names** are case-insensitive; `TEMP` means `TEMPORARY`, `ALL PRIVILEGES` means `ALL`, and duplicates are removed.
- **`--echo`** writes each statement that changes something to stderr as it runs, as SQL with the values inlined and `BEGIN`/`COMMIT` around transactions (with `--dry-run`, the statements are marked as not run). **`--echo-file F`** appends the same to a file instead (both with `--echo`), e.g. to collect what a deployment changed without mixing in other diagnostics.
- **`--debug`** shows every SQL statement (queries too) with its parameter values on stderr, with connection details but never credentials.
- **`PUBLIC`**: as a grantee (`--name PUBLIC`, any case) it means every role, as in SQL, e.g. `azpgaad db revoke --name PUBLIC --privilege CONNECT --database appdb`.
- **`--query`** applies a JMESPath expression to the output, exactly like `az --query`.
- **`--output`**: `tsv` (default) prints text: an object as an aligned `key: value` list (like PowerShell's `Format-List`, nested values as compact JSON), an array of objects as a table with a header row of field names (fields that are nested in any row are left out; select them with `--query`), and scalars bare. `-o json` is indented JSON and `-o jsonc` is compact JSON on one line (handy for passing into another command).
- **`--yes`**: confirmation is needed for `role drop`, `role revoke-all` and `apply --prune` (when it would revoke or drop something). Without a terminal and without `--yes` the command exits with code `2`.

## Output and results

stdout carries only the result; diagnostics (status lines, warnings, `--echo`) go to stderr. To capture a value in a script (especially with `for /f` in cmd), select it with `--query`: a scalar, or an array of scalars (one per line), prints bare, with no header.

The fields of each listing command are in its `--help` (`server info`, `principal list`, `role list`, `db list`, `schema list`, `owner list`, `privileges list`).

Commands that change something print:

| Command | Result |
|---|---|
| `db`, `schema`, `table`, `default-privileges` `grant`/`revoke`, `role grant`/`revoke`/`revoke-all`/`drop`/`enable-oid` | `{dryRun, database, statements, skipped}`: `statements` is the SQL in order, run in one transaction in `database` (including temporary memberships, see [Permissions](#permissions-and-postgresql-versions)); `skipped` (only with `--if-exists`) lists inputs that don't exist, as `role:<name>`, `schema:<name>` or `table:<name>`. |
| `role create` | `{dryRun, principals: [{name, oid, action}]}`, where `action` is `created`, `exists`, `relabelled` or `recreated`. |
| `owner reassign` | `{dryRun, database, to, reassigned, statements}`: `reassigned` counts objects per schema and type (the database itself under `(database)`). |
| `apply` | the diff: an array of `{op, principal, database, what, sql}` in execution order. `op` is `+` (create or grant), `-` (revoke or drop) or `~` (relabel, recreate, owner change or temporary membership); `database` is only present for statements that don't run in `postgres`. |
| `report` | `{server, databases, schemas, principals, roles, privileges}`: `server info`, every database and its owner (`db list`), `principal list` and `role list --database D`; with `--database`, also that database's `schemas` (`schema list`, with owners) and `privileges` = `{database, schema, default}` as `privileges list --level db|schema|default`. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success, including no-ops, `--if-exists`/`--if-not-exists` skips and `--dry-run` |
| 1 | error (SQL, connection, …), or a warning with `--warnings-as-errors` |
| 2 | usage error (bad flags or JSON, missing `--yes` without a terminal) |
| 3 | not logged in, or an `--azure` token expired and no credential can refresh it |
| 4 | internal error (bug; stack trace on stderr) |

## Warnings and errors

Warnings are printed on stderr as `azpgaad: warning: …`. They come from azpgaad itself (e.g. `PUBLIC` can still connect after `revoke-all`) or from the server, as `azpgaad: warning: server: …` with a hint for the server's PostgreSQL version. The most important server warning is `no privileges were granted` (SQLSTATE 01007) or `no privileges could be revoked` (01006): PostgreSQL ignored a GRANT or REVOKE because the logged-in user isn't the object's owner and can't act as it (see the next section).

- **`--warnings-as-errors`** fails on any warning instead: a server warning fails its statement, so its transaction is rolled back, and azpgaad's own warnings stop the command before it changes anything. Exit code 1. Recommended in deployment scripts.
- **`--errors-only`** prints no warnings or status lines (`azpgaad: 3 change(s) applied`), only errors. `--echo` output and confirmation prompts still appear. With `--warnings-as-errors` too, warnings are printed as the error that stops the command.

## Permissions and PostgreSQL versions

Azure administrators (members of `azure_pg_admin`, with `CREATEROLE` and `CREATEDB`) aren't superusers, and what they can do changed in PostgreSQL 16:

- **Granting and revoking on objects** (databases, schemas, tables, default privileges) needs the object's owner, a member of the owner, or a role given the privilege `WITH GRANT OPTION`. Otherwise PostgreSQL only warns (01007/01006) and changes nothing. After `owner reassign` (or `apply` with an owner) the admin no longer owns the database.
- **On PostgreSQL 16+**, a `CREATEROLE` user only gets `ADMIN OPTION` on the roles it creates, not their privileges (unless the server sets `createrole_self_grant`), so it can't act as their owner, change their default privileges (`ALTER DEFAULT PRIVILEGES FOR ROLE r` needs membership of `r` with `SET`) or give their objects away.

So `apply`, `owner reassign`, `default-privileges grant|revoke --for-role`, `db|schema|table grant|revoke` and `role revoke-all` look up the owners involved, and **temporarily grant the logged-in user any membership it lacks** (`GRANT owner TO CURRENT_USER` at the start of the transaction, `REVOKE … FROM CURRENT_USER` at the end; on 16+ "lacks" means without `INHERIT` and `SET`). Those statements are part of `statements`/the diff and of `--echo`. The temporary `GRANT` needs `ADMIN OPTION` on the owner, which the admin has on roles it created (including principals it created with `pgaadauth`). Roles it can't join (e.g. owned by another administrator, or `azure*` roles) fail with an error.

Other permissions:

| Command | Needs |
|---|---|
| `role create`, `role enable-oid` | a Microsoft Entra administrator |
| `role drop`, `apply --prune drop` | `CREATEROLE` and, on PostgreSQL 16+, `ADMIN OPTION` on the role; it fails while the role owns objects or holds privileges (`owner reassign`, `role revoke-all`) |
| `role grant`/`revoke`, `apply` roles, `role revoke-all --memberships` | `ADMIN OPTION` on the granted roles (on 16+ `CREATEROLE` alone isn't enough; Azure administrators have it on predefined roles such as `pg_read_all_data`) |
| `owner reassign`, `apply` owners | membership of the old and new owners (joined temporarily, see above) |

**Azure-managed schemas** are left out of "every non-system schema" (the default of the `schema`, `table` and `default-privileges` commands and `role revoke-all`, and `"*"` and `--prune` in `apply`): the `pgbouncer` schema that enabling the built-in PgBouncer creates in the `postgres` database (owned by `azuresu`), and any schema owned by an `azure*` role other than `azure_pg_admin`. An administrator can't grant or revoke on them. Naming one explicitly (`--schema pgbouncer`, or `"pgbouncer"` in a spec) still targets it. `schema list` and `db list --with-schemas` still list them.

Version differences azpgaad warns about:

- **Before PostgreSQL 15** every role (`PUBLIC`) can create objects in schema `public`, so revoking `CREATE` on it from one role doesn't stop it; `schema revoke` and `role revoke-all` warn and suggest `schema revoke --name PUBLIC --privilege CREATE --schema public`. From 15, `public` is owned by `pg_database_owner` (the database's owner), which azpgaad resolves when it needs the owner.
- **PostgreSQL 16+**: the `ADMIN OPTION` and membership rules above, explained in the hint on 01007/01006 warnings.
- **PostgreSQL 17+** adds the `MAINTAIN` table privilege (part of `ALL`). The `table` and `default-privileges` commands pass `ALL` to the server as is, but in an `apply` spec `ALL` on tables means `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES` and `TRIGGER`, so `apply --prune` revokes `MAINTAIN` from the default privileges it manages.

## Desired state with `apply`

`apply --spec` brings Microsoft Entra principals, their role memberships, their database, schema and default privileges, and database owners, to a desired state, and prints the changes as a diff. `azpgaad apply --help` has the complete reference; in short:

```json
{"principals": [
  {"name": "my-migrations", "oid": "<object ID>", "type": "service",
   "databases": {"appdb": {"privileges": ["CONNECT", "CREATE"],
                           "schemas": {"*": ["USAGE", "CREATE"]}}}},
  {"name": "my-api", "oid": "<object ID>", "type": "service",
   "roles": [],
   "databases": {"appdb": {
     "privileges": ["CONNECT"],
     "schemas": {"*": ["USAGE"]},
     "defaultPrivileges": [
       {"on": "tables", "privileges": ["SELECT", "INSERT", "UPDATE", "DELETE"], "forRoles": ["my-migrations"]},
       {"on": "sequences", "privileges": ["USAGE", "SELECT"], "forRoles": ["my-migrations"]}]}}},
  {"name": "my-reports", "oid": "<object ID>", "type": "group",
   "roles": ["pg_read_all_data"], "databases": {"appdb": ["CONNECT"]}}
 ],
 "databases": {"appdb": {"owner": "my-migrations"}}}
```

- **principals**: `name`, `oid` and `type` (`user`, `group` or `service`) are required; `admin` and `mfa` default to false; `roles` are role memberships.
- **databases** per principal: an array is the database privileges (`CONNECT`, `CREATE`, `TEMPORARY` or `ALL`). The object form has `privileges`, and optionally:
  - `schemas`: a schema name, or `"*"` for every non-system schema (at the time of the run), to `USAGE`, `CREATE` or `ALL`. Named schemas must exist. Schemas the principal owns are skipped, and so are [Azure-managed schemas](#permissions-and-postgresql-versions) unless named.
  - `defaultPrivileges`: what the principal gets on objects that the `forRoles` (required) create later: `on` is `tables`, `sequences` or `functions`, `privileges` as for `default-privileges grant`, and optional `schemas` (without it, every schema, including ones created later). Name the identity that runs migrations, not the administrator.
  - Leaving `schemas` or `defaultPrivileges` out leaves them alone; `{}` or `[]` means "none" (so `--prune` revokes them).
- **databases** at the top: `owner` makes that role the owner of the database and everything in its non-system schemas (as `owner reassign`), before privileges are granted there. Objects owned by `azure*` roles keep their owner: a database an `azure*` role owns (such as `postgres` on Azure) isn't transferred (`apply` says so), so list the database privileges the new owner needs there (e.g. `CONNECT`, `CREATE`) and they're granted. Use `owner list --database D` to see who owns what.

**Normalization**: privilege names are case-insensitive, `TEMP` means `TEMPORARY`, `ALL PRIVILEGES` means `ALL`, `ALL` expands to every privilege of its kind, duplicate privileges, roles and `forRoles` are removed, and object IDs are accepted in any .NET `Guid` format. Unknown fields are an error. No need to pre-process the spec with jq.

Only **direct grants** count: privileges a principal gets through `PUBLIC` or a role membership aren't compared or revoked. Table privileges of listed principals aren't managed (use `defaultPrivileges` for tables created later, or `table grant`). A database's owner has every privilege on it, so no database privileges are granted to it.

**Without `--prune`** nothing is taken away: missing principals are created and missing memberships and privileges granted (a batch grant for many principals in one run).

**`--prune revoke`** also revokes what the spec doesn't list:

- from listed principals: memberships, database privileges in every database, and schema and default privileges where the spec manages them;
- from Entra principals the spec doesn't list: memberships, database privileges, and in each database the spec names, all their schema, table, sequence, routine and default privileges (including default privileges they defined for others).

**`--prune drop`** does the same but drops the unlisted principals instead of revoking their memberships. A drop still fails if they own objects (set the database's `owner`) or hold privileges in databases the spec doesn't name (`role revoke-all --database other`).

Pruning never touches the logged-in user, Entra admins (`isAdmin`), built-in principals (names starting with `aad_`), memberships in Azure-managed roles (`azure_pg_admin` and other `azure*` roles, `replication`), or principals matching `--exclude-prefix`. `--managed-prefix` limits pruning of unlisted principals to names with those prefixes (e.g. when several teams or tools share a server). It asks for confirmation unless `--yes`.

**Transactions**: principals, memberships and database privileges change in one transaction in the `postgres` database. Schema and default privileges and owners live in each database, so each database with changes gets its own transaction after that one, and drops happen at the end of the last (together with everything else done to the dropped principals). If one fails, the transactions before it stay committed and the rest aren't run; the error says which. Fix the problem and run `apply` again: it only does what's still missing. A spec without `schemas`, `defaultPrivileges` or owners, run without `--prune`, is a single transaction.

**`--dry-run`** runs every transaction and rolls it back, so the server checks object IDs, names and whether drops would succeed. A database whose changes need principals that the run would create can't be checked (they don't exist yet); it says so.

## Deployment script example

A pipeline step that runs as the server's Entra administrator (e.g. a managed identity) and sets up an application database: the migrations identity owns the database and can create in every schema, and the application can read and write what the migrations create. One `apply` replaces separate principal listing, `revoke-all`, `schema grant`, `default-privileges grant` and `owner reassign` calls, and `report` gives the resulting state as a deployment output.

```sh
#!/bin/sh
set -eu
# No token file: every command gets an Entra token for the pipeline's identity.
export PGAADSERVER=myserver
export PGAADUSER=my-pipeline-admin

cat > spec.json <<EOF
{"principals": [
  {"name": "my-migrations", "oid": "$MIGRATIONS_OID", "type": "service",
   "databases": {"appdb": {"privileges": ["CONNECT", "CREATE"], "schemas": {"*": ["USAGE", "CREATE"]}}}},
  {"name": "my-api", "oid": "$API_OID", "type": "service",
   "databases": {"appdb": {"privileges": ["CONNECT"], "schemas": {"*": ["USAGE"]},
     "defaultPrivileges": [
       {"on": "tables", "privileges": ["SELECT", "INSERT", "UPDATE", "DELETE"], "forRoles": ["my-migrations"]},
       {"on": "sequences", "privileges": ["USAGE", "SELECT"], "forRoles": ["my-migrations"]},
       {"on": "functions", "privileges": ["EXECUTE"], "forRoles": ["my-migrations"]}]}}}
 ],
 "databases": {"appdb": {"owner": "my-migrations"}}}
EOF

# Check first (rolled back), then apply. Unlisted Entra principals are dropped, after their
# schema, table and default privileges in appdb are revoked. The SQL is collected in
# changes.sql; any warning fails the step.
azpgaad apply --spec @spec.json --prune drop --dry-run --warnings-as-errors > /dev/null
azpgaad apply --spec @spec.json --prune drop --yes --warnings-as-errors --echo-file changes.sql --output json > diff.json

# The resulting state, as one JSON document for the deployment output.
azpgaad report --database appdb --output json > state.json
```

Notes:

- The administrator needs `ADMIN OPTION` on `my-migrations` to act as it once it owns the database (normally it does for principals it created, as `apply` does). See [Permissions](#permissions-and-postgresql-versions).
- Tables that existed before the default privileges were set aren't covered by them: run `azpgaad table grant --name my-api --privileges '["SELECT","INSERT","UPDATE","DELETE"]' --database appdb` once.
- The application's own role memberships (e.g. `pg_read_all_data`) go in `roles`; with `--prune` any others are revoked.

## Command reference

Flags written as `--name`/`--names` come in singular/plural pairs (one raw value, or a JSON array / `@file` / `@-`). Every command that changes something supports `--dry-run`.

### Setup and information

| Command | What it does |
|---|---|
| `azpgaad version` | Prints the version, commit, Go version, OS and architecture. Needs no token file. |
| `azpgaad login` | Authenticates (`--azure`, or `--pg-username` with the password from `PGPASSWORD`, `--pg-pass-env-var VAR` or a prompt), connects once to check, and writes the token file. Options: `--server`, `--port`, `--database`, `--sslmode`, `--sslrootcert`, `--username`. |
| `azpgaad login show` | Shows the token file's settings (or the `PGAADSERVER` ones), and for `--azure` the token's expiry. Never shows the token or password, and doesn't contact the server. |
| `azpgaad server info` | Shows the server version (`version`, `versionNum`, `major`, `minor`, `versionString`), the current and session user, the database, and the `pgaadauth` extension version. |
| `azpgaad report` | `server info`, database owners, `principal list` and `role list` in one JSON object; `--database D` adds its schemas (with owners) and the privileges there. `--include-builtin`, `--all-roles`. |
| `azpgaad db list` | Lists databases and their owners. `--with-schemas` adds each database's schemas; `--all-schemas` includes system schemas. |
| `azpgaad schema list` | Lists the schemas in `--database`, their owners, and `azureManaged` (schemas Azure manages, such as `pgbouncer`). System schemas (`pg_*`, `information_schema`, `cron`) only with `--all-schemas`. |

### Microsoft Entra principals and roles

| Command | What it does |
|---|---|
| `azpgaad principal list` | Lists the roles mapped to Microsoft Entra objects (`pgaadauth_list_principals`): name, type, object ID, tenant ID, `isMfa`, `isAdmin`. `--exclude-self` and `--exclude-name`/`--exclude-names` leave principals out. Built-in principals (names starting with `aad_`) only with `--include-builtin`. |
| `azpgaad role list` | Lists all roles with their attributes (`canLogin`, `createRole`, `createDb`, `inherit`), memberships and Entra details (`aad` is `null` for non-Entra roles). `memberships` details each grant: `{role, admin, inherit, set, grantor}`; on PostgreSQL 16+ it shows, for example, that an administrator holds the roles it created with `admin` only, so it can't act as them without joining them. `--database D` adds which of `CONNECT`, `CREATE`, `TEMPORARY` each role has there. System roles only with `--all`. |
| `azpgaad role create` | Creates Entra roles from object IDs: `--name`, `--oid`, `--type user\|group\|service`, `--admin`, `--mfa`, or many at once with `--principals` (one transaction). The server validates every object ID. `--if-not-exists` skips roles that already exist with the same object ID; `--on-conflict relabel` handles a role whose object ID changed (e.g. a managed identity deleted and recreated under the same name), keeping its privileges; `--on-conflict recreate` drops and recreates it. |
| `azpgaad role enable-oid` | Maps existing roles to Entra objects by setting the `pgaadauth` security label. |
| `azpgaad role drop` | Drops roles by `--name`/`--names` or object ID (`--oid`/`--oids`), in one statement. Asks for confirmation unless `--yes`. |
| `azpgaad role grant` / `role revoke` | Grants or revokes role membership (e.g. `pg_read_all_data`); `--if-exists` on revoke skips roles that don't exist. |
| `azpgaad role revoke-all` | Revokes every database and schema privilege on `--database` from the roles (before dropping them). `--memberships` also revokes their role memberships, except in `azure*` roles. Warns when `PUBLIC` can still connect. |

### Desired state

| Command | What it does |
|---|---|
| `azpgaad apply` | See [Desired state with `apply`](#desired-state-with-apply). |

### Privileges

All take `--name`/`--names` (grantees; `PUBLIC` means every role), `--privilege`/`--privileges` and `--database`. Schema, table and default-privilege commands apply to every non-system schema unless `--schema`/`--schemas` narrows them. Revokes take `--if-exists` to skip missing roles, schemas and tables.

| Command | What it does |
|---|---|
| `azpgaad db grant` / `db revoke` | `CONNECT`, `CREATE`, `TEMPORARY` (or `TEMP`) or `ALL` on the database. |
| `azpgaad schema grant` / `schema revoke` | `USAGE`, `CREATE` or `ALL` on schemas. |
| `azpgaad table grant` / `table revoke` | `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` or `ALL` on all tables in the schemas, or on named tables with `--table`/`--tables`. |
| `azpgaad default-privileges grant` / `… revoke` | The privileges that objects created later get (`ALTER DEFAULT PRIVILEGES`), `--on tables\|sequences\|functions`. `--for-role`/`--for-roles` names the roles that will create those objects; without it, only objects created by the logged-in user are affected. |
| `azpgaad privileges list` | Effective privileges per role, including through membership and `PUBLIC`: `--level db` (default), `schema`, `table` or `default`. |

### Ownership

| Command | What it does |
|---|---|
| `azpgaad owner list` | Lists the owners of `--database`, its non-system schemas, and their tables, views, materialized views, sequences, functions, procedures and aggregates. |
| `azpgaad owner reassign` | Makes `--to` the owner of the database and everything in its non-system schemas, in one transaction. Objects already owned by `--to` or by `azure*` roles are left alone. Safe to re-run. |

`azpgaad completion bash|zsh|fish|powershell` prints a shell completion script.

## Development

Requires Go 1.21 or later; if yours is older than the version in `go.mod`, it downloads that version automatically.

```sh
go build ./cmd/azpgaad
go test ./...
```

`internal/cli/testdata/scenarios/*.txt` are CLI invocations (plus `!sql` setup/teardown lines). They're recorded against a real server and replayed byte-for-byte in tests (including server warnings and the server version). To re-record after a server or `pgaadauth` change, or when the SQL a command runs changes:

```sh
azpgaad login --server <test-server> --azure --token-file ~/.azpgaad/test.json
export AZPGAAD_TEST_USER_OID="$(az ad signed-in-user show --query id --output tsv)"   # a real Entra user, for role creation
AZPGAAD_RECORD_TOKEN_FILE=~/.azpgaad/test.json go test ./internal/cli -run TestScenarios -record
git diff internal/cli/testdata
```

Emails, GUIDs and server host names returned by the server are replaced with placeholders before recordings are written.

See [Manage Microsoft Entra Roles in Azure Database for PostgreSQL flexible server](https://learn.microsoft.com/en-us/azure/postgresql/security/security-manage-entra-users) for the functions used by the relevant commands.
