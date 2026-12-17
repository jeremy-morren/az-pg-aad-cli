# azpgaad

Manage Microsoft Entra (Azure AD) roles and privileges on **Azure Database for PostgreSQL flexible server** from the command line. It ships as a single static binary with no runtime dependencies: neither psql nor libpq is required.

- Create, relabel and drop Entra principals (`pgaadauth`), and list them.
- Grant and revoke role memberships, and database, schema, table and default privileges; change owners.
- Describe the desired state in JSON and let `apply` make it so, as a diff (`--prune` removes what isn't listed).
- Report the current state as JSON, e.g. as a deployment output.
- Built for scripts: JSON output with `--query`, `--dry-run` checked by the server, the SQL echoed or written to a file, `--warnings-as-errors`, and stable exit codes.
- Works as a non-superuser Azure administrator: it joins the owners of objects temporarily where PostgreSQL requires it.

**[Full documentation: DOCS.md](DOCS.md)**, and `azpgaad <command> --help`.

## Install

```sh
curl --fail --silent --show-error --location "https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.sh" | sh
```

```powershell
(Invoke-WebRequest -UseBasicParsing 'https://raw.githubusercontent.com/jeremy-morren/az-pg-aad-cli/main/download.ps1').Content | Invoke-Expression
```

Options (pinning a version, `cmd.exe`, attestation checks) are in [DOCS.md](DOCS.md#installation), and binaries are on [Releases](https://github.com/jeremy-morren/az-pg-aad-cli/releases).

## Example

```sh
export PGAADTOKENFILE="$(mktemp)"
azpgaad login --server myserver --azure      # or set PGAADSERVER in CI: no token file

cat > state.json <<'EOF'
{"principals": [
  {"name": "my-app", "oid": "00000000-0000-0000-0000-000000000000", "type": "service",
   "roles": ["pg_read_all_data", "pg_write_all_data"],
   "databases": {"appdb": ["CONNECT"]}}
]}
EOF
azpgaad apply --spec @state.json --dry-run              # what would change, checked by the server
azpgaad apply --spec @state.json --prune revoke --yes   # make it so, revoking what isn't listed
azpgaad report --database appdb --output json           # the resulting state
```

Built on Microsoft's [Manage Microsoft Entra roles](https://learn.microsoft.com/en-us/azure/postgresql/security/security-manage-entra-users) documentation.

## License

Available under the [MIT](./LICENSE) License.
