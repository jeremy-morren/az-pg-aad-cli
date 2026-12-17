package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremy-morren/az-pg-aad-cli/internal/pg"
	"github.com/jeremy-morren/az-pg-aad-cli/internal/pg/recorder"
)

const testOID = "0e3a1b2c-4d5e-6f70-8192-a3b4c5d6e7f8"

func TestParseApplySpecObjectForm(t *testing.T) {
	spec, err := parseApplySpec([]byte(`{"principals":[{"name":"api","oid":"` + testOID + `","type":"service",
		"databases":{"app":{"privileges":["connect"],"schemas":{"*":["usage"],"audit":["all"]},
		  "defaultPrivileges":[{"on":"tables","privileges":["all privileges"],"forRoles":["mig","mig"]},
		                       {"on":"sequences","privileges":["usage"],"forRoles":["mig"],"schemas":["s","s"]}]},
		  "other":["temp"]}}],
		"databases":{"app":{"owner":"mig"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	app := spec.Principals[0].Databases["app"]
	d := *app.DefaultPrivileges
	if strings.Join(app.Privileges, ",") != "CONNECT" || strings.Join(app.Schemas["*"], ",") != "USAGE" ||
		strings.Join(app.Schemas["audit"], ",") != "USAGE,CREATE" ||
		strings.Join(d[0].Privileges, ",") != "SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER" ||
		strings.Join(d[0].ForRoles, ",") != "mig" || strings.Join(d[1].Schemas, ",") != "s" ||
		strings.Join(spec.Principals[0].Databases["other"].Privileges, ",") != "TEMPORARY" ||
		spec.Databases["app"].Owner != "mig" {
		t.Fatalf("%+v %+v", app, d)
	}
	if got := spec.specDatabases(); strings.Join(got, ",") != "app,other" {
		t.Fatalf("specDatabases: %v", got)
	}
	// Leaving schemas/defaultPrivileges out leaves them unmanaged; {} and [] manage "none".
	spec, _ = parseApplySpec([]byte(`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user",
		"databases":{"x":["CONNECT"],"y":{"schemas":{},"defaultPrivileges":[]}}}]}`))
	if p := spec.Principals[0]; p.managesDB("x") || !p.managesDB("y") {
		t.Fatal("managesDB")
	}

	for _, bad := range []string{
		`{"databases":{"app":{}}}`,
		`{"databases":{"app":{"owner":"x","extra":1}}}`,
		`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user","databases":{"d":{"privileges":[],"tables":{}}}}]}`,
		`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user","databases":{"d":{"schemas":{"*":["SELECT"]}}}}]}`,
		`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user","databases":{"d":{"defaultPrivileges":[{"on":"tables","privileges":["SELECT"]}]}}}]}`,
		`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user","databases":{"d":{"defaultPrivileges":[{"on":"views","privileges":["SELECT"],"forRoles":["m"]}]}}}]}`,
		`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user","databases":{"d":{"defaultPrivileges":[{"on":"tables","privileges":["SELECT"],"forRoles":["m"],"schemas":["*"]}]}}}]}`,
		`{"principals":[{"name":"a","oid":"` + testOID + `","type":"user","databases":{"d":null}}]}`,
	} {
		if _, err := parseApplySpec([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestPlanDatabase(t *testing.T) {
	spec, err := parseApplySpec([]byte(`{"principals":[
		{"name":"mig","oid":"` + testOID + `","type":"service","databases":{"app":{"schemas":{"*":["ALL"]}}}},
		{"name":"api","oid":"` + testOID + `","type":"service","databases":{"app":{"schemas":{"*":["USAGE"]},
		  "defaultPrivileges":[{"on":"tables","privileges":["SELECT"],"forRoles":["mig"]}]}}}],
		"databases":{"app":{"owner":"mig"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) *string { return &s }
	dst := &dbState{
		owner:   "admin",
		schemas: []namedOwner{{"public", "pg_database_owner"}, {"sales", "admin"}},
		schemaGrants: map[string]map[string][]string{
			"api":  {"sales": {"CREATE", "USAGE"}},
			"gone": {"sales": {"USAGE"}},
		},
		defaults: []defaultACL{
			{Owner: "mig", ObjectType: "tables", Grantee: "api", Privileges: []string{"INSERT", "SELECT"}},
			{Owner: "mig", Schema: str("sales"), ObjectType: "sequences", Grantee: "gone", Privileges: []string{"USAGE"}},
			{Owner: "gone", ObjectType: "tables", Grantee: "api", Privileges: []string{"SELECT"}},
		},
		objectGrants: []objectGrant{{Role: "gone", Schema: "sales", Kind: "tables"}},
		objects: []ownedObject{
			{Type: "database", Name: "app", Owner: "admin"},
			{Type: "schema", Schema: str("public"), Name: "public", Owner: "pg_database_owner"},
			{Type: "schema", Schema: str("sales"), Name: "sales", Owner: "admin"},
			{Type: "table", Schema: str("sales"), Name: "orders", Owner: "mig"},
		},
	}
	plan := func(prune bool) (string, []string) {
		changes, need, err := planDatabase(spec, "app", dst, prune, []string{"gone"})
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, c := range changes {
			lines = append(lines, c.Op+" "+c.Principal+" | "+c.SQL)
		}
		return strings.Join(lines, "\n"), need
	}

	// mig owns every schema once the owner changes, so it needs no schema grants; api gets
	// USAGE where it lacks it and its default privileges.
	got, need := plan(false)
	want := `~ mig | ALTER DATABASE "app" OWNER TO "mig"
~ mig | ALTER SCHEMA "public" OWNER TO "mig"
~ mig | ALTER SCHEMA "sales" OWNER TO "mig"
+ api | GRANT USAGE ON SCHEMA "public" TO "api"`
	if got != want {
		t.Fatalf("no prune:\n%s\nwant:\n%s", got, want)
	}
	if strings.Join(need, ",") != "mig,admin,pg_database_owner" { // first appearance, not sorted
		t.Fatalf("need %v", need)
	}

	// --prune: extras of managed principals, and everything of unlisted ones, including
	// the default privileges they defined.
	got, _ = plan(true)
	for _, s := range []string{
		`- api | REVOKE CREATE ON SCHEMA "sales" FROM "api"`,
		`- api | ALTER DEFAULT PRIVILEGES FOR ROLE "mig" REVOKE INSERT ON TABLES FROM "api"`,
		`- gone | REVOKE ALL ON SCHEMA "sales" FROM "gone"`,
		`- gone | REVOKE ALL ON ALL TABLES IN SCHEMA "sales" FROM "gone"`,
		`- gone | ALTER DEFAULT PRIVILEGES FOR ROLE "mig" IN SCHEMA "sales" REVOKE ALL ON SEQUENCES FROM "gone"`,
		`- gone | ALTER DEFAULT PRIVILEGES FOR ROLE "gone" REVOKE ALL ON TABLES FROM "api"`,
	} {
		if !strings.Contains(got, s) {
			t.Fatalf("prune: missing\n%s\nin\n%s", s, got)
		}
	}
	// A schema named in the spec must exist.
	spec.Principals[1].Databases["app"].Schemas = map[string][]string{"nope": {"USAGE"}}
	if _, _, err := planDatabase(spec, "app", dst, false, nil); err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Fatalf("missing schema: %v", err)
	}
}

// warningReplay is one role grant in a transaction, during which the server warns.
func warningReplay(outcome string) []recorder.Entry {
	return []recorder.Entry{
		{DB: "postgres", Op: "connect", Version: 160004},
		{DB: "postgres", Op: "begin"},
		{DB: "postgres", Op: "exec", SQL: `GRANT "r" TO "a"`,
			Warnings: []*pg.Error{{Code: "01007", Message: `no privileges were granted for "r"`}}},
		{DB: "postgres", Op: outcome},
	}
}

func TestServerWarnings(t *testing.T) {
	args := []string{"role", "grant", "--name", "a", "--role", "r", "--query", "statements[0]"}
	code, out, errs := runReplay(t, warningReplay("commit"), args...)
	if code != ExitOK || out == "" || !strings.Contains(errs, "azpgaad: warning: server: no privileges were granted") ||
		!strings.Contains(errs, "PostgreSQL 16 and later (this server is 16.4)") {
		t.Fatalf("default: exit %d out %q err %s", code, out, errs)
	}
	code, out, errs = runReplay(t, warningReplay("commit"), append(args, "--errors-only")...)
	if code != ExitOK || out == "" || errs != "" {
		t.Fatalf("--errors-only: exit %d out %q err %q", code, out, errs)
	}
	code, out, errs = runReplay(t, warningReplay("rollback"), append(args, "--warnings-as-errors", "--errors-only")...)
	if code != ExitError || out != "" || !strings.HasPrefix(errs, "azpgaad: error: ") || !strings.Contains(errs, "(--warnings-as-errors)") {
		t.Fatalf("--warnings-as-errors: exit %d out %q err %q", code, out, errs)
	}
}

func TestWarnFlags(t *testing.T) {
	var out, errb bytes.Buffer
	a := testApp(&out, &errb, "")
	if err := a.warn("w"); err != nil || errb.String() != "azpgaad: warning: w\n" {
		t.Fatalf("%v %q", err, errb.String())
	}
	errb.Reset()
	a.globals.errorsOnly = true
	a.info("i")
	if err := a.warn("w"); err != nil || errb.Len() != 0 {
		t.Fatalf("--errors-only: %v %q", err, errb.String())
	}
	a.globals.warningsAsErrors = true
	if err := a.warn("w"); err == nil || err.Error() != "w (--warnings-as-errors)" {
		t.Fatalf("--warnings-as-errors: %v", err)
	}
	// Before PostgreSQL 15, PUBLIC can create in schema public.
	if err := a.warnPublicSchemaCreate(140011, "d"); err == nil || !strings.Contains(err.Error(), "PostgreSQL 14.11") {
		t.Fatalf("pg14: %v", err)
	}
	if a.warnPublicSchemaCreate(150000, "d") != nil || a.warnPublicSchemaCreate(0, "d") != nil {
		t.Fatal("pg15 or unknown should not warn")
	}
}

func TestServerVersions(t *testing.T) {
	for in, want := range map[string]int{"16.4": 160004, "17.2 (Debian 17.2-1)": 170002, "18beta1": 180000, "9.6.24": 0, "": 0} {
		if got := pg.ParseServerVersion(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
	w := &pg.Error{Code: "01007"}
	if h := warningHint(150004, w); !strings.Contains(h, "membership of the owner is enough") {
		t.Errorf("15: %s", h)
	}
	if h := warningHint(0, w); strings.Contains(h, "PostgreSQL") {
		t.Errorf("unknown version: %s", h)
	}
	if warningHint(160000, &pg.Error{Code: "01000"}) != "" {
		t.Error("other warnings get no hint")
	}
}

func TestEchoFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "changes.sql")
	os.WriteFile(f, []byte("-- earlier\n"), 0o600)
	entries := []recorder.Entry{{DB: "postgres", Op: "connect"}, {DB: "postgres", Op: "begin"},
		{DB: "postgres", Op: "exec", SQL: `GRANT "r" TO "a"`}, {DB: "postgres", Op: "commit"}}
	code, _, errs := runReplay(t, entries, "role", "grant", "--name", "a", "--role", "r", "--echo-file", f)
	b, _ := os.ReadFile(f)
	if code != ExitOK || errs != "" || string(b) != "-- earlier\n-- [postgres]\nBEGIN;\nGRANT \"r\" TO \"a\";\nCOMMIT;\n" {
		t.Fatalf("exit %d err %q file %q", code, errs, b)
	}
}

func TestReport(t *testing.T) {
	entries := append(serverInfoReplay().Remaining(),
		recorder.Entry{DB: "postgres", Op: "query", SQL: sqlDatabases,
			Result: json.RawMessage(`{"columns":["name","owner"],"rows":[["appdb","mig"],["postgres","azure_pg_admin"]]}`)},
		recorder.Entry{DB: "postgres", Op: "query", SQL: sqlPrincipals, Args: json.RawMessage(`[false,[]]`),
			Result: json.RawMessage(`{"columns":["name","type","objectid","tenantid","ismfa","isadmin"],"rows":[["app","service","o","t",false,false],["aad_x","user","o","t",false,false]]}`)},
		recorder.Entry{DB: "postgres", Op: "query", SQL: sqlRoles, Args: json.RawMessage(`[false,null]`),
			Result: json.RawMessage(`{"columns":["rolename","memberof","dbprivileges","aadname","aadtype","aadobjectid","aadtenantid","aadisadmin"],"rows":[["app",null,null,"app","service","o","t",false]]}`)},
	)
	code, out, errs := runReplay(t, entries, "report", "--output", "jsonc", "--query", "{major: server.major, owners: databases[].owner, principals: principals[].name, roles: roles[].roleName}")
	if want := `{"major":16,"owners":["mig","azure_pg_admin"],"principals":["app"],"roles":["app"]}` + "\n"; code != ExitOK || out != want {
		t.Fatalf("exit %d out %q err %s", code, out, errs)
	}
}

// Role names that come from the server keep the server's order: recordings replace emails
// with placeholders, which would sort differently on replay than the real names did.
func TestServerRoleOrderIsKept(t *testing.T) {
	str := func(s string) *string { return &s }
	objs := []ownedObject{
		{Type: "database", Name: "d", Owner: "zoe@example.com"},
		{Type: "schema", Schema: str("s"), Name: "s", Owner: "al@example.com"},
		{Type: "table", Schema: str("s"), Name: "t", Owner: "zoe@example.com"},
		{Type: "table", Schema: str("s"), Name: "u", Owner: "azure_pg_admin"},
	}
	todo, roles := reassignPlan(objs, "mig")
	if len(todo) != 3 || strings.Join(roles, ",") != "mig,zoe@example.com,al@example.com" {
		t.Fatalf("todo %d roles %v", len(todo), roles)
	}
}

// Azure-managed schemas (pgbouncer, when the built-in PgBouncer is enabled, owned by
// azuresu) aren't part of "*" or of what --prune revokes; naming one still targets it.
func TestAzureManagedSchemasAreLeftOut(t *testing.T) {
	spec, err := parseApplySpec([]byte(`{"principals":[
		{"name":"mig","oid":"` + testOID + `","type":"service","databases":{"postgres":{"schemas":{"*":["CREATE"]}}}},
		{"name":"pool","oid":"` + testOID + `","type":"service","databases":{"postgres":{"schemas":{"pgbouncer":["USAGE"]}}}}],
		"databases":{"postgres":{"owner":"mig"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) *string { return &s }
	dst := &dbState{
		owner:   "admin",
		schemas: []namedOwner{{"pgbouncer", "azuresu"}, {"public", "azure_pg_admin"}, {"app", "admin"}},
		schemaGrants: map[string]map[string][]string{
			"mig":  {"pgbouncer": {"USAGE"}},
			"gone": {"pgbouncer": {"USAGE"}, "app": {"USAGE"}},
		},
		objectGrants: []objectGrant{{Role: "gone", Schema: "pgbouncer", Kind: "routines"}},
		objects: []ownedObject{
			{Type: "schema", Schema: str("pgbouncer"), Name: "pgbouncer", Owner: "azuresu"},
			{Type: "function", Schema: str("pgbouncer"), Name: "get_auth", Args: str("text"), Owner: "azuresu"},
			{Type: "schema", Schema: str("app"), Name: "app", Owner: "admin"},
		},
	}
	changes, _, err := planDatabase(spec, "postgres", dst, true, []string{"gone"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range changes {
		lines = append(lines, c.SQL)
	}
	got := strings.Join(lines, "\n")
	want := `ALTER SCHEMA "app" OWNER TO "mig"
GRANT CREATE ON SCHEMA "public" TO "mig"
GRANT USAGE ON SCHEMA "pgbouncer" TO "pool"
REVOKE ALL ON SCHEMA "app" FROM "gone"`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}

	// The commands' default "every non-system schema" leaves pgbouncer out too.
	entries := []recorder.Entry{
		{DB: "postgres", Op: "connect"},
		{DB: "postgres", Op: "query", SQL: sqlSchemas, Args: json.RawMessage(`[false]`),
			Result: json.RawMessage(`{"columns":["name","owner"],"rows":[["app","me"],["pgbouncer","azuresu"],["public","azure_pg_admin"]]}`)},
		{DB: "postgres", Op: "query", SQL: sqlSchemas, Args: json.RawMessage(`[true]`),
			Result: json.RawMessage(`{"columns":["name","owner"],"rows":[["app","me"],["pgbouncer","azuresu"],["public","azure_pg_admin"]]}`)},
		{DB: "postgres", Op: "query", SQL: sqlMembership, Args: json.RawMessage(`[["me"]]`),
			Result: json.RawMessage(`{"columns":["role","member"],"rows":[["me",true]]}`)},
	}
	code, out, errs := runReplay(t, entries, "schema", "grant", "--name", "x", "--privilege", "USAGE", "--database", "postgres",
		"--dry-run", "--output", "jsonc", "--query", "statements")
	if want := `["GRANT USAGE ON SCHEMA \"app\" TO \"x\"","GRANT USAGE ON SCHEMA \"public\" TO \"x\""]` + "\n"; code != ExitOK || out != want {
		t.Fatalf("exit %d out %q err %s", code, out, errs)
	}
}

// A database an azure* role owns keeps its owner, so the spec's "owner" still gets the
// database privileges the spec lists (and --prune keeps them); a database that is
// transferred doesn't need them.
func TestOwnerOfAzureManagedDatabase(t *testing.T) {
	spec, err := parseApplySpec([]byte(`{"principals":[
		{"name":"pipe","oid":"` + testOID + `","type":"service","databases":{"postgres":["CONNECT","CREATE"],"app":["CONNECT","CREATE"]}}],
		"databases":{"postgres":{"owner":"pipe"},"app":{"owner":"pipe"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	st := &applyState{currentUser: "admin", entra: map[string]entraPrincipal{"pipe": {Name: "pipe"}},
		entraNames: []string{"pipe"}, roles: map[string]*string{"pipe": func() *string { s := testOID; return &s }()},
		memberOf: map[string][]string{},
		dbPrivs:  map[string]map[string][]string{"pipe": {"postgres": {"CONNECT"}, "app": {"CONNECT"}}},
		dbOwners: map[string]string{"postgres": "azure_pg_admin", "app": "admin"}}
	var out, errb bytes.Buffer
	plan, err := testApp(&out, &errb, "").planApply(spec, st, "drop", "error", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range plan.changes {
		lines = append(lines, c.SQL)
	}
	// postgres: CREATE granted, CONNECT kept. app: pipe will own it, so nothing is granted,
	// and its explicit CONNECT is left alone (not revoked before the transfer).
	want := `GRANT CREATE ON DATABASE "postgres" TO "pipe"`
	if got := strings.Join(lines, "\n"); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(errb.String(), "database postgres is owned by azure_pg_admin (Azure-managed), so it keeps that owner") ||
		strings.Contains(errb.String(), "database app") {
		t.Fatalf("stderr: %s", errb.String())
	}
}
