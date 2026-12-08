package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/beclab/lldap/clients/go/client"
	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestMigrationModeFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mode")
	if err := writeMigrationMode(path, identityModeUUID); err != nil {
		t.Fatal(err)
	}
	if err := clearMigrationMode(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stale file survives")
	}
	if err := clearMigrationMode(path); err != nil {
		t.Fatal(err)
	}
	if err := writeMigrationMode(path, "garbage"); err == nil {
		t.Fatal("invalid mode written")
	}
	if err := writeMigrationMode(path, identityModeUserID); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "user-id\n" {
		t.Fatalf("%q", b)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatal("temporary files leaked")
	}
}
func TestMigrationNativeUUIDSkipsDatabase(t *testing.T) {
	t.Setenv("HEADSCALE_MIGRATION_DSN", "invalid")
	path := filepath.Join(t.TempDir(), "mode")
	if err := writeMigrationMode(path, identityModeUserID); err != nil {
		t.Fatal(err)
	}
	if err := runIdentityMigration([]string{"--initial-mode=uuid", "--mode-file=" + path}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("UUID path retained or created file")
	}
	for _, mode := range []string{"", "invalid"} {
		if err := runIdentityMigration([]string{"--initial-mode=" + mode, "--mode-file=" + path}); err == nil {
			t.Fatal("invalid initial mode accepted")
		}
	}
}
func TestMigrationRejectsRecreatedAccount(t *testing.T) {
	old, _ := migrationPolicyFixture()
	old.Users[0].CreatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d, e := newIdentityDirectory([]client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID, CreationDate: "2026-02-01T00:00:00Z"}, {ID: "bob", UUID: bobUUID, CreationDate: "2025-01-01T00:00:00Z"}})
	if e != nil {
		t.Fatal(e)
	}
	_, _, e = migrationPlan(migrationSnapshot{Inputs: old, Policy: migrationPolicy{Data: `{"acls":[]}`}}, d)
	if e == nil || !strings.Contains(e.Error(), "generation") {
		t.Fatalf("recreated account not rejected: %v", e)
	}
	for _, detail := range []string{`"alice"`, `lldap_created_at="2026-02-01T00:00:00Z"`, `headscale_created_at="2026-01-01T00:00:00Z"`} {
		if !strings.Contains(e.Error(), detail) {
			t.Fatalf("missing generation diagnostic %s: %v", detail, e)
		}
	}
}

// Opt in with a disposable PostgreSQL DSN. Each case owns an isolated schema.
// Never point this at a production database; tests create and drop that schema.
func migrationTestDB(t *testing.T) (*identityMigrator, migrationSnapshot) {
	t.Helper()
	dsn := os.Getenv("MIGRATION_TEST_DSN")
	if dsn == "" {
		t.Skip("MIGRATION_TEST_DSN unset: PostgreSQL tests not run")
	}
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), SkipDefaultTransaction: true}
	admin, err := gorm.Open(postgres.Open(dsn), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ap, _ := admin.DB()
	t.Cleanup(func() { ap.Close() })
	schema := fmt.Sprintf("migration_test_%d", time.Now().UnixNano())
	if err = admin.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec("DROP SCHEMA " + schema + " CASCADE") })
	db, err := gorm.Open(postgres.Open(dsn+" search_path="+schema), cfg)
	if err != nil {
		t.Fatal(err)
	}
	pool, _ := db.DB()
	t.Cleanup(func() { pool.Close() })
	if err = db.AutoMigrate(&migrationUser{}, &migrationNode{}, &migrationPolicy{}); err != nil {
		t.Fatal(err)
	}
	in, _ := migrationPolicyFixture()
	for i := range in.Users {
		in.Users[i].CreatedAt = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	}
	if err = db.Create(&in.Users).Error; err != nil {
		t.Fatal(err)
	}
	if err = db.Create(&in.Nodes).Error; err != nil {
		t.Fatal(err)
	}
	p := migrationPolicy{Data: `{"acls":[{"action":"accept","src":["alice@"],"dst":["bob@:80"]}],"autoApprovers":{"exitNode":["alice@"]}}`}
	if err = db.Create(&p).Error; err != nil {
		t.Fatal(err)
	}
	d, err := newIdentityDirectory([]client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID, CreationDate: "2026-01-01T00:00:00Z"}, {ID: "bob", UUID: bobUUID, CreationDate: "2026-01-01T00:00:00Z"}})
	if err != nil {
		t.Fatal(err)
	}
	m := &identityMigrator{db: db, confirmTimeout: 4 * time.Second, directoryWait: 50 * time.Millisecond, directory: func(context.Context) (*identityDirectory, error) { return d, nil }}
	if err = m.initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := migrationReadSnapshot(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return m, snapshot
}
func TestMigrationPostgresCommitAndConfirmation(t *testing.T) {
	m, before := migrationTestDB(t)
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUUID {
		t.Fatalf("%s %v", mode, err)
	}
	mode, err = m.confirm(before)
	if err != nil || mode != identityModeUUID {
		t.Fatalf("committed result not recovered: %s %v", mode, err)
	}
	after, err := migrationReadSnapshot(context.Background(), m.db)
	if err != nil {
		t.Fatal(err)
	}
	if after.Inputs.Users[0].Name != "u-"+aliceUUID || after.Inputs.Users[0].ID != before.Inputs.Users[0].ID {
		t.Fatal("identity not preserved")
	}
	var count int64
	m.db.Model(&migrationPolicy{}).Count(&count)
	if count != 2 {
		t.Fatalf("policy history: %d", count)
	}
	var recovery string
	m.db.Raw("SELECT data::text FROM olares_identity_migration WHERE key='completed'").Scan(&recovery)
	if !strings.Contains(recovery, "alice") || !strings.Contains(recovery, "OldPolicyID") {
		t.Fatal("recovery missing")
	}
}
func TestMigrationPostgresRollback(t *testing.T) {
	for _, stage := range []string{"rename", "policy", "completion"} {
		t.Run(stage, func(t *testing.T) {
			m, before := migrationTestDB(t)
			m.afterWrite = func(s string) error {
				if s == stage {
					return errors.New("injected failure")
				}
				return nil
			}
			mode, err := m.migrate(context.Background())
			if err != nil || mode != identityModeUserID {
				t.Fatalf("%s %v", mode, err)
			}
			after, err := migrationReadSnapshot(context.Background(), m.db)
			if err != nil {
				t.Fatal(err)
			}
			if after.Policy.ID != before.Policy.ID || after.Inputs.Users[0].Name != "alice" {
				t.Fatal("partial writes survived rollback")
			}
			done, err := m.completed(context.Background(), m.db)
			if err != nil || done {
				t.Fatalf("false completion: %v %v", done, err)
			}
			m.afterWrite = nil
			mode, err = m.migrate(context.Background())
			if err != nil || mode != identityModeUUID {
				t.Fatalf("retry blocked by failure diagnostic: %s %v", mode, err)
			}
		})
	}
}
func TestMigrationPostgresDirectoryFailure(t *testing.T) {
	m, _ := migrationTestDB(t)
	m.directory = func(context.Context) (*identityDirectory, error) { return nil, errors.New("unavailable") }
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUserID {
		t.Fatalf("%s %v", mode, err)
	}
}
func TestMigrationPostgresUnknownMarker(t *testing.T) {
	m, _ := migrationTestDB(t)
	m.db.Exec(`INSERT INTO olares_identity_migration(key,version,data) VALUES ('completed',99,'{}')`)
	if _, err := m.completed(context.Background(), m.db); err == nil {
		t.Fatal("unknown completion accepted")
	}
}
func TestMigrationPostgresOutstandingTransactionBlocks(t *testing.T) {
	m, before := migrationTestDB(t)
	tx, err := m.beginLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = m.confirm(before); err == nil {
		t.Fatal("outstanding transaction ignored")
	}
	tx.Rollback()
	mode, err := m.confirm(before)
	if err != nil || mode != identityModeUserID {
		t.Fatalf("%s %v", mode, err)
	}
}

func TestMigrationPostgresCommitAcknowledgementLost(t *testing.T) {
	m, _ := migrationTestDB(t)
	m.commit = func(tx *gorm.DB) error {
		if err := tx.Commit().Error; err != nil {
			return err
		}
		return errors.New("commit response lost")
	}
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUUID {
		t.Fatalf("committed migration misclassified: %s %v", mode, err)
	}
}
func TestMigrationPostgresCommitNotApplied(t *testing.T) {
	m, _ := migrationTestDB(t)
	m.commit = func(tx *gorm.DB) error {
		if err := tx.Rollback().Error; err != nil {
			return err
		}
		return errors.New("connection lost before commit")
	}
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUserID {
		t.Fatalf("rolled back migration misclassified: %s %v", mode, err)
	}
}
func TestMigrationSnapshotIgnoresVolatileFields(t *testing.T) {
	old, _ := migrationPolicyFixture()
	before, err := old.canonical()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old.Nodes[0].UpdatedAt = now
	after, err := old.canonical()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("volatile fields change precheck inputs")
	}
	old.Nodes[0].UserID = &old.Users[1].ID
	after, err = old.canonical()
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(before, after) {
		t.Fatal("node ownership change ignored")
	}
}

func TestMigrationPostgresMissingPolicyDefers(t *testing.T) {
	m, _ := migrationTestDB(t)
	if err := m.db.Exec("DELETE FROM policies").Error; err != nil {
		t.Fatal(err)
	}
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUserID {
		t.Fatalf("missing policy did not safely defer: %s %v", mode, err)
	}
	done, err := m.completed(context.Background(), m.db)
	if err != nil || done {
		t.Fatalf("%v %v", done, err)
	}
}

func TestMigrationPostgresInputChangesDefer(t *testing.T) {
	for _, change := range []string{
		`UPDATE nodes SET user_id=2 WHERE id=1`,
		`UPDATE policies SET data='{"acls":[]}'`,
		`UPDATE users SET updated_at=now() WHERE id=1`,
		`INSERT INTO users(id,name,created_at,updated_at) VALUES (3,'charlie',now(),now())`,
	} {
		t.Run(change, func(t *testing.T) {
			m, _ := migrationTestDB(t)
			readDirectory := m.directory
			m.directory = func(ctx context.Context) (*identityDirectory, error) {
				if err := m.db.Exec(change).Error; err != nil {
					t.Fatal(err)
				}
				return readDirectory(ctx)
			}
			mode, err := m.migrate(context.Background())
			if err != nil || mode != identityModeUserID {
				t.Fatalf("unwritten stale plan must safely defer: %q %v", mode, err)
			}
			done, err := m.completed(context.Background(), m.db)
			if err != nil || done {
				t.Fatalf("unexpected completion: %v %v", done, err)
			}
			var name string
			if err := m.db.Raw("SELECT name FROM users WHERE id=1").Scan(&name).Error; err != nil || name != "alice" {
				t.Fatalf("unexpected rename: %q %v", name, err)
			}
		})
	}
}
func TestMigrationPostgresChangedIdentityCannotDefer(t *testing.T) {
	m, before := migrationTestDB(t)
	if err := m.db.Exec("UPDATE users SET name=? WHERE id=1", "u-"+aliceUUID).Error; err != nil {
		t.Fatal(err)
	}
	if mode, err := m.confirmUnwritten(before); err == nil || mode != "" {
		t.Fatalf("partial UUID state allowed: %q %v", mode, err)
	}
}
func TestMigrationPostgresWrittenOutcomeRemainsStrict(t *testing.T) {
	m, before := migrationTestDB(t)
	if err := m.db.Exec(`UPDATE nodes SET user_id=2 WHERE id=1`).Error; err != nil {
		t.Fatal(err)
	}
	if mode, err := m.confirm(before); err == nil || mode != "" {
		t.Fatalf("uncertain written outcome accepted changed inputs: %q %v", mode, err)
	}
}
func TestMigrationPostgresPolicyModePrecheck(t *testing.T) {
	m, _ := migrationTestDB(t)
	t.Setenv("HEADSCALE_MIGRATION_DSN", m.db.Dialector.(*postgres.Dialector).Config.DSN)
	path := filepath.Join(t.TempDir(), "mode")
	for _, mode := range []string{"", "unknown", "file"} {
		t.Run(mode, func(t *testing.T) {
			err := runIdentityMigration([]string{"--initial-mode=user-id", "--policy-mode=" + mode, "--mode-file=" + path})
			if mode != "file" {
				if err == nil {
					t.Fatal("unknown configuration accepted")
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("unknown mode generated file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "user-id\n" {
				t.Fatalf("%q %v", data, err)
			}
			done, err := m.completed(context.Background(), m.db)
			if err != nil || done {
				t.Fatalf("file policy migrated: %v %v", done, err)
			}
		})
	}
}
func TestMigrationPostgresRealStatementTimeout(t *testing.T) {
	m, before := migrationTestDB(t)
	if err := m.db.Exec(`CREATE FUNCTION slow_identity_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(5); RETURN NEW; END $$;
 CREATE TRIGGER slow_identity_update BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION slow_identity_update();`).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	start := time.Now()
	mode, err := m.migrate(ctx)
	if err != nil || mode != identityModeUserID {
		t.Fatalf("real SQL deadline failed to rollback: %q %v", mode, err)
	}
	if ctx.Err() != context.DeadlineExceeded {
		t.Fatal("deadline not exercised")
	}
	var stage string
	if err := m.db.Raw("SELECT data->>'stage' FROM olares_identity_migration WHERE key='failure'").Scan(&stage).Error; err != nil || stage != "rename" {
		t.Fatalf("timeout did not reach the real UPDATE: stage=%q err=%v", stage, err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("SQL timeout did not bound execution")
	}
	after, err := migrationReadSnapshot(context.Background(), m.db)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("partial update survived: %v", err)
	}
}

func TestMigrationPostgresChangedPolicyCannotReferenceUnknownIdentity(t *testing.T) {
	m, before := migrationTestDB(t)
	if err := m.db.Exec(`UPDATE policies SET data='{"acls":[{"action":"accept","src":["unknown@"],"dst":["*:80"]}]}'`).Error; err != nil {
		t.Fatal(err)
	}
	if mode, err := m.confirmUnwritten(before); err == nil || mode != "" {
		t.Fatalf("unverifiable changed policy allowed: %q %v", mode, err)
	}
}

func TestMigrationPostgresMissingRequiredColumns(t *testing.T) {
	for _, tc := range []struct{ table, column string }{
		{"users", "provider_identifier"},
		{"users", "provider"},
		{"users", "email"},
		{"users", "created_at"},
		{"nodes", "user_id"},
		{"policies", "data"},
	} {
		t.Run(tc.table+"."+tc.column, func(t *testing.T) {
			m, before := migrationTestDB(t)
			if err := m.db.Exec("ALTER TABLE " + tc.table + " DROP COLUMN " + tc.column).Error; err != nil {
				t.Fatal(err)
			}
			// Reconnect as a newly started migrator would. Reusing the fixture's
			// prepared SELECT cache can fail for the wrong reason (SQLSTATE 0A000).
			dsn := m.db.Dialector.(*postgres.Dialector).Config.DSN
			fresh, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), SkipDefaultTransaction: true})
			if err != nil {
				t.Fatal(err)
			}
			pool, err := fresh.DB()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pool.Close() })
			m.db = fresh
			m.directory = func(context.Context) (*identityDirectory, error) {
				t.Fatal("schema failure reached directory precheck")
				return nil, errors.New("unexpected directory call")
			}
			assertMissing := func(mode string, err error) {
				t.Helper()
				var pgerr *pgconn.PgError
				if mode != "" || !errors.As(err, &pgerr) || pgerr.Code != "42703" || !strings.Contains(pgerr.Message, tc.column) {
					t.Fatalf("expected undefined column %s, got mode=%q error=%v", tc.column, mode, err)
				}
			}
			mode, err := m.migrate(context.Background())
			assertMissing(mode, err)
			// Neither strict written-outcome confirmation nor unwritten fallback
			// may infer user-ID from a snapshot with missing inputs.
			mode, err = m.confirm(before)
			assertMissing(mode, err)
			mode, err = m.confirmUnwritten(before)
			assertMissing(mode, err)
			t.Setenv("HEADSCALE_MIGRATION_DSN", dsn)
			path := filepath.Join(t.TempDir(), "mode")
			err = runIdentityMigration([]string{"--initial-mode=user-id", "--policy-mode=database", "--mode-file=" + path})
			assertMissing("", err)
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("unsafe mode file: %v", err)
			}
			done, err := m.completed(context.Background(), m.db)
			if err != nil || done {
				t.Fatalf("unexpected completion: %v %v", done, err)
			}
			var names []string
			if err := m.db.Table("users").Order("id").Pluck("name", &names).Error; err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(names, []string{"alice", "bob"}) {
				t.Fatalf("users changed: %v", names)
			}
			var count int64
			if err := m.db.Table("policies").Count(&count).Error; err != nil || count != 1 {
				t.Fatalf("policy history changed: %d %v", count, err)
			}
		})
	}
}

func TestMigrationPolicyUUIDServerRoundTrip(t *testing.T) {
	in, _ := migrationPolicyFixture()
	for i := range in.Users {
		in.Users[i].CreatedAt = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	}
	d, err := newIdentityDirectory([]client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID, CreationDate: "2026-01-01T00:00:00Z"}, {ID: "bob", UUID: bobUUID, CreationDate: "2026-01-01T00:00:00Z"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{
		`{"groups":{"group:people":["alice@"]}}`,
		`{"tagOwners":{"tag:service":["alice@"]}}`,
		`{"acls":[{"action":"accept","src":["alice@"],"dst":["bob@:80"]}]}`,
		`{"ssh":[{"action":"accept","src":["alice@"],"dst":["bob@"],"users":["root"]}]}`,
		`{"grants":[{"src":["alice@"],"dst":["bob@"],"ip":["tcp:80"]}]}`,
		`{"autoApprovers":{"routes":{"0.0.0.0/0":["alice@"],"::/0":["bob@"]},"exitNode":["alice@"]}}`,
	} {
		t.Run(policy, func(t *testing.T) {
			changes, raw, err := migrationPlan(migrationSnapshot{Inputs: in, Policy: migrationPolicy{Data: policy}}, d)
			if err != nil {
				t.Fatal(err)
			}
			if len(changes) != 2 {
				t.Fatal("unexpected migration user count")
			}
			read, err := translatePolicy(raw, d.mapping(false))
			if err != nil {
				t.Fatalf("UUID server cannot read migration output: %v", err)
			}
			var want, got any
			if err = json.Unmarshal([]byte(policy), &want); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal([]byte(read), &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("round trip changed policy: %s", read)
			}
			withAdmin := strings.ReplaceAll(policy, "alice@", "admin@")
			if _, _, err := migrationPlan(migrationSnapshot{Inputs: in, Policy: migrationPolicy{Data: withAdmin}}, d); err == nil || !strings.Contains(err.Error(), `unmapped policy identity "admin"`) {
				t.Fatalf("admin reference not rejected: %v", err)
			}
		})
	}
}

func TestMigrationPostgresAdminPolicyDefers(t *testing.T) {
	m, _ := migrationTestDB(t)
	if err := m.db.Exec(`UPDATE policies SET data='{"acls":[{"action":"accept","src":["admin@","alice@"],"dst":["bob@:80"]}]}'`).Error; err != nil {
		t.Fatal(err)
	}
	before, err := migrationReadSnapshot(context.Background(), m.db)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUserID {
		t.Fatalf("admin policy did not defer: %q %v", mode, err)
	}
	after, err := migrationReadSnapshot(context.Background(), m.db)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("deferred migration changed business data: %v", err)
	}
	done, err := m.completed(context.Background(), m.db)
	if err != nil || done {
		t.Fatalf("unexpected completion: %v %v", done, err)
	}
	var reason string
	if err := m.db.Raw("SELECT data->>'reason' FROM olares_identity_migration WHERE key='failure'").Scan(&reason).Error; err != nil || !strings.Contains(reason, `unmapped policy identity "admin"`) {
		t.Fatalf("missing admin diagnostic: %q %v", reason, err)
	}
}

func TestMigrationPostgresUnexpectedAdminUserDefers(t *testing.T) {
	m, _ := migrationTestDB(t)
	// Unexpected persisted users are not exempted just because LLDAP has a
	// bootstrap account with the same name.
	if err := m.db.Create(&migrationUser{Model: gorm.Model{ID: 3}, Name: "admin"}).Error; err != nil {
		t.Fatal(err)
	}
	before, err := migrationReadSnapshot(context.Background(), m.db)
	if err != nil {
		t.Fatal(err)
	}
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUserID {
		t.Fatalf("unexpected user did not defer: %q %v", mode, err)
	}
	after, err := migrationReadSnapshot(context.Background(), m.db)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("business data changed: %v", err)
	}
	done, err := m.completed(context.Background(), m.db)
	if err != nil || done {
		t.Fatalf("unexpected completion: %v %v", done, err)
	}
	var reason string
	if err := m.db.Raw("SELECT data->>'reason' FROM olares_identity_migration WHERE key='failure'").Scan(&reason).Error; err != nil || !strings.Contains(reason, `account "admin" absent from LLDAP business accounts`) {
		t.Fatalf("missing diagnostic: %q %v", reason, err)
	}
}

func TestMigrationPostgresDeferredLogAndTimestampDiagnostic(t *testing.T) {
	m, _ := migrationTestDB(t)
	if err := m.db.Exec("UPDATE users SET created_at='2025-01-01T00:00:00Z' WHERE name='alice'").Error; err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	mode, err := m.migrate(context.Background())
	if err != nil || mode != identityModeUserID {
		t.Fatalf("fallback changed: %q %v", mode, err)
	}
	for _, detail := range []string{"status=deferred", "stage=identity-precheck", "effective=user-id", "retry=next-pod-start", "alice", "lldap_created_at", "headscale_created_at"} {
		if !strings.Contains(output.String(), detail) {
			t.Fatalf("missing log field %q: %s", detail, output.String())
		}
	}
	var reason string
	if err := m.db.Raw("SELECT data->>'reason' FROM olares_identity_migration WHERE key='failure'").Scan(&reason).Error; err != nil {
		t.Fatal(err)
	}
	for _, detail := range []string{`lldap_created_at="2026-01-01T00:00:00Z"`, `headscale_created_at="2025-01-01T00:00:00Z"`} {
		if !strings.Contains(reason, detail) {
			t.Fatalf("missing persisted timestamp %s: %s", detail, reason)
		}
	}
}

func TestMigrationConfirmationRetryClassification(t *testing.T) {
	for _, code := range []string{"55P03", "57014", "57P01", "08006"} {
		if !retryableMigrationConfirmation(fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: code})) {
			t.Fatalf("transient code not retryable: %s", code)
		}
	}
	if !retryableMigrationConfirmation(fmt.Errorf("wrapped: %w", io.ErrUnexpectedEOF)) {
		t.Fatal("disconnect not retryable")
	}
	for _, err := range []error{errors.New("invalid migration completion record"), errors.New("migration outcome uncertain: database inputs changed"), &pgconn.PgError{Code: "42703"}, &pgconn.PgError{Code: "42501"}} {
		if retryableMigrationConfirmation(err) {
			t.Fatalf("permanent error retryable: %v", err)
		}
	}
}
func TestMigrationPostgresCommitConfirmationBudget(t *testing.T) {
	m, before := migrationTestDB(t)
	// A conflicting transaction keeps the outcome unverifiable. The wait and
	// retry delay must share the budget, not restart it on each attempt.
	tx, err := m.beginLocked(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	m.confirmTimeout = 2500 * time.Millisecond
	start := time.Now()
	mode, err := m.confirmCommit(before)
	if err == nil || mode != "" {
		t.Fatalf("unknown outcome guessed: %q %v", mode, err)
	}
	if time.Since(start) > 3500*time.Millisecond {
		t.Fatal("confirmation exceeded shared budget")
	}
}
