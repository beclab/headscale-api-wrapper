package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/jackc/pgx/v5/pgconn"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const migrationVersion = 1

type migrationRename struct {
	ID      uint
	OldName string
	NewName string
}
type migrationRecovery struct {
	Users       []migrationRename
	OldPolicyID uint
	NewPolicyID uint
}
type migrationSnapshot struct {
	Inputs migrationPolicyInputs
	Policy migrationPolicy
}
type identityMigrator struct {
	db             *gorm.DB
	confirmTimeout time.Duration
	directoryWait  time.Duration
	directory      func(context.Context) (*identityDirectory, error)
	// Used by fault injection tests; production leaves this nil.
	afterWrite func(string) error
	commit     func(*gorm.DB) error
}

func runIdentityMigration(args []string) (resultErr error) {
	flags := flag.NewFlagSet("migrate-identity", flag.ContinueOnError)
	mode := flags.String("initial-mode", os.Getenv("HEADSCALE_IDENTITY_MODE"), "initial identity mode from Secret")
	file := flags.String("mode-file", "/var/run/headscale-identity/mode", "shared mode file")
	policyMode := flags.String("policy-mode", "", "deployed policy mode: database migrates; file safely skips")
	budget := flags.Duration("timeout", 60*time.Second, "migration attempt budget")
	confirmation := flags.Duration("confirm-timeout", 10*time.Second, "independent outcome confirmation budget")
	ldapWait := flags.Duration("directory-wait", 15*time.Second, "LLDAP snapshot retry budget")
	defer func() {
		if resultErr != nil {
			log.Printf("identity migration blocked: initial=%q status=blocked startup=not-started reason=%q", *mode, resultErr)
		}
	}()
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected migration arguments")
	}
	if *budget <= 0 || *confirmation <= 0 || *ldapWait <= 0 {
		return errors.New("timeouts must be positive")
	}
	if err := clearMigrationMode(*file); err != nil {
		return err
	}
	if *mode == identityModeUUID {
		log.Print("identity migration skipped: initial=uuid effective=uuid source=secret")
		return nil
	}
	if *mode != identityModeUserID {
		return errors.New("initial identity mode must be uuid or user-id")
	}
	dsn := os.Getenv("HEADSCALE_MIGRATION_DSN")
	if dsn == "" {
		return errors.New("HEADSCALE_MIGRATION_DSN is required for user-id migration")
	}
	// Disable gorm's implicit ping: every operation below has an explicit deadline.
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{DisableAutomaticPing: true, SkipDefaultTransaction: true, Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return errors.New("cannot initialize migration database client")
	}
	pool, err := db.DB()
	if err != nil {
		return errors.New("cannot access migration database pool")
	}
	defer pool.Close()
	pool.SetMaxOpenConns(2)
	pool.SetMaxIdleConns(0)
	m := identityMigrator{db: db, confirmTimeout: *confirmation, directoryWait: *ldapWait, directory: loadIdentityDirectory}
	ctx, cancel := context.WithTimeout(context.Background(), *budget)
	defer cancel()
	if err = m.initialize(ctx); err != nil {
		return fmt.Errorf("migration metadata initialization failed: %w", err)
	}
	done, err := m.completed(ctx, db)
	if err != nil {
		return err
	}
	if done {
		return writeMigrationMode(*file, identityModeUUID)
	}
	// Known file mode is an inapplicable migration, not an unknown configuration.
	// Still prove that no concurrent migration committed before preserving user-ID.
	if *policyMode == "file" {
		before, err := migrationReadSnapshot(ctx, db)
		if err != nil {
			return err
		}
		effective, err := m.confirmUnwritten(before)
		if err != nil {
			return err
		}
		if effective == identityModeUserID {
			m.diagnose("policy-mode", errors.New("file policy: migration not applicable"), effective)
		}
		return writeMigrationMode(*file, effective)
	}
	// Missing/unknown settings do not establish a safe configuration.
	if *policyMode != "database" {
		return errors.New("unknown policy mode; refusing migration")
	}
	effective, err := m.migrate(ctx)
	if err != nil {
		return err
	}
	if err = writeMigrationMode(*file, effective); err != nil {
		return err
	}
	log.Printf("identity migration resolved: initial=user-id effective=%s", effective)
	return nil
}

func clearMigrationMode(path string) error {
	if path == "" {
		return errors.New("mode file path is empty")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear old mode file: %w", err)
	}
	return nil
}
func writeMigrationMode(path, mode string) error {
	if mode != identityModeUUID && mode != identityModeUserID {
		return errors.New("refusing invalid mode")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".identity-mode-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(mode + "\n"); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func (m *identityMigrator) initialize(ctx context.Context) error {
	return m.db.WithContext(ctx).Exec(`CREATE TABLE IF NOT EXISTS olares_identity_migration (
 key text PRIMARY KEY, version integer NOT NULL, data jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`).Error
}
func (m *identityMigrator) completed(ctx context.Context, db *gorm.DB) (bool, error) {
	var records []struct {
		Version int
		Data    string
	}
	err := db.WithContext(ctx).Raw(`SELECT version, data::text AS data FROM olares_identity_migration WHERE key = 'completed'`).Scan(&records).Error
	if err != nil {
		return false, fmt.Errorf("cannot query migration completion: %w", err)
	}
	if len(records) == 0 {
		return false, nil
	}
	if len(records) != 1 || records[0].Version != migrationVersion {
		return false, errors.New("unrecognized migration completion version")
	}
	var r migrationRecovery
	if json.Unmarshal([]byte(records[0].Data), &r) != nil || r.OldPolicyID == 0 || r.NewPolicyID == 0 {
		return false, errors.New("invalid migration completion record")
	}
	return true, nil
}
func migrationReadSnapshot(ctx context.Context, db *gorm.DB) (migrationSnapshot, error) {
	var s migrationSnapshot
	// Explicit columns make incompatible schemas fail instead of silently filling
	// missing identity inputs with Go zero values. Used for precheck and confirmation.
	if err := db.WithContext(ctx).Select("id", "created_at", "updated_at", "deleted_at", "name", "email", "provider", "provider_identifier").Order("id").Find(&s.Inputs.Users).Error; err != nil {
		return s, err
	}
	if err := db.WithContext(ctx).Select("id", "user_id").Where("deleted_at IS NULL").Order("id").Find(&s.Inputs.Nodes).Error; err != nil {
		return s, err
	}
	if err := db.WithContext(ctx).Select("id", "created_at", "updated_at", "deleted_at", "data").Order("id DESC").First(&s.Policy).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return s, err
	}
	var err error
	s.Inputs, err = s.Inputs.canonical()
	return s, err
}
func migrationPlan(s migrationSnapshot, d *identityDirectory) ([]migrationRename, string, error) {
	// Every persisted user must map to a directory business account.
	names := map[string]string{}
	var changes []migrationRename
	for _, u := range s.Inputs.Users {
		if u.ProviderIdentifier.Valid || u.Provider != "" || u.Email != "" {
			return nil, "", fmt.Errorf("user %d has unsupported identity provider fields", u.ID)
		}
		if strings.HasPrefix(u.Name, "u-") {
			return nil, "", fmt.Errorf("identity conflict for user %d", u.ID)
		}
		directoryUser, ok := d.Users[u.Name]
		if !ok {
			return nil, "", fmt.Errorf("account %q absent from LLDAP business accounts", u.Name)
		}
		created, err := time.Parse(time.RFC3339Nano, directoryUser.CreationDate)
		// A directory account created after the Headscale user is a different
		// generation. Missing timestamps never authorize a same-name conversion.
		if err != nil || u.CreatedAt.IsZero() || created.After(u.CreatedAt) {
			return nil, "", fmt.Errorf("cannot establish account generation for %q: lldap_created_at=%q headscale_created_at=%q", u.Name, directoryUser.CreationDate, u.CreatedAt.UTC().Format(time.RFC3339Nano))
		}
		name, err := uuidUserName(directoryUser.UUID)
		if err != nil {
			return nil, "", err
		}
		changes = append(changes, migrationRename{ID: u.ID, OldName: u.Name, NewName: name})
		names[u.Name] = name
	}
	raw, err := translateMigrationPolicy(s.Policy.Data, names)
	if err != nil {
		return nil, "", err
	}
	// Use the same reverse mapping as the UUID policy endpoint before committing.
	if _, err = translatePolicy(raw, d.mapping(false)); err != nil {
		return nil, "", fmt.Errorf("UUID server cannot read migrated policy: %w", err)
	}
	return changes, raw, nil
}
func (m *identityMigrator) directorySnapshot(ctx context.Context) (*identityDirectory, error) {
	ctx, cancel := context.WithTimeout(ctx, m.directoryWait)
	defer cancel()
	for {
		d, err := m.directory(ctx)
		if err == nil {
			return d, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("LLDAP snapshot unavailable: %w", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}
func (m *identityMigrator) beginLocked(ctx context.Context) (*gorm.DB, error) {
	tx := m.db.WithContext(ctx).Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if tx.Error != nil {
		return nil, tx.Error
	}
	for _, q := range []string{`SET LOCAL lock_timeout = '2s'`, `SET LOCAL statement_timeout = '10s'`, `SET LOCAL idle_in_transaction_session_timeout = '15s'`, `LOCK TABLE users, policies, nodes, olares_identity_migration IN SHARE ROW EXCLUSIVE MODE`} {
		if err := tx.Exec(q).Error; err != nil {
			tx.Rollback()
			return nil, err
		}
	}
	return tx, nil
}
func (m *identityMigrator) diagnose(stage string, cause error, mode string) {
	// Do not persist driver messages: they may include SQL or connection details.
	log.Printf("identity migration deferred: status=deferred stage=%s effective=%s retry=next-pod-start reason=%q", stage, mode, cause)
	data, _ := json.Marshal(map[string]string{"stage": stage, "reason": migrationDiagnostic(stage, cause), "mode": mode})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := m.db.WithContext(ctx).Exec(`INSERT INTO olares_identity_migration(key,version,data) VALUES ('failure',?,?::jsonb) ON CONFLICT(key) DO UPDATE SET version=EXCLUDED.version,data=EXCLUDED.data,updated_at=now()`, migrationVersion, string(data)).Error; err != nil {
		log.Printf("could not persist migration diagnostic: stage=%s effective=%s; safe fallback unchanged", stage, mode)
	}
}
func migrationDiagnostic(stage string, err error) string {
	if err == nil {
		return ""
	}
	switch stage {
	case "identity-precheck":
		return err.Error()
	case "directory":
		return "LLDAP snapshot unavailable or invalid before deadline"
	default:
		return fmt.Sprintf("%s failed (%T); see migration logs", stage, err)
	}
}

// Confirmation always uses a fresh context and connection/transaction. The lock
// conflicts with any prior migrator, including a disconnected COMMIT in flight.
func (m *identityMigrator) confirm(before migrationSnapshot) (string, error) {
	return m.confirmState(before, false)
}

// Used only when no business SQL was attempted. A stale plan must be cancelled,
// but unrelated valid changes need not prevent the old service from starting.
func (m *identityMigrator) confirmUnwritten(before migrationSnapshot) (string, error) {
	return m.confirmState(before, true)
}

func legacyStateAfterChange(before, after migrationSnapshot) error {
	if reflect.DeepEqual(before, after) {
		return nil
	}
	names := map[string]string{}
	beforeNames := map[uint]string{}
	afterNames := map[uint]string{}
	for _, u := range before.Inputs.Users {
		beforeNames[u.ID] = u.Name
	}
	for _, u := range after.Inputs.Users {
		if strings.HasPrefix(u.Name, "u-") && uuidPattern.MatchString(strings.TrimPrefix(u.Name, "u-")) {
			return fmt.Errorf("changed inputs contain UUID identity without completion: user %d", u.ID)
		}
		if err := validatePolicyUsername(u.Name); err != nil {
			return err
		}
		if _, exists := names[u.Name]; exists {
			return errors.New("changed inputs contain duplicate identities")
		}
		names[u.Name] = u.Name
		afterNames[u.ID] = u.Name
	}
	// canonical() already proved node-to-user references. Recheck identity
	// references if users or policy changed, without querying LLDAP or executing
	// the abandoned conversion plan. Unknown changed schemas fail closed.
	if after.Policy.Data != before.Policy.Data || !reflect.DeepEqual(beforeNames, afterNames) {
		if after.Policy.ID == 0 {
			return errors.New("changed inputs lost their policy")
		}
		if _, err := translatePolicy(after.Policy.Data, names); err != nil {
			return fmt.Errorf("cannot confirm changed legacy policy references: %w", err)
		}
	}
	return nil
}

func (m *identityMigrator) confirmState(before migrationSnapshot, unwritten bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), m.confirmTimeout)
	defer cancel()
	return m.confirmStateContext(ctx, before, unwritten)
}

func (m *identityMigrator) confirmStateContext(ctx context.Context, before migrationSnapshot, unwritten bool) (string, error) {
	tx, err := m.beginLocked(ctx)
	if err != nil {
		return "", fmt.Errorf("migration outcome uncertain: %w", err)
	}
	defer tx.Rollback()
	done, err := m.completed(ctx, tx)
	if err != nil {
		return "", err
	}
	mode := identityModeUUID
	if !done {
		after, err := migrationReadSnapshot(ctx, tx)
		if err != nil {
			return "", err
		}
		if unwritten {
			if err := legacyStateAfterChange(before, after); err != nil {
				return "", err
			}
		} else if !reflect.DeepEqual(before, after) {
			return "", errors.New("migration outcome uncertain: database inputs changed")
		}
		mode = identityModeUserID
	}
	if err = tx.Rollback().Error; err != nil {
		return "", fmt.Errorf("cannot release outcome verification locks: %w", err)
	}
	return mode, nil
}

// Only COMMIT uncertainty gets retries. All attempts share one independent
// confirmation deadline and perform no migration writes.
func (m *identityMigrator) confirmCommit(before migrationSnapshot) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), m.confirmTimeout)
	defer cancel()
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		var mode string
		mode, err = m.confirmStateContext(ctx, before, false)
		if err == nil {
			return mode, nil
		}
		if attempt == 3 || ctx.Err() != nil || !retryableMigrationConfirmation(err) {
			return "", err
		}
		log.Printf("identity migration confirmation retry: attempt=%d max_attempts=3 reason=%q", attempt, err)
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", fmt.Errorf("migration confirmation budget exhausted: %w", ctx.Err())
		case <-timer.C:
		}
	}
	return "", err
}

func retryableMigrationConfirmation(err error) bool {
	var pgerr *pgconn.PgError
	if errors.As(err, &pgerr) {
		switch pgerr.Code {
		case "55P03", "57014", "57P01", "57P02", "57P03", "53300":
			return true // lock/statement timeout, server restart or connection capacity
		}
		return strings.HasPrefix(pgerr.Code, "08") // connection exceptions only
	}
	var networkError net.Error
	return errors.As(err, &networkError) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, driver.ErrBadConn) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, context.DeadlineExceeded)
}

func (m *identityMigrator) migrate(ctx context.Context) (string, error) {
	before, err := migrationReadSnapshot(ctx, m.db)
	if err != nil {
		return "", fmt.Errorf("cannot read migration inputs: %w", err)
	}
	writesAttempted := false
	deferFailure := func(stage string, cause error) (string, error) {
		var mode string
		var e error
		if stage == "commit-confirmation" {
			mode, e = m.confirmCommit(before)
		} else if writesAttempted {
			mode, e = m.confirm(before)
		} else {
			mode, e = m.confirmUnwritten(before)
		}
		if e != nil {
			log.Printf("identity migration confirmation failed: status=blocked stage=%s writes_attempted=%t cause=%q confirmation_error=%q", stage, writesAttempted, cause, e)
			return "", e
		}
		if mode == identityModeUserID {
			m.diagnose(stage, cause, mode)
		}
		return mode, nil
	}
	d, err := m.directorySnapshot(ctx)
	if err != nil {
		return deferFailure("directory", err)
	}
	changes, raw, err := migrationPlan(before, d)
	if err != nil {
		return deferFailure("identity-precheck", err)
	}
	tx, err := m.beginLocked(ctx)
	if err != nil {
		return deferFailure("lock", err)
	}
	defer tx.Rollback()
	fail := func(stage string, cause error) (string, error) { tx.Rollback(); return deferFailure(stage, cause) }
	done, err := m.completed(ctx, tx)
	if err != nil {
		return fail("completion-check", err)
	}
	if done {
		if err = tx.Rollback().Error; err != nil {
			return "", err
		}
		return identityModeUUID, nil
	}
	current, err := migrationReadSnapshot(ctx, tx)
	if err != nil {
		return fail("locked-snapshot", err)
	}
	if !reflect.DeepEqual(before, current) {
		return fail("inputs-changed", errors.New("precheck inputs changed"))
	}
	hook := func(stage string) error {
		if m.afterWrite != nil {
			return m.afterWrite(stage)
		}
		return nil
	}
	// From this point even a lost UPDATE response requires strict confirmation.
	writesAttempted = true
	for _, change := range changes {
		q := tx.Model(&migrationUser{}).Where("id = ? AND name = ?", change.ID, change.OldName).Updates(map[string]any{"name": change.NewName, "updated_at": time.Now().UTC()})
		if q.Error != nil {
			return fail("rename", q.Error)
		}
		if q.RowsAffected != 1 {
			return fail("rename", errors.New("unexpected user update count"))
		}
		if err = hook("rename"); err != nil {
			return fail("rename", err)
		}
	}
	p := migrationPolicy{Data: raw}
	if err = tx.Create(&p).Error; err != nil {
		return fail("policy", err)
	}
	if err = hook("policy"); err != nil {
		return fail("policy", err)
	}
	recovery := migrationRecovery{Users: changes, OldPolicyID: before.Policy.ID, NewPolicyID: p.ID}
	data, err := json.Marshal(recovery)
	if err != nil {
		return fail("recovery", err)
	}
	if err = tx.Exec(`INSERT INTO olares_identity_migration(key,version,data) VALUES ('completed',?,?::jsonb)`, migrationVersion, string(data)).Error; err != nil {
		return fail("completion", err)
	}
	if err = hook("completion"); err != nil {
		return fail("completion", err)
	}
	commit := m.commit
	if commit == nil {
		commit = func(tx *gorm.DB) error { return tx.Commit().Error }
	}
	if err = commit(tx); err != nil {
		return deferFailure("commit-confirmation", err)
	}
	return identityModeUUID, nil
}
