package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Plain PostgreSQL protocol relay, used only with the disposable test DB.
// Unlike a commit hook, it drops actual network bytes at the COMMIT boundary.
type migrationWireFault struct {
	listener         net.Listener
	target           string
	fault            string
	selected         atomic.Bool
	fired            atomic.Bool
	denyConfirmation bool
	rejectRemaining  atomic.Int32
	stop             chan struct{}
	wg               sync.WaitGroup
}

func readMigrationFrame(conn net.Conn) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length < 4 || length > 32<<20 {
		return 0, nil, fmt.Errorf("invalid protocol length %d", length)
	}
	frame := make([]byte, int(length)+1)
	copy(frame, header[:])
	_, err := io.ReadFull(conn, frame[5:])
	return header[0], frame, err
}
func (p *migrationWireFault) serve(client net.Conn) {
	defer p.wg.Done()
	defer client.Close()
	upstream, err := net.DialTimeout("tcp", p.target, time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-p.stop:
			client.Close()
			upstream.Close()
		case <-finished:
		}
	}()
	// Startup/cancel request has no type byte. Test connections disable TLS.
	var length [4]byte
	if _, err = io.ReadFull(client, length[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(length[:])
	if n < 8 || n > 65536 {
		return
	}
	startup := make([]byte, n)
	copy(startup, length[:])
	if _, err = io.ReadFull(client, startup[4:]); err != nil {
		return
	}
	if _, err = upstream.Write(startup); err != nil {
		return
	}
	if binary.BigEndian.Uint32(startup[4:8]) == 80877102 {
		return
	} // pgx cancellation connection
	var thisCommit atomic.Bool
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		defer client.Close()
		defer upstream.Close()
		for {
			kind, frame, err := readMigrationFrame(client)
			if err != nil {
				return
			}
			query := ""
			if kind == 'Q' {
				query = strings.TrimSpace(strings.TrimRight(string(frame[5:]), "\x00"))
			}
			if strings.EqualFold(query, "commit") && p.selected.CompareAndSwap(false, true) {
				thisCommit.Store(true)
				if p.fault == "before-commit-disconnect" {
					p.fired.Store(true)
					return
				}
			}
			if _, err = upstream.Write(frame); err != nil {
				return
			}
		}
	}()
	// Always join the upstream writer before the connection handler finishes.
	defer func() { client.Close(); upstream.Close(); <-forwardDone }()
	suppress := false
	for {
		kind, frame, err := readMigrationFrame(upstream)
		if err != nil {
			return
		}
		if thisCommit.Load() && kind == 'C' && string(frame[5:]) == "COMMIT\x00" {
			p.fired.Store(true)
			if p.fault == "after-commit-disconnect" {
				return
			}
			if p.fault == "after-commit-timeout" {
				suppress = true
			}
		}
		if !suppress {
			if _, err = client.Write(frame); err != nil {
				return
			}
		}
	}
}
func migrationTestProxy(t *testing.T, m *identityMigrator, fault string, denyConfirmation bool) *migrationWireFault {
	t.Helper()
	cfg, err := pgx.ParseConfig(m.db.Dialector.(*postgres.Dialector).Config.DSN)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &migrationWireFault{listener: listener, target: net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), fault: fault, denyConfirmation: denyConfirmation, stop: make(chan struct{})}
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			if p.fired.Load() && p.rejectRemaining.Load() > 0 {
				p.rejectRemaining.Add(-1)
				c.Close()
				continue
			}
			if p.denyConfirmation && p.fired.Load() {
				c.Close()
				continue
			}
			p.wg.Add(1)
			go p.serve(c)
		}
	}()
	t.Cleanup(func() { listener.Close(); close(p.stop); <-acceptDone; p.wg.Wait() })
	address := listener.Addr().(*net.TCPAddr)
	cfg.Host = "127.0.0.1"
	cfg.Port = uint16(address.Port)
	cfg.TLSConfig = nil
	cfg.Fallbacks = nil
	pool := stdlib.OpenDB(*cfg)
	pool.SetMaxIdleConns(0)
	pool.SetMaxOpenConns(2)
	t.Cleanup(func() { pool.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}), &gorm.Config{DisableAutomaticPing: true, SkipDefaultTransaction: true, Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	m.db = db
	return p
}
func TestMigrationPostgresRealNetworkCommitOutcomes(t *testing.T) {
	for _, fault := range []string{"before-commit-disconnect", "after-commit-disconnect", "after-commit-timeout"} {
		t.Run(fault, func(t *testing.T) {
			m, before := migrationTestDB(t)
			direct := m.db
			proxy := migrationTestProxy(t, m, fault, false)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			start := time.Now()
			mode, err := m.migrate(ctx)
			want := identityModeUUID
			if fault == "before-commit-disconnect" {
				want = identityModeUserID
			}
			if !proxy.fired.Load() {
				t.Fatal("wire fault was not exercised")
			}
			if err != nil || mode != want {
				t.Fatalf("%s: got %q %v; want %s", fault, mode, err, want)
			}
			if fault == "after-commit-timeout" && ctx.Err() != context.DeadlineExceeded {
				t.Fatal("COMMIT did not time out")
			}
			if time.Since(start) > 6*time.Second {
				t.Fatal("confirmation exceeded its independent budget")
			}
			done, err := m.completed(context.Background(), direct)
			if err != nil || done != (want == identityModeUUID) {
				t.Fatalf("durable outcome disagrees: %v %v", done, err)
			}
			after, err := migrationReadSnapshot(context.Background(), direct)
			if err != nil {
				t.Fatal(err)
			}
			if want == identityModeUserID {
				if after.Policy.ID != before.Policy.ID || after.Inputs.Users[0].Name != "alice" {
					t.Fatal("uncommitted writes survived disconnect")
				}
			} else if after.Policy.ID == before.Policy.ID || after.Inputs.Users[0].Name != "u-"+aliceUUID {
				t.Fatal("committed writes missing")
			}
		})
	}
}
func TestMigrationPostgresRealNetworkUnknownOutcomeBlocks(t *testing.T) {
	m, before := migrationTestDB(t)
	direct := m.db
	proxy := migrationTestProxy(t, m, "after-commit-disconnect", true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mode, err := m.migrate(ctx)
	if !proxy.fired.Load() {
		t.Fatal("wire fault was not exercised")
	}
	if err == nil || mode != "" {
		t.Fatalf("unqueryable commit guessed a mode: %q %v", mode, err)
	}
	// Restore connectivity: the durable marker recovers UUID without re-running
	// any writes, even though the original invocation could not choose a mode.
	m.db = direct
	mode, err = m.confirm(before)
	if err != nil || mode != identityModeUUID {
		t.Fatalf("recovery failed: %q %v", mode, err)
	}
	var count int64
	if err := direct.Table("policies").Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("migration repeated: %d %v", count, err)
	}
}

func TestMigrationPostgresCommitConfirmationRetriesTransientDisconnect(t *testing.T) {
	m, _ := migrationTestDB(t)
	direct := m.db
	proxy := migrationTestProxy(t, m, "after-commit-disconnect", false)
	proxy.rejectRemaining.Store(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mode, err := m.migrate(ctx)
	if err != nil || mode != identityModeUUID {
		t.Fatalf("transient confirmation failure not recovered: %q %v", mode, err)
	}
	if !proxy.fired.Load() || proxy.rejectRemaining.Load() != 0 {
		t.Fatal("confirmation disconnect was not exercised")
	}
	var count int64
	if err := direct.Table("policies").Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("migration writes repeated: %d %v", count, err)
	}
}
