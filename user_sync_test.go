package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beclab/lldap/clients/go/client"
)

func TestHeadscaleUserSourceInitialLoadCreatesAndSafelyDeletes(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	var mu sync.Mutex
	users := map[string]string{"u-11111111-1111-3111-8111-111111111111": "1", "u-33333333-3333-3333-8333-333333333333": "2"}
	policy := `{
  "acls": [
    {"action":"accept","src":["u-33333333-3333-3333-8333-333333333333@"],"dst":["tag:olares:22"]},
    {"action":"accept","src":["u-11111111-1111-3111-8111-111111111111@","u-33333333-3333-3333-8333-333333333333@"],"dst":["tag:olares:443"]}
  ],
  "groups": {"group:exit-users":["u-33333333-3333-3333-8333-333333333333@"],"group:admins":["u-11111111-1111-3111-8111-111111111111@"]},
  "tagOwners": {"tag:olares":["u-33333333-3333-3333-8333-333333333333@","group:admins"]}
}`
	policyUpdated := false
	nodeDeletedAfterPolicy := false
	deletedAfterPolicy := false

	mux := http.NewServeMux()
	mux.HandleFunc("/readonly/snapshot", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":"admin"},{"id":"alice","uuid":"11111111-1111-3111-8111-111111111111"},{"id":"bob","uuid":"22222222-2222-3222-8222-222222222222"}]}`))
	})
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			items := make([]headscaleUser, 0, len(users))
			for name, id := range users {
				items = append(items, headscaleUser{ID: id, Name: name})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"users": items})
		case http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			users[body["name"]] = "3"
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/v1/user/2", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		deletedAfterPolicy = policyUpdated
		delete(users, "u-33333333-3333-3333-8333-333333333333")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/node", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"nodes":[{"id":"9","user":{"name":"u-33333333-3333-3333-8333-333333333333"}},{"id":"10","user":{"name":"tagged-devices"}}]}`))
	})
	mux.HandleFunc("/api/v1/node/9", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		nodeDeletedAfterPolicy = policyUpdated
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"policy": policy})
			return
		}
		if r.Method == http.MethodPut {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			policy = body["policy"]
			policyUpdated = true
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()
	cfg := userSyncConfig{
		readonlyURL: server.URL,
		interval:    time.Hour,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := (&headscaleUserSource{cfg: cfg}).Start(ctx); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	_, bobExists := users["u-22222222-2222-3222-8222-222222222222"]
	_, staleExists := users["u-33333333-3333-3333-8333-333333333333"]
	finalPolicy := policy
	mu.Unlock()
	if !bobExists || staleExists {
		t.Fatalf("unexpected users after reconciliation: %#v", users)
	}
	if !deletedAfterPolicy {
		t.Fatal("stale user was deleted before policy references were removed")
	}
	if !nodeDeletedAfterPolicy {
		t.Fatal("stale user's node was not deleted after policy references were removed")
	}
	if strings.Contains(finalPolicy, `"u-33333333-3333-3333-8333-333333333333@"`) {
		t.Fatalf("stale user remains in policy: %s", finalPolicy)
	}
}

func TestHeadscaleUserSourcePreservesUnsupportedUsernameAndContinuesReconcile(t *testing.T) {
	testIdentityMode(t, identityModeUserID)
	var mu sync.Mutex
	users := map[string]string{"bad@name": "1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			items := make([]headscaleUser, 0, len(users))
			for name, id := range users {
				items = append(items, headscaleUser{ID: id, Name: name})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"users": items})
		case http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			users[body["name"]] = "2"
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()
	source := &headscaleUserSource{}
	// "bad@name" cannot be represented safely in policy. Its presence in LLDAP
	// must preserve the existing Headscale identity while bob is still created.
	if err := source.reconcileSnapshot(context.Background(), []client.User{
		{ID: "admin"},
		{ID: "bad@name"},
		{ID: "bob"},
	}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	_, bobExists := users["bob"]
	_, unsupportedExists := users["bad@name"]
	mu.Unlock()
	if !bobExists {
		t.Fatal("valid user was not created alongside an unsupported LLDAP id")
	}
	if !unsupportedExists {
		t.Fatal("unsupported LLDAP user id was mistaken for a deleted user")
	}
}

func TestHeadscaleUserSourceRejectsUnsupportedUsernameBeforeMutation(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("invalid directory must not reach Headscale: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	oldURL := url
	url = server.URL
	t.Cleanup(func() { url = oldURL })
	source := &headscaleUserSource{}
	if err := source.reconcileSnapshot(context.Background(), []client.User{
		{ID: "admin"}, {ID: "bad@name", UUID: aliceUUID}, {ID: "bob", UUID: bobUUID},
	}); err == nil {
		t.Fatal("unsupported directory username was accepted")
	}
}

func TestHeadscaleUserSourceApplyChangesCreatesAndDeletes(t *testing.T) {
	testIdentityMode(t, identityModeUserID)
	var mu sync.Mutex
	users := map[string]string{"stale": "2"}
	policy := `{"acls":[{"action":"accept","src":["stale@"],"dst":["tag:olares:22"]}],"groups":{}}`
	policyUpdated := false
	deleted := false

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			items := make([]headscaleUser, 0, len(users))
			for name, id := range users {
				items = append(items, headscaleUser{ID: id, Name: name})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"users": items})
		case http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			users[body["name"]] = "3"
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/v1/user/2", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		deleted = policyUpdated
		delete(users, "stale")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/node", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"nodes":[]}`))
	})
	mux.HandleFunc("/api/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"policy": policy})
			return
		}
		if r.Method == http.MethodPut {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			policy = body["policy"]
			policyUpdated = true
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()

	source := &headscaleUserSource{}
	if err := source.applyChanges(context.Background(), client.Changes{
		UsersAdded:   []client.User{{ID: "bob"}},
		UsersRemoved: []client.User{{ID: "stale"}},
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	_, bobExists := users["bob"]
	_, staleExists := users["stale"]
	mu.Unlock()
	if !bobExists {
		t.Fatal("applyChanges did not create the added user")
	}
	if staleExists || !deleted {
		t.Fatal("applyChanges did not delete the removed user after policy cleanup")
	}
}

func TestHeadscaleUserSourceConcurrentCreateIsIdempotent(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	var mu sync.Mutex
	listCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			listCalls++
			if listCalls <= 2 {
				_, _ = w.Write([]byte(`{"users":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"users":[{"id":"7","name":"u-11111111-1111-3111-8111-111111111111"}]}`))
		case http.MethodPost:
			// Simulate another request creating the same user between the list and
			// create calls. The subsequent lookup is the source of truth.
			w.WriteHeader(http.StatusConflict)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()
	source := &headscaleUserSource{}
	if err := source.reconcileSnapshot(context.Background(), []client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID}}); err != nil {
		t.Fatal(err)
	}
	if listCalls != 3 {
		t.Fatalf("list calls = %d, want initial list, pre-create lookup and conflict recovery", listCalls)
	}
}

func TestHeadscaleUserSourceRejectsIncompleteSnapshotBeforeMutation(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	mutated := false
	mux := http.NewServeMux()
	mux.HandleFunc("/readonly/snapshot", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":"alice","uuid":"11111111-1111-3111-8111-111111111111"}]}`))
	})
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, _ *http.Request) {
		mutated = true
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()
	cfg := userSyncConfig{readonlyURL: server.URL, interval: time.Hour}
	if err := (&headscaleUserSource{cfg: cfg}).Start(context.Background()); err == nil {
		t.Fatal("expected incomplete snapshot to be rejected")
	}
	if mutated {
		t.Fatal("incomplete snapshot caused a Headscale mutation")
	}
}

func TestHeadscaleUserSourceRetriesInitialSnapshotWithoutBlockingStartup(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	var mu sync.Mutex
	snapshotCalls := 0
	userCreated := false
	created := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/readonly/snapshot", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		snapshotCalls++
		call := snapshotCalls
		mu.Unlock()
		if call == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":"admin"},{"id":"alice","uuid":"11111111-1111-3111-8111-111111111111"}]}`))
	})
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			mu.Lock()
			exists := userCreated
			mu.Unlock()
			if exists {
				_, _ = w.Write([]byte(`{"users":[{"id":"1","name":"u-11111111-1111-3111-8111-111111111111"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"users":[]}`))
			}
		case http.MethodPost:
			mu.Lock()
			userCreated = true
			mu.Unlock()
			select {
			case created <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()
	ctx, cancel := context.WithCancel(context.Background())
	source := &headscaleUserSource{cfg: userSyncConfig{
		readonlyURL: server.URL,
		interval:    10 * time.Millisecond,
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		source.startWithRetry(ctx)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("user sync did not stop after cancellation")
		}
	}()

	select {
	case <-created:
	case <-time.After(time.Second):
		t.Fatal("initial synchronization was not retried")
	}
	mu.Lock()
	calls := snapshotCalls
	mu.Unlock()
	if calls < 2 {
		t.Fatalf("snapshot calls = %d, want at least 2", calls)
	}
}

func TestNATSDriverRestartsAfterUnexpectedExit(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	attempts := 0
	go func() {
		defer close(done)
		runNATSDriverWithRetry(ctx, time.Millisecond, func() error {
			attempts++
			if attempts == 2 {
				cancel()
			}
			return errors.New("driver stopped")
		})
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("NATS driver supervisor did not retry")
	}
	if attempts != 2 {
		t.Fatalf("driver attempts = %d, want 2", attempts)
	}
}

func TestHeadscaleUserSourceFullReconcileDeletesRemovedUser(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	deleted := false
	adminDeleted := false
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/user", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":"1","name":"admin"},{"id":"2","name":"u-22222222-2222-3222-8222-222222222222"}]}`))
	})
	mux.HandleFunc("/api/v1/user/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		adminDeleted = true
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/user/2", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		deleted = true
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/v1/node", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"nodes":[]}`))
	})
	mux.HandleFunc("/api/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"policy": `{"acls":[],"groups":{}}`})
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	restoreURL := url
	url = server.URL + "/api/v1"
	defer func() { url = restoreURL }()
	source := &headscaleUserSource{}
	if err := source.reconcileSnapshot(context.Background(), []client.User{{ID: "admin"}}); err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Fatal("full reconciliation did not delete the removed user")
	}
	if adminDeleted {
		t.Fatal("full reconciliation deleted the LLDAP bootstrap admin")
	}
}

func TestHeadscaleUserSourceRejectsSurroundingWhitespaceInUserID(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	_, err := newIdentityDirectory([]client.User{{ID: lldapBootstrapAdmin}, {ID: " alice ", UUID: aliceUUID}})
	if err == nil {
		t.Fatal("expected surrounding whitespace in LLDAP user id to be rejected")
	}
}

func TestRemoveUserReferences(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	document, err := parsePolicyDocument([]byte(`{
  "acls":[
    {"action":"accept","src":["alice@"],"dst":["tag:olares:22"]},
    {"action":"accept","src":["alice@","bob@"],"dst":["tag:olares:443"]},
    {"action":"accept","src":["bob@"],"dst":["alice@:443","alice@:80-90","alice@:*","alice2@:443"]}
  ],
  "groups":{"group:test":["alice@","bob@"]},
  "autoApprovers":{"routes":{"10.0.0.0/24":["alice@","tag:olares"]}}
}`))
	if err != nil {
		t.Fatal(err)
	}
	if !document.removeUserReferences("alice") {
		t.Fatal("expected policy change")
	}
	encoded, err := document.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"alice@"`) || strings.Contains(string(encoded), `"alice@:`) {
		t.Fatalf("alias remains after cleanup: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"bob@"`) || !strings.Contains(string(encoded), `"alice2@:443"`) {
		t.Fatalf("unrelated alias was removed: %s", encoded)
	}
	if len(document.ACLs) != 2 || !reflect.DeepEqual(document.ACLs[0].Src, []string{"bob@"}) ||
		!reflect.DeepEqual(document.ACLs[1].Dst, []string{"alice2@:443"}) {
		t.Fatalf("ACL cleanup result = %#v", document.ACLs)
	}
}

type identityBackend struct {
	users       map[string]string
	policy      string
	writes      []string
	failCleanup bool
	failCreate  string
	failList    bool
	nextID      int
}

func newIdentityBackend(t *testing.T, mode string) *identityBackend {
	t.Helper()
	testIdentityMode(t, mode)
	b := &identityBackend{users: map[string]string{}, policy: `{"acls":[]}`, nextID: 100}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" {
			b.writes = append(b.writes, r.Method+" "+r.URL.Path)
		}
		switch {
		case r.URL.Path == "/user" && r.Method == "GET":
			if b.failList {
				w.WriteHeader(503)
				return
			}
			users := []headscaleUser{}
			for name, id := range b.users {
				users = append(users, headscaleUser{ID: id, Name: name})
			}
			json.NewEncoder(w).Encode(map[string]any{"users": users})
		case r.URL.Path == "/user" && r.Method == "POST":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["name"] == b.failCreate {
				w.WriteHeader(500)
				return
			}
			b.nextID++
			b.users[body["name"]] = fmt.Sprint(b.nextID)
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/policy" && r.Method == "GET":
			json.NewEncoder(w).Encode(headscalePolicyResponse{Policy: b.policy})
		case r.URL.Path == "/policy" && r.Method == "PUT":
			if b.failCleanup {
				w.WriteHeader(500)
				return
			}
			var body headscalePolicyResponse
			json.NewDecoder(r.Body).Decode(&body)
			b.policy = body.Policy
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/node":
			fmt.Fprint(w, `{"nodes":[]}`)
		case strings.HasPrefix(r.URL.Path, "/user/") && r.Method == "DELETE":
			for name, id := range b.users {
				if strings.TrimPrefix(r.URL.Path, "/user/") == id {
					delete(b.users, name)
				}
			}
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/preauthkey":
			fmt.Fprint(w, `{"preAuthKey":{}}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	previous := url
	url = srv.URL
	t.Cleanup(func() { url = previous; srv.Close() })
	return b
}

func TestDualModeReconcileFailuresDoNotBlockCreation(t *testing.T) {
	for _, mode := range []string{identityModeUserID, identityModeUUID} {
		t.Run(mode, func(t *testing.T) {
			b := newIdentityBackend(t, mode)
			old, newName, badName := "old", "alice", "bob"
			if mode == identityModeUUID {
				old = "u-33333333-3333-3333-8333-333333333333"
				newName = "u-" + aliceUUID
				badName = "u-" + bobUUID
			}
			b.users[old] = "7"
			b.policy = fmt.Sprintf(`{"acls":[],"groups":{"group:old":[%q]},"tagOwners":{"tag:old":[%q]}}`, old+"@", old+"@")
			b.failCleanup = true
			b.failCreate = badName
			snap := []client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID}, {ID: "bob", UUID: bobUUID}}
			s := &headscaleUserSource{}
			err := s.reconcileSnapshot(context.Background(), snap)
			if err == nil || !strings.Contains(err.Error(), "policy") || !strings.Contains(err.Error(), "create user") {
				t.Fatalf("missing joined errors: %v", err)
			}
			if b.users[newName] == "" || b.users[old] == "" || identityState.Load() != identityValidated {
				t.Fatalf("users=%v state=%d", b.users, identityState.Load())
			}
			if len(b.writes) < 2 || b.writes[0] != "PUT /policy" {
				t.Fatalf("write order=%v", b.writes)
			}
			if _, err := createPreAuthKey(context.Background(), &createPreAuthKeyRequest{User: b.users[newName]}, preauthkeyStr); err != nil {
				t.Fatal(err)
			}
			b.failCleanup = false
			b.failCreate = ""
			if err = s.reconcileSnapshot(context.Background(), snap); err != nil {
				t.Fatal(err)
			}
			if b.users[old] != "" || b.users[badName] == "" || strings.Contains(b.policy, old+"@") {
				t.Fatalf("users=%v policy=%s", b.users, b.policy)
			}
			b.failList = true
			before := len(b.writes)
			if err = s.reconcileSnapshot(context.Background(), snap); err == nil || identityState.Load() != identityValidated || len(b.writes) != before {
				t.Fatal("failed user-list read mutated users or closed the startup gate")
			}
		})
	}
}

func TestDualModeStartupConflictsStopAllWrites(t *testing.T) {
	for _, mode := range []string{identityModeUserID, identityModeUUID} {
		t.Run(mode, func(t *testing.T) {
			b := newIdentityBackend(t, mode)
			foreign := "alice"
			if mode == identityModeUserID {
				foreign = "u-" + aliceUUID
			}
			b.users[foreign] = "7"
			identityState.Store(identityPending)
			s := &headscaleUserSource{}
			snapshot := []client.User{{ID: "admin"}, {ID: "bob", UUID: bobUUID}}
			if err := s.reconcileSnapshot(context.Background(), snapshot); !errors.Is(err, errIdentityConflict) {
				t.Fatalf("wrong error: %v", err)
			}
			if len(b.writes) != 0 || identityState.Load() != identityConflict {
				t.Fatalf("writes=%v state=%d", b.writes, identityState.Load())
			}
			b.failList = true
			s.reconcileSnapshot(context.Background(), snapshot)
			if identityState.Load() != identityConflict {
				t.Fatal("forgot confirmed conflict")
			}
			b.failList = false
			delete(b.users, foreign)
			if err := s.reconcileSnapshot(context.Background(), snapshot); err != nil || identityState.Load() != identityValidated {
				t.Fatalf("did not recover: %v", err)
			}
		})
	}
}

func TestLegacyUUIDShapedRealUsernameAndMissingUUID(t *testing.T) {
	b := newIdentityBackend(t, identityModeUserID)
	name := "u-" + aliceUUID
	b.users[name] = "7"
	identityState.Store(identityPending)
	s := &headscaleUserSource{}
	if err := s.reconcileSnapshot(context.Background(), []client.User{{ID: "admin"}, {ID: name}, {ID: "bob"}}); err != nil {
		t.Fatal(err)
	}
	if b.users[name] != "7" || b.users["bob"] == "" {
		t.Fatal(b.users)
	}
	b.writes = nil
	// Only a subsequent startup checks this now-ambiguous legacy name.
	identityState.Store(identityPending)
	if err := s.reconcileSnapshot(context.Background(), []client.User{{ID: "admin"}, {ID: "bob"}}); !errors.Is(err, errIdentityConflict) || len(b.writes) != 0 {
		t.Fatalf("err=%v writes=%v", err, b.writes)
	}
}

func TestUUIDStrictPolicyDeletionWindow(t *testing.T) {
	testDirectory(t)
	b := newIdentityBackend(t, identityModeUUID)
	old := "u-33333333-3333-3333-8333-333333333333"
	b.users[old] = "7"
	b.policy = fmt.Sprintf(`{"acls":[],"groups":{"group:old":[%q]},"tagOwners":{"tag:old":[%q]}}`, old+"@", old+"@")
	d, err := loadIdentityDirectory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), identityDirectoryKey{}, d)
	if _, err = getHeadscalePolicy(ctx); err == nil || !strings.Contains(err.Error(), "unmapped policy identity") {
		t.Fatalf("expected strict failure: %v", err)
	}
	if len(b.writes) != 0 || identityState.Load() != identityValidated {
		t.Fatal("read mutated state")
	}
	s := &headscaleUserSource{}
	if err = s.reconcileSnapshot(ctx, []client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID}, {ID: "bob", UUID: bobUUID}}); err != nil {
		t.Fatal(err)
	}
	if _, err = getHeadscalePolicy(ctx); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Groups map[string][]string `json:"groups"`
		Tags   map[string][]string `json:"tagOwners"`
	}
	if err := json.Unmarshal([]byte(b.policy), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Groups["group:old"]) != 0 || len(result.Tags["tag:old"]) != 0 {
		t.Fatal(b.policy)
	}

}

func TestInitialValidationDoesNotWaitForNATS(t *testing.T) {
	testDirectory(t)
	b := newIdentityBackend(t, identityModeUUID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Snapshot and reconciliation execute before the asynchronous NATS driver.
	source := &headscaleUserSource{cfg: userSyncConfig{readonlyURL: "", natsURL: "nats://127.0.0.1:1", natsDurable: "identity-test", interval: time.Hour}}
	source.cfg.readonlyURL = os.Getenv("LLDAP_READONLY_URL")
	identityState.Store(identityPending)
	if err := source.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if identityState.Load() != identityValidated || b.users["u-"+aliceUUID] == "" {
		t.Fatal("NATS blocked initial identities")
	}
}

func TestExistingModeRepeatedReconciliationPreservesIdentity(t *testing.T) {
	for _, mode := range []string{identityModeUserID, identityModeUUID} {
		t.Run(mode, func(t *testing.T) {
			b := newIdentityBackend(t, mode)
			alice, bob := "alice", "bob"
			if mode == identityModeUUID {
				alice, bob = "u-"+aliceUUID, "u-"+bobUUID
			}
			b.users[alice], b.users["admin"] = "7", "8"
			b.policy = fmt.Sprintf(`{"acls":[],"groups":{"group:existing":[%q]}}`, alice+"@")
			policy := b.policy
			snapshot := []client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID}}
			for i := 0; i < 2; i++ {
				// A new source and pending gate model another upgrade/restart.
				identityState.Store(identityPending)
				if err := (&headscaleUserSource{}).reconcileSnapshot(context.Background(), snapshot); err != nil {
					t.Fatal(err)
				}
			}
			if len(b.writes) != 0 {
				t.Fatalf("existing identity triggered writes: %v", b.writes)
			}
			snapshot = append(snapshot, client.User{ID: "bob", UUID: bobUUID})
			if err := (&headscaleUserSource{}).reconcileSnapshot(context.Background(), snapshot); err != nil {
				t.Fatal(err)
			}
			if b.users[alice] != "7" || b.users["admin"] != "8" || b.users[bob] == "" || b.policy != policy {
				t.Fatalf("identity mode or existing data changed: users=%v policy=%s", b.users, b.policy)
			}
			if len(b.writes) != 1 || b.writes[0] != "POST /user" {
				t.Fatalf("unexpected writes while adding a user: %v", b.writes)
			}
		})
	}
}

func TestIdentityRevocationAudit(t *testing.T) {
	testIdentityMode(t, identityModeUUID)
	for _, tc := range []struct {
		name, failStage string
		warm            bool
	}{
		{name: "observed_old_generation", warm: true},
		{name: "restart_without_old_username"},
		{name: "policy_failure", warm: true, failStage: "policy"},
		{name: "partial_node_failure", warm: true, failStage: "nodes"},
		{name: "user_failure_after_nodes", warm: true, failStage: "user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const otherUUID = "33333333-3333-3333-8333-333333333333"
			oldName, otherName, newName := "u-"+aliceUUID, "u-"+otherUUID, "u-"+bobUUID
			users := map[string]string{oldName: "7", otherName: "9"}
			nodes := map[string]string{"19": oldName, "20": oldName, "21": otherName, "22": "tagged-device"}
			policy := fmt.Sprintf(`{"groups":{"group:exit-users":[%q,%q]},"acls":[]}`, oldName+"@", otherName+"@")
			failStage := tc.failStage
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/user" && r.Method == http.MethodGet:
					items := []headscaleUser{}
					for name, id := range users {
						items = append(items, headscaleUser{ID: id, Name: name})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"users": items})
				case r.URL.Path == "/user" && r.Method == http.MethodPost:
					var body map[string]string
					_ = json.NewDecoder(r.Body).Decode(&body)
					users[body["name"]] = "10"
					fmt.Fprint(w, `{}`)
				case r.URL.Path == "/policy" && r.Method == http.MethodGet:
					_ = json.NewEncoder(w).Encode(headscalePolicyResponse{Policy: policy})
				case r.URL.Path == "/policy" && r.Method == http.MethodPut:
					if failStage == "policy" {
						failStage = ""
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					var body headscalePolicyResponse
					_ = json.NewDecoder(r.Body).Decode(&body)
					policy = body.Policy
					fmt.Fprint(w, `{}`)
				case r.URL.Path == "/node" && r.Method == http.MethodGet:
					items := []any{}
					for id, name := range nodes {
						items = append(items, map[string]any{"id": id, "user": map[string]string{"id": users[name], "name": name}})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"nodes": items})
				case strings.HasPrefix(r.URL.Path, "/node/") && r.Method == http.MethodDelete:
					if r.URL.Path == "/node/20" && failStage == "nodes" {
						failStage = ""
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					delete(nodes, strings.TrimPrefix(r.URL.Path, "/node/"))
					fmt.Fprint(w, `{}`)
				case strings.HasPrefix(r.URL.Path, "/user/") && r.Method == http.MethodDelete:
					if r.URL.Path == "/user/7" && failStage == "user" {
						failStage = ""
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					for name, id := range users {
						if id == strings.TrimPrefix(r.URL.Path, "/user/") {
							delete(users, name)
						}
					}
					fmt.Fprint(w, `{}`)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)
			oldURL := url
			url = srv.URL
			t.Cleanup(func() { url = oldURL })
			var output bytes.Buffer
			oldOutput := log.Writer()
			log.SetOutput(&output)
			t.Cleanup(func() { log.SetOutput(oldOutput) })
			source := &headscaleUserSource{}
			if tc.warm {
				if err := source.reconcileSnapshot(context.Background(), []client.User{
					{ID: "admin"}, {ID: "alice", UUID: aliceUUID}, {ID: "charlie", UUID: otherUUID},
				}); err != nil {
					t.Fatal(err)
				}
			}
			checkAudit := func(stage, status, uuid, id, username string) {
				t.Helper()
				if !tc.warm {
					username = ""
				}
				want := fmt.Sprintf("stage=%s status=%s username=%q username_known=%t uuid=%q user_id=%q",
					stage, status, username, tc.warm, uuid, id)
				if !strings.Contains(output.String(), want) {
					t.Fatalf("missing audit %q in:\n%s", want, output.String())
				}
			}
			// Same business username, new UUID; charlie is deleted outright.
			snap := []client.User{{ID: "admin"}, {ID: "alice", UUID: bobUUID}}
			err := source.reconcileSnapshot(context.Background(), snap)
			checkAudit("policy", "started", aliceUUID, "7", "alice")
			if tc.failStage != "" {
				if err == nil {
					t.Fatal("expected injected failure")
				}
				checkAudit(tc.failStage, "interrupted", aliceUUID, "7", "alice")
				if strings.Contains(output.String(), "stage=user status=complete") || users[newName] == "" {
					t.Fatalf("failure reported completion or skipped replacement: %s", output.String())
				}
				output.Reset()
				err = source.reconcileSnapshot(context.Background(), snap)
			}
			if err != nil {
				t.Fatal(err)
			}
			checkAudit("user", "complete", aliceUUID, "7", "alice")
			checkAudit("user", "complete", otherUUID, "9", "charlie")
			if len(nodes) != 1 || nodes["22"] != "tagged-device" || users[oldName] != "" || users[otherName] != "" || users[newName] == "" {
				t.Fatalf("unexpected cleanup: nodes=%v users=%v", nodes, users)
			}
			if source.auditNames[oldName] != "" || source.auditNames[otherName] != "" || source.auditNames[newName] != "alice" {
				t.Fatalf("audit cache retained revoked identities: %v", source.auditNames)
			}
		})
	}
}

// Incremental callbacks use only the supplied identities. In particular, a
// removed UUID is no longer available in LLDAP and must come from the callback.
func TestIncrementalIdentitySyncRetriesWithoutDirectoryLookup(t *testing.T) {
	for _, mode := range []string{identityModeUserID, identityModeUUID} {
		t.Run(mode, func(t *testing.T) {
			b := newIdentityBackend(t, mode)
			t.Setenv("LLDAP_READONLY_URL", "http://127.0.0.1:1")
			s := &headscaleUserSource{}
			old := client.User{ID: "old", UUID: "33333333-3333-3333-8333-333333333333"}
			alice := client.User{ID: "alice", UUID: aliceUUID}
			bob := client.User{ID: "bob", UUID: bobUUID}
			name := func(u client.User) string {
				if mode == identityModeUUID {
					return "u-" + u.UUID
				}
				return u.ID
			}
			oldName, aliceName, bobName := name(old), name(alice), name(bob)
			b.users["admin"], b.users[oldName] = "1", "7"
			b.policy = fmt.Sprintf(`{"acls":[],"groups":{"group:old":[%q]}}`, oldName+"@")
			ch := client.Changes{UsersAdded: []client.User{alice, bob}, UsersRemoved: []client.User{old, {ID: "admin"}}}
			identityState.Store(identityPending)
			if err := s.applyChanges(context.Background(), ch); !errors.Is(err, errIdentityNotValidated) || len(b.writes) != 0 {
				t.Fatalf("incremental writes before startup validation: %v %v", err, b.writes)
			}
			identityState.Store(identityValidated)
			b.failCleanup, b.failCreate = true, bobName
			err := s.applyChanges(context.Background(), ch)
			if err == nil || !strings.Contains(err.Error(), "policy") || !strings.Contains(err.Error(), "create user") {
				t.Fatalf("expected independent create and cleanup failures: %v", err)
			}
			if b.users[aliceName] == "" || b.users[oldName] != "7" || b.users["admin"] != "1" || identityState.Load() != identityValidated {
				t.Fatalf("users=%v state=%d", b.users, identityState.Load())
			}
			b.failCleanup, b.failCreate = false, ""
			b.failList = true
			before := len(b.writes)
			if err := s.applyChanges(context.Background(), ch); err == nil || len(b.writes) != before || identityState.Load() != identityValidated {
				t.Fatalf("failed read changed gate/data: %v", err)
			}
			b.failList = false
			if err := s.applyChanges(context.Background(), ch); err != nil {
				t.Fatal(err)
			}
			if b.users[oldName] != "" || b.users[bobName] == "" || strings.Contains(b.policy, oldName+"@") {
				t.Fatal(b.users, b.policy)
			}
			before = len(b.writes)
			if err := s.applyChanges(context.Background(), ch); err != nil || len(b.writes) != before {
				t.Fatalf("retry not idempotent: %v %v", err, b.writes)
			}
			b.failList = true
			if err := s.applyChanges(context.Background(), client.Changes{MembersAdded: []client.GroupMembership{{UserID: "alice"}}}); err != nil {
				t.Fatal("membership-only event queried users", err)
			}
		})
	}
}

func TestIncrementalInvalidUUIDDoesNotPartiallyWrite(t *testing.T) {
	b := newIdentityBackend(t, identityModeUUID)
	ch := client.Changes{UsersAdded: []client.User{{ID: "alice", UUID: aliceUUID}, {ID: "bob", UUID: "invalid"}}}
	if err := (&headscaleUserSource{}).applyChanges(context.Background(), ch); err == nil || len(b.writes) != 0 || identityState.Load() != identityValidated {
		t.Fatalf("invalid batch changed data or global gate: %v %v", err, b.writes)
	}
}

// A legacy server needs only list/create: any metadata update, rename or device
// operation fails this test, including when an existing display name is empty.
func TestUserDisplayNameOnlyOnCreate(t *testing.T) {
	for _, mode := range []string{identityModeUUID, identityModeUserID} {
		for _, incremental := range []bool{false, true} {
			for _, existing := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/incremental=%t/existing=%t", mode, incremental, existing), func(t *testing.T) {
					testIdentityMode(t, mode)
					identityValidationResult(nil)
					name := "alice"
					if mode == identityModeUUID {
						name = "u-" + aliceUUID
					}
					var stored map[string]string
					if existing {
						stored = map[string]string{"id": "42", "name": name, "displayName": ""}
					}
					creates := 0
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						switch {
						case r.Method == http.MethodGet && r.URL.Path == "/user":
							users := []map[string]string{}
							if stored != nil {
								users = append(users, stored)
							}
							json.NewEncoder(w).Encode(map[string]any{"users": users})
						case r.Method == http.MethodPost && r.URL.Path == "/user":
							creates++
							var body map[string]string
							if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
								t.Error(err)
							}
							if len(body) != 2 || body["name"] != name || body["displayName"] != "alice" {
								t.Errorf("unexpected create body: %v", body)
							}
							stored = map[string]string{"id": "42", "name": body["name"], "displayName": body["displayName"]}
							w.WriteHeader(http.StatusCreated)
						default:
							t.Errorf("unexpected metadata/identity/device operation: %s %s", r.Method, r.URL.Path)
							w.WriteHeader(http.StatusNotFound)
						}
					}))
					defer server.Close()
					oldURL := url
					url = server.URL
					defer func() { url = oldURL }()
					user := client.User{ID: "alice", UUID: aliceUUID, DisplayName: "Alice Nickname"}
					source := &headscaleUserSource{}
					sync := func(updated bool) error {
						if incremental {
							changes := client.Changes{UsersAdded: []client.User{user}}
							if updated {
								changes = client.Changes{UsersUpdated: []client.UserUpdate{{Old: user, New: user}}}
							}
							return source.applyChanges(context.Background(), changes)
						}
						return source.reconcileSnapshot(context.Background(), []client.User{{ID: "admin"}, user})
					}
					if err := sync(false); err != nil {
						t.Fatal(err)
					}
					if err := sync(true); err != nil {
						t.Fatal(err)
					}
					wantDisplayName := "alice"
					if existing {
						wantDisplayName = ""
					}
					if stored["id"] != "42" || stored["name"] != name || stored["displayName"] != wantDisplayName {
						t.Fatalf("unexpected user: %v", stored)
					}
					if existing && creates != 0 || !existing && creates != 1 {
						t.Fatalf("unexpected creates: %d", creates)
					}
				})
			}
		}
	}
}
