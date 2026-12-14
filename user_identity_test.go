package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/beclab/lldap/clients/go/client"
	"github.com/gin-gonic/gin"
)

const aliceUUID = "11111111-1111-3111-8111-111111111111"
const bobUUID = "22222222-2222-3222-8222-222222222222"

func testDirectory(t *testing.T) *[]client.User {
	testIdentityValidated(t)
	t.Helper()
	users := []client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID, CreationDate: "2026-01-01T00:00:00Z"}, {ID: "bob", UUID: bobUUID, CreationDate: "2026-01-01T00:00:00Z"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// SDK's wire uses lower-camel-case names rather than exported Go names.
		rows := []map[string]any{}
		for _, u := range users {
			rows = append(rows, map[string]any{"id": u.ID, "uuid": u.UUID, "creationDate": u.CreationDate})
		}
		json.NewEncoder(w).Encode(map[string]any{"users": rows})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("LLDAP_READONLY_URL", srv.URL)
	return &users
}
func TestUUIDDirectoryValidation(t *testing.T) {
	good := []client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID}}
	for _, users := range [][]client.User{good[1:], {{ID: "admin"}, {ID: "alice"}}, {{ID: "admin"}, {ID: "Alice", UUID: aliceUUID}}, {{ID: "admin"}, {ID: "alice", UUID: aliceUUID}, {ID: "bob", UUID: aliceUUID}}} {
		if _, err := newIdentityDirectory(users); err == nil {
			t.Fatal("accepted invalid snapshot")
		}
	}
	d, err := newIdentityDirectory(good)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := d.headscaleName("alice")
	if name != "u-"+aliceUUID {
		t.Fatal(name)
	}
}
func TestUUIDPolicyRoundTripAndUnknownIdentity(t *testing.T) {
	policy := `{"groups":{"group:self-mesh":["alice@"]},"acls":[{"action":"accept","src":["alice@"],"dst":["bob@:80"]}],"tagOwners":{"tag:olares":["alice@"]},"autoApprovers":{"routes":{"192.168.1.0/24":["alice@"]}},"metadata":{"keep":true}}`
	d, err := newIdentityDirectory([]client.User{{ID: "admin"}, {ID: "alice", UUID: aliceUUID}, {ID: "bob", UUID: bobUUID}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := translatePolicy(policy, d.mapping(true))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(wire, "alice@") || !strings.Contains(wire, "u-"+aliceUUID+"@") {
		t.Fatal(wire)
	}
	back, err := translatePolicy(wire, d.mapping(false))
	if err != nil || !equalPolicies(policy, back) {
		t.Fatalf("roundtrip: %s %v", back, err)
	}
	for _, bad := range []string{`{"acls":[],"groups":{"g":["unknown@"]}}`, `{"acls":[],"extension":{"user":"alice@"}}`} {
		if _, err := translatePolicy(bad, d.mapping(true)); err == nil {
			t.Fatal("accepted unsupported policy")
		}
	}
}
func TestUUIDSessionRejectsOldGeneration(t *testing.T) {
	testDirectory(t)
	old := verifySessionToken
	t.Cleanup(func() { verifySessionToken = old })
	cases := []struct {
		c  tokenClaims
		ok bool
	}{{tokenClaims{Username: "alice"}, false}, {tokenClaims{Username: "alice", IssuedAt: 1}, false}, {tokenClaims{Username: "alice", IssuedAt: 1767225600}, false}, {tokenClaims{Username: "alice", IssuedAt: 1767225601}, true}}
	for _, tc := range cases {
		verifySessionToken = func(context.Context, string) (tokenClaims, error) { return tc.c, nil }
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Authorization", "token")
		_, err := authenticatedUser(r)
		if (err == nil) != tc.ok {
			t.Fatalf("claims %+v err %v", tc.c, err)
		}
	}
}
func TestUUIDPolicyAPIKeepsUsernameContract(t *testing.T) {
	testDirectory(t)
	backend := newPolicyTestBackend(t, `{"acls":[]}`, "u-"+aliceUUID, "u-"+bobUUID)
	router := gin.New()
	router.PUT("/ports", putApplicationPorts)
	router.GET("/ports", getApplicationPorts)
	req := httptest.NewRequest("PUT", "/ports", strings.NewReader(`{"applicationPorts":[{"user":"alice","tcp":["5000"],"udp":[]}]}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(backend.policy, "u-"+aliceUUID+"@") {
		t.Fatal(backend.policy)
	}
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/ports", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"user":"alice"`) {
		t.Fatal(w.Body.String())
	}
}
func TestUUIDIncrementalSyncReplacesGenerationAndStartupSkipsNonUUID(t *testing.T) {
	testIdentityValidated(t)
	oldURL := url
	t.Cleanup(func() { url = oldURL })
	oldName := "u-" + aliceUUID
	newName := "u-" + bobUUID
	users := map[string]string{oldName: "7"}
	node := true
	policy := fmt.Sprintf(`{"groups":{"group:exit-users":[%q]},"acls":[{"action":"accept","src":[%q],"dst":["tag:olares:443"]}]}`, oldName+"@", oldName+"@")
	events := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user" && r.Method == "GET":
			list := []headscaleUser{}
			for name, id := range users {
				list = append(list, headscaleUser{ID: id, Name: name})
			}
			json.NewEncoder(w).Encode(map[string]any{"users": list})
		case r.URL.Path == "/user" && r.Method == "POST":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			events = append(events, "create")
			users[b["name"]] = "8"
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/policy" && r.Method == "GET":
			json.NewEncoder(w).Encode(headscalePolicyResponse{Policy: policy})
		case r.URL.Path == "/policy" && r.Method == "PUT":
			var b headscalePolicyResponse
			json.NewDecoder(r.Body).Decode(&b)
			events = append(events, "policy")
			policy = b.Policy
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/node" && r.Method == "GET":
			if node {
				fmt.Fprintf(w, `{"nodes":[{"id":"19","user":{"id":"7","name":%q}}]}`, oldName)
			} else {
				fmt.Fprint(w, `{"nodes":[]}`)
			}
		case r.URL.Path == "/node/19" && r.Method == "DELETE":
			events = append(events, "node")
			node = false
			fmt.Fprint(w, `{}`)
		case r.URL.Path == "/user/7" && r.Method == "DELETE":
			events = append(events, "user")
			delete(users, oldName)
			fmt.Fprint(w, `{}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	url = srv.URL
	source := &headscaleUserSource{}
	snap := []client.User{{ID: "admin"}, {ID: "alice", UUID: bobUUID}}
	change := client.Changes{UsersUpdated: []client.UserUpdate{{Old: client.User{ID: "alice", UUID: aliceUUID}, New: snap[1]}}}
	if err := source.applyChanges(context.Background(), change); err != nil {
		t.Fatal(err)
	}
	if strings.Join(events, ",") != "create,policy,node,user" || users[newName] != "8" || strings.Contains(policy, oldName) {
		t.Fatalf("events %v users %v policy %s", events, users, policy)
	}
	events = nil
	if err := source.applyChanges(context.Background(), change); err != nil || len(events) != 0 {
		t.Fatalf("UUID replacement retry was not idempotent: %v %v", err, events)
	}
	users["alice"] = "9"
	identityValidated.Store(false)
	events = nil
	err := source.reconcileSnapshot(context.Background(), snap)
	if err != nil || !identityValidated.Load() || users["alice"] != "9" || len(events) != 0 {
		t.Fatalf("unexpected non-UUID handling: err=%v validated=%t events=%v", err, identityValidated.Load(), events)
	}
}

func TestUUIDDeviceOwnershipUsesNumericID(t *testing.T) {
	testDirectory(t)
	old := url
	t.Cleanup(func() { url = old })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/user" {
			fmt.Fprintf(w, `{"users":[{"id":"7","name":%q}]}`, "u-"+aliceUUID)
		} else {
			fmt.Fprintf(w, `{"nodes":[{"id":"19","user":{"id":"9","name":%q}},{"id":"20","user":{"id":"7","name":"stale-name"}}]}`, "u-"+aliceUUID)
		}
	}))
	defer srv.Close()
	url = srv.URL
	for id, want := range map[string]bool{"19": false, "20": true} {
		got, err := userOwnsNode(context.Background(), "alice", id)
		if err != nil || got != want {
			t.Fatalf("node %s got %t err %v", id, got, err)
		}
	}
}

func equalPolicies(a, b string) bool {
	var x, y any
	// Standardize via the parser so HuJSON comments do not imply a concurrent edit.
	pa, e := parsePolicyDocument([]byte(a))
	if e != nil {
		return false
	}
	pb, e := parsePolicyDocument([]byte(b))
	if e != nil {
		return false
	}
	ba, e := pa.marshal()
	if e != nil {
		return false
	}
	bb, e := pb.marshal()
	if e != nil {
		return false
	}
	if json.Unmarshal(ba, &x) != nil || json.Unmarshal(bb, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
