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
	"strings"
	"testing"
	"time"
)

const vaultBase = "/internal/vault/users/" + aliceUUID

func vaultTestRouter(t *testing.T, upstream http.HandlerFunc) http.Handler {
	t.Helper()
	testIdentityValidated(t)
	old := reviewServiceAccountToken
	t.Cleanup(func() { reviewServiceAccountToken = old })
	reviewServiceAccountToken = func(_ context.Context, token, audience string) (string, error) {
		if audience != "headscale-authkey-svc.os-network.svc" {
			t.Errorf("unexpected audience %q", audience)
		}
		switch token {
		case "vault":
			return "system:serviceaccount:os-framework:bfl-vault", nil
		case "another-namespace":
			return "system:serviceaccount:other:bfl-vault", nil
		case "bootstrap":
			return bootstrapServiceAccount, nil
		default:
			return "", errors.New("invalid token or audience")
		}
	}
	mockBootstrapHeadscale(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != headers["Authorization"] || r.Header.Get("X-Authorization") != "" {
			t.Error("caller credentials forwarded to Headscale")
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" && r.URL.Path == "/user" {
			fmt.Fprintf(w, `{"users":[{"id":"41","name":"u-%s"},{"id":"42","name":"u-%s"}]}`, aliceUUID, bobUUID)
			return
		}
		upstream(w, r)
	})
	return newAuthKeyRouter()
}

func vaultRequest(t *testing.T, router http.Handler, method, path, token string, want int) string {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("X-Authorization", "Bearer unrelated-user")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s returned %d, want %d", method, path, rec.Code, want)
	}
	if want != 503 && rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("missing no-store")
	}
	return rec.Body.String()
}

func TestVaultServiceAccountOnly(t *testing.T) {
	router := vaultTestRouter(t, func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream request %s", r.URL.Path)
	})
	for _, route := range []struct{ method, path string }{
		{"POST", "/preauthkey"}, {"GET", "/preauthkeys"}, {"POST", "/preauthkey/1/expire"},
		{"GET", "/node"}, {"DELETE", "/node/7"},
	} {
		for token, status := range map[string]int{"": 401, "wrong-audience": 401, "bootstrap": 403, "another-namespace": 403} {
			vaultRequest(t, router, route.method, vaultBase+route.path, token, status)
		}
	}
	for _, uuid := range []string{"alice", "41", "u-" + aliceUUID, "00000000-0000-0000-0000-000000000000"} {
		vaultRequest(t, router, "GET", "/internal/vault/users/"+uuid+"/node", "vault", 400)
	}
	vaultRequest(t, router, "GET", "/internal/vault/users/33333333-3333-3333-8333-333333333333/node", "vault", 404)
	vaultRequest(t, router, "DELETE", vaultBase+"/node/0", "vault", 400)
	vaultRequest(t, router, "POST", vaultBase+"/preauthkey/invalid/expire", "vault", 400)
	// The service token alone must not authenticate as a legacy user.
	req := httptest.NewRequest("GET", "/headscale/preauthkeys", nil)
	req.Header.Set("Authorization", "Bearer vault")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("legacy route status %d", w.Code)
	}
	testIdentityGate(t, false)
	vaultRequest(t, router, "DELETE", vaultBase+"/node/1", "vault", 503)
	vaultRequest(t, router, "POST", vaultBase+"/preauthkey/1/expire", "vault", 503)
	vaultRequest(t, router, "POST", vaultBase+"/preauthkey", "vault", 503)
}

func TestVaultIssueSingleUseKey(t *testing.T) {
	setupPreAuthKeyUser(t)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	const secret = "hskey-auth-test-secret"
	calls := 0
	router := vaultTestRouter(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/preauthkey" {
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
		}
		var key createPreAuthKeyRequest
		if err := json.NewDecoder(r.Body).Decode(&key); err != nil {
			t.Error(err)
		}
		expiry, err := time.Parse(time.RFC3339, key.Expiration)
		if err != nil || time.Until(expiry) < 4*time.Minute || time.Until(expiry) > 5*time.Minute {
			t.Error("expected five minute validity")
		}
		if key.User != "41" || key.Reusable || len(key.AclTags) != 0 || key.Ephemeral != (calls == 1) {
			t.Error("unexpected key options")
		}
		calls++
		fmt.Fprintf(w, `{"preAuthKey":{"id":"17","key":%q,"user":{"id":"41"},"ephemeral":%t,"expiration":%q}}`, secret, key.Ephemeral, key.Expiration)
	})
	vaultRequest(t, router, "POST", vaultBase+"/preauthkey?ephemeral=invalid", "vault", 400)
	vaultRequest(t, router, "POST", "/internal/vault/users/"+bobUUID+"/preauthkey", "vault", 403)
	for i, query := range []string{"?user=42&reusable=true&aclTags=tag:olares", "?ephemeral=true"} {
		body := vaultRequest(t, router, "POST", vaultBase+"/preauthkey"+query, "vault", 200)
		var result struct {
			Data struct {
				Key struct {
					keyMetadata
					Secret string `json:"key"`
				} `json:"preAuthKey"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &result); err != nil {
			t.Fatal(err)
		}
		key := result.Data.Key
		if key.ID != "17" || key.Secret != secret || key.Reusable || key.Ephemeral != (i == 1) || key.Expiration == nil {
			t.Fatal("missing or incorrect issued key")
		}
	}
	if calls != 2 || strings.Contains(logs.String(), secret) {
		t.Fatal("unexpected issuance count or sensitive log")
	}
}

func TestVaultCleanupAfterNameReuse(t *testing.T) {
	users := testDirectory(t)
	*users = (*users)[:2]
	(*users)[1].UUID = bobUUID // The same login now belongs to a new identity.
	var writes []string
	router := vaultTestRouter(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /node":
			fmt.Fprint(w, `{"nodes":[
				{"id":"1","user":{"id":"41"},"online":false,"machineKey":"secret","preAuthKey":{"id":"3","ephemeral":true,"key":"secret"}},
				{"id":"2","user":{"id":"42"}},{"id":"3","user":{"id":"41"},"tags":["tag:olares"]},
				{"id":"4","user":{"id":"41"},"forcedTags":["tag:system"]},{"id":"5","user":{"id":"41"}}]}`)
		case "GET /preauthkey":
			fmt.Fprint(w, `{"preAuthKeys":[
				{"id":"1","user":{"id":"41"},"key":"secret","used":false},
				{"id":"2","user":{"id":"42"}},{"id":"3","user":{"id":"41"},"ephemeral":true,"used":true},
				{"id":"4","user":{"id":"41"},"aclTags":["tag:olares"]},{"id":"5","user":null}]}`)
		case "DELETE /node/5":
			writes = append(writes, "delete 5")
			fmt.Fprint(w, "{}")
		case "POST /preauthkey/expire":
			var data map[string]string
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
				t.Error(err)
			}
			writes = append(writes, "expire "+data["id"])
			fmt.Fprint(w, "{}")
		default:
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
		}
	})
	vaultRequest(t, router, "POST", vaultBase+"/preauthkey", "vault", 403)
	t.Setenv("LLDAP_READONLY_URL", "") // Cleanup cannot depend on the live account.
	nodes := vaultRequest(t, router, "GET", vaultBase+"/node", "vault", 200)
	keys := vaultRequest(t, router, "GET", vaultBase+"/preauthkeys", "vault", 200)
	if strings.Contains(nodes+keys, "secret") || !strings.Contains(nodes, `"nodes":[{"id":"1","preAuthKey":{"id":"3","ephemeral":true}},{"id":"5","preAuthKey":null}]`) {
		t.Fatal("unexpected node metadata or leaked key")
	}
	var list struct {
		Data struct {
			Keys []keyMetadata `json:"preAuthKeys"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(keys), &list); err != nil {
		t.Fatal(err)
	}
	k := list.Data.Keys
	if len(k) != 2 || k[0].ID != "1" || k[1].ID != "3" || !k[1].Used || !k[1].Ephemeral {
		t.Fatal("incorrect key scope or metadata")
	}
	for _, id := range []string{"2", "3", "4", "99"} {
		vaultRequest(t, router, "DELETE", vaultBase+"/node/"+id, "vault", 404)
	}
	for id, status := range map[string]int{"2": 404, "3": 409, "4": 404, "5": 404, "99": 404} {
		vaultRequest(t, router, "POST", vaultBase+"/preauthkey/"+id+"/expire", "vault", status)
	}
	vaultRequest(t, router, "POST", vaultBase+"/preauthkey/01/expire", "vault", 200)
	vaultRequest(t, router, "DELETE", vaultBase+"/node/5", "vault", 200)
	if strings.Join(writes, ",") != "expire 1,delete 5" {
		t.Fatalf("unexpected writes %v", writes)
	}
}

func TestVaultRejectsInvalidHeadscaleResponses(t *testing.T) {
	setupPreAuthKeyUser(t)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	for _, tc := range []struct {
		name, method, path string
		status             int
		body               string
	}{
		{"node list unavailable", "GET", "/node", 503, `{"key":"secret"}`},
		{"node list incomplete", "DELETE", "/node/1", 200, `{"nodes":null}`},
		{"missing node key id", "GET", "/node", 200, `{"nodes":[{"id":"1","user":{"id":"41"},"preAuthKey":{"key":"secret"}}]}`},
		{"missing key id", "GET", "/preauthkeys", 200, `{"preAuthKeys":[{"user":{"id":"41"},"key":"secret"}]}`},
		{"key list incomplete", "POST", "/preauthkey/1/expire", 200, `{"key":"secret"}`},
		{"issue failed", "POST", "/preauthkey", 500, `{"key":"secret"}`},
		{"invalid issue response", "POST", "/preauthkey", 200, `{"preAuthKey":{"id":"1","key":"hskey-auth-secret","reusable":true}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := vaultTestRouter(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" && !(tc.path == "/preauthkey" && r.Method == "POST") {
					t.Errorf("unexpected mutation %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			body := vaultRequest(t, router, tc.method, vaultBase+tc.path, "vault", 502)
			if strings.Contains(body+logs.String(), "secret") {
				t.Fatal("sensitive material in error response or log")
			}
		})
	}
}
