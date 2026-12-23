package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func setupPreAuthKeyUser(t *testing.T) {
	t.Helper()
	testDirectory(t)
	oldURL, oldVerify, oldAvailable := url, verifySessionToken, verifyOlaresUserAvailable
	t.Cleanup(func() { url, verifySessionToken, verifyOlaresUserAvailable = oldURL, oldVerify, oldAvailable })
	verifyOlaresUserAvailable = func(_ context.Context, username string) (bool, error) {
		return username == "alice", nil
	}
	verifySessionToken = func(context.Context, string) (tokenClaims, error) {
		return tokenClaims{Username: "alice", IssuedAt: 1767225601}, nil
	}
}

func requestPreAuthKey(t *testing.T, router http.Handler, method, path string, status int) string {
	t.Helper()
	req := httptest.NewRequest(method, "/headscale/"+path, nil)
	req.Header.Set("X-Authorization", "Bearer alice-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Fatalf("%s status=%d, want %d; body=%s", path, rec.Code, status, rec.Body)
	}
	return rec.Body.String()
}

func TestPreAuthKeyManagement(t *testing.T) {
	setupPreAuthKeyUser(t)
	var expired []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /user":
			_, _ = w.Write([]byte(`{"users":[{"id":"42","name":"u-` + aliceUUID + `"}]}`))
		case "GET /preauthkey":
			_, _ = w.Write([]byte(`{"preAuthKeys":[
				{"id":"1","user":{"id":"42"},"key":"secret","ephemeral":true},
				{"id":"2","user":{"id":"43"}},{"id":"3","user":null}]}`))
		case "POST /preauthkey/expire":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			expired = append(expired, body["id"])
			_, _ = w.Write([]byte("{}"))
		default:
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	url = server.URL
	router := gin.New()
	router.Use(identityWriteGuard())
	registerPreAuthKeys(router)
	for method, path := range map[string]string{"GET": "preauthkeys", "POST": "preauthkey/1/expire"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, "/headscale/"+path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s: status=%d", path, rec.Code)
		}
	}
	body := requestPreAuthKey(t, router, "GET", "preauthkeys", 200)
	var result struct {
		Data struct {
			Keys []keyMetadata `json:"preAuthKeys"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatal(err)
	}
	keys := result.Data.Keys
	if len(keys) != 1 || keys[0].ID != "1" || !keys[0].Ephemeral || strings.Contains(body, "secret") {
		t.Fatalf("unexpected key metadata: %s", body)
	}
	requestPreAuthKey(t, router, "POST", "preauthkey/invalid/expire", 400)
	requestPreAuthKey(t, router, "POST", "preauthkey/2/expire", 404)
	requestPreAuthKey(t, router, "POST", "preauthkey/3/expire", 404)
	requestPreAuthKey(t, router, "POST", "preauthkey/1/expire", 200)
	requestPreAuthKey(t, router, "POST", "preauthkey/01/expire", 200)
	if len(expired) != 2 || expired[0] != "1" || expired[1] != "1" {
		t.Fatalf("expired keys: %v", expired)
	}
}

func TestInvalidEphemeralSkipsHeadscaleLookup(t *testing.T) {
	setupPreAuthKeyUser(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("invalid ephemeral reached Headscale: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	url = server.URL
	router := gin.New()
	registerPreAuthKeys(router)
	requestPreAuthKey(t, router, "GET", "preauthkey?ephemeral=invalid", http.StatusBadRequest)
}

func TestExpirePreAuthKeyRequiresValidatedIdentity(t *testing.T) {
	setupPreAuthKeyUser(t)
	testIdentityGate(t, false)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/user":
			_, _ = w.Write([]byte(`{"users":[{"id":"42","name":"u-` + aliceUUID + `"}]}`))
		case "/preauthkey":
			_, _ = w.Write([]byte(`{"preAuthKeys":[{"id":"1","user":{"id":"42"}}]}`))
		default:
			t.Errorf("unexpected request while identity gate closed: %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	url = server.URL
	// Check the write itself even if a router omits the startup middleware.
	router := gin.New()
	registerPreAuthKeys(router)
	requestPreAuthKey(t, router, "POST", "preauthkey/1/expire", http.StatusServiceUnavailable)

	guarded := gin.New()
	guarded.Use(identityWriteGuard())
	registerPreAuthKeys(guarded)
	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, httptest.NewRequest("POST", "/headscale/preauthkey/1/expire", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 before authentication, got %d", rec.Code)
	}
}

func TestPreAuthKeyUpstreamResponses(t *testing.T) {
	setupPreAuthKeyUser(t)
	router := gin.New()
	registerPreAuthKeys(router)
	const sensitive = `{"key":"secret-value"}`
	for _, tc := range []struct {
		name          string
		expire        bool
		status        int // zero simulates a transport failure
		body, wantLog string
	}{
		{"empty list", false, 200, `{"preAuthKeys":[]}`, ""},
		{"missing list", false, 200, sensitive, "list preauth keys failed: invalid response status=200"},
		{"malformed list", false, 200, sensitive + "!", "list preauth keys failed: invalid response status=200"},
		{"list unavailable", false, 503, sensitive, "list preauth keys failed: status=503"},
		{"list disconnected", false, 0, "", "list preauth keys failed: transport error"},
		{"expire missing", true, 404, sensitive, "expire preauth key failed: status=404"},
		{"expire unavailable", true, 500, sensitive, "expire preauth key failed: status=500"},
		{"expire disconnected", true, 0, "", "expire preauth key failed: transport error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(previous)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "GET /user":
					_, _ = w.Write([]byte(`{"users":[{"id":"42","name":"u-` + aliceUUID + `"}]}`))
					return
				case "GET /preauthkey":
					if tc.expire {
						_, _ = w.Write([]byte(`{"preAuthKeys":[{"id":"1","user":{"id":"42"},"key":"secret-value"}]}`))
						return
					}
				case "POST /preauthkey/expire":
					if !tc.expire {
						t.Error("unexpected expire request")
					}
				default:
					t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
				}
				if tc.status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			url = server.URL
			if tc.wantLog == "" {
				body := requestPreAuthKey(t, router, "GET", "preauthkeys", http.StatusOK)
				if !strings.Contains(body, `"preAuthKeys":[]`) {
					t.Fatalf("expected empty array: %s", body)
				}
				return
			}
			method, path := "GET", "preauthkeys"
			if tc.expire {
				method, path = "POST", "preauthkey/1/expire"
			}
			body := requestPreAuthKey(t, router, method, path, http.StatusBadGateway)
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Errorf("missing log %q in %s", tc.wantLog, logs.String())
			}
			if strings.Contains(body+logs.String(), "secret-value") {
				t.Error("preauth key exposed in response or log")
			}
		})
	}
}
