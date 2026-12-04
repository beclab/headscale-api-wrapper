package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestPreAuthKeyIsSingleUseAndShortLived(t *testing.T) {
	testDirectory(t)
	gin.SetMode(gin.TestMode)
	originalURL, originalToken, originalAvailable := url, verifySessionToken, verifyOlaresUserAvailable
	t.Cleanup(func() {
		url, verifySessionToken, verifyOlaresUserAvailable = originalURL, originalToken, originalAvailable
	})
	verifySessionToken = func(context.Context, string) (tokenClaims, error) {
		return tokenClaims{Username: "alice", IssuedAt: 1767225601}, nil
	}
	verifyOlaresUserAvailable = func(_ context.Context, username string) (bool, error) {
		return username == "alice", nil
	}
	var issued []createPreAuthKeyRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user":
			_, _ = w.Write([]byte(`{"users":[{"id":"42","name":"u-11111111-1111-3111-8111-111111111111"},{"id":"43","name":"u-22222222-2222-3222-8222-222222222222"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/preauthkey":
			var request createPreAuthKeyRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			issued = append(issued, request)
			// The write succeeded; an absent owner name must not turn it into 500.
			_, _ = w.Write([]byte(`{"preAuthKey":{"key":"test-key","reusable":false,"user":{"id":"42"},"future":"keep"}}`))
		default:
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	url = server.URL
	router := gin.New()
	router.GET("/headscale/preauthkey", getPreAuthKey)
	before := time.Now().UTC()
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest(http.MethodGet, "/headscale/preauthkey", nil)
		request.Header.Set("X-Authorization", "Bearer alice-token")
		request.Header.Set("X-BFL-USER", "bob")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		var body struct {
			Data struct {
				PreAuthKey struct {
					Key    string        `json:"key"`
					Future string        `json:"future"`
					User   headscaleUser `json:"user"`
				} `json:"preAuthKey"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		key := body.Data.PreAuthKey
		if key.User.Name != "alice" || key.User.ID != "42" || key.Key != "test-key" || key.Future != "keep" {
			t.Fatalf("changed preauthkey response contract: %s", response.Body.String())
		}
	}
	after := time.Now().UTC()
	if len(issued) != 2 {
		t.Fatalf("created %d keys, want a fresh key for each request", len(issued))
	}
	for _, request := range issued {
		if request.User != "42" || request.Reusable || request.Ephemeral || len(request.AclTags) != 0 {
			t.Fatalf("unexpected key registration properties: %+v", request)
		}
		expiration, err := time.Parse(time.RFC3339, request.Expiration)
		if err != nil {
			t.Fatal(err)
		}
		// RFC3339 serialization truncates fractional seconds.
		if expiration.Before(before.Add(5*time.Minute).Truncate(time.Second)) || expiration.After(after.Add(5*time.Minute)) {
			t.Fatalf("expiration %s is not five minutes after issuance", request.Expiration)
		}
	}
}

func TestPreAuthKeyRejectsUnavailableOlaresUser(t *testing.T) {
	testDirectory(t)
	gin.SetMode(gin.TestMode)
	originalVerifyToken := verifySessionToken
	originalVerifyAvailable := verifyOlaresUserAvailable
	t.Cleanup(func() {
		verifySessionToken = originalVerifyToken
		verifyOlaresUserAvailable = originalVerifyAvailable
	})
	verifySessionToken = func(context.Context, string) (tokenClaims, error) {
		return tokenClaims{Username: "alice", IssuedAt: 1767225601}, nil
	}
	verifyOlaresUserAvailable = func(_ context.Context, username string) (bool, error) {
		if username != "alice" {
			t.Fatalf("username = %q, want alice", username)
		}
		return false, nil
	}

	router := gin.New()
	router.GET("/headscale/preauthkey", getPreAuthKey)
	request := httptest.NewRequest(http.MethodGet, "/headscale/preauthkey", nil)
	request.Header.Set("X-Authorization", "Bearer old-token")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusForbidden, response.Body.String())
	}
}

func TestAuthenticatedUserUsesVerifiedTokenIdentity(t *testing.T) {
	testDirectory(t)
	original := verifySessionToken
	verifySessionToken = func(ctx context.Context, token string) (tokenClaims, error) {
		return tokenClaims{Username: "alice", IssuedAt: 1767225601}, nil
	}
	defer func() { verifySessionToken = original }()

	req, _ := http.NewRequest(http.MethodGet, "/headscale/preauthkey", nil)
	req.Header.Set("X-Authorization", "token")
	req.Header.Set("X-BFL-USER", "alice")
	got, err := authenticatedUser(req)
	if err != nil {
		t.Fatal(err)
	}
	if got != "alice" {
		t.Fatalf("got user %q, want alice", got)
	}
}

func TestAuthenticatedUserIgnoresCallerSelectedUser(t *testing.T) {
	testDirectory(t)
	original := verifySessionToken
	verifySessionToken = func(ctx context.Context, token string) (tokenClaims, error) {
		return tokenClaims{Username: "alice", IssuedAt: 1767225601}, nil
	}
	defer func() { verifySessionToken = original }()

	req, _ := http.NewRequest(http.MethodGet, "/headscale/preauthkey", nil)
	req.Header.Set("X-Authorization", "token")
	req.Header.Set("X-BFL-USER", "bob")
	got, err := authenticatedUser(req)
	if err != nil {
		t.Fatal(err)
	}
	if got != "alice" {
		t.Fatalf("got user %q, want token user alice", got)
	}
}

func TestAuthenticatedUserRejectsInvalidSession(t *testing.T) {
	original := verifySessionToken
	verifySessionToken = func(ctx context.Context, token string) (tokenClaims, error) {
		return tokenClaims{}, errors.New("invalid session")
	}
	defer func() { verifySessionToken = original }()

	req, _ := http.NewRequest(http.MethodGet, "/headscale/preauthkey", nil)
	req.Header.Set("X-Authorization", "token")
	if _, err := authenticatedUser(req); err == nil {
		t.Fatal("expected invalid session to be rejected")
	}
}

func TestVerifyOlaresSessionTokenUsesVerifiedClaims(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"exp":123,"username":"alice","groups":["users"]}`))
	}))
	defer server.Close()
	t.Setenv("TOKEN_VERIFY_URL", server.URL)

	claims, err := verifyOlaresSessionToken(context.Background(), "token")
	if err != nil {
		t.Fatal(err)
	}
	if claims.Username != "alice" {
		t.Fatalf("got username %q, want alice", claims.Username)
	}
}

func TestTokenVerificationFailureStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previous := verifySessionToken
	t.Cleanup(func() { verifySessionToken = previous })
	verifySessionToken = verifyOlaresSessionToken
	cases := []struct {
		name             string
		status           int
		body             string
		transportFailure bool
		want             int
	}{
		{name: "invalid JWT", status: 400, body: `"access_token verify invalid JWT"`, want: 401},
		{name: "expired JWT", status: 400, body: `"Expired JWT"`, want: 401},
		{name: "revoked JWT", status: 400, body: `"JWT was logged out"`, want: 401},
		{name: "unauthorized", status: 401, want: 401},
		{name: "forbidden", status: 403, want: 401},
		{name: "server error", status: 500, want: 503},
		{name: "unavailable", status: 503, want: 503},
		{name: "wrong endpoint", status: 404, want: 503},
		{name: "rate limited", status: 429, want: 503},
		{name: "invalid JSON", status: 200, body: `not-json`, want: 503},
		{name: "missing username", status: 200, body: `{}`, want: 503},
		{name: "empty username", status: 200, body: `{"username":" "}`, want: 503},
		{name: "transport failure", transportFailure: true, want: 503},
	}
	for _, mode := range []string{identityModeUserID, identityModeUUID} {
		t.Run(mode, func(t *testing.T) {
			testIdentityMode(t, mode)
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path != "/verify" {
							t.Error("failed verification reached directory or Headscale")
							w.WriteHeader(500)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
						_, _ = w.Write([]byte(tc.body))
					}))
					t.Cleanup(server.Close)
					t.Setenv("TOKEN_VERIFY_URL", server.URL+"/verify")
					t.Setenv("LLDAP_READONLY_URL", server.URL+"/directory")
					oldURL := url
					url = server.URL + "/headscale"
					t.Cleanup(func() { url = oldURL })
					if tc.transportFailure {
						server.Close()
					}
					router := gin.New()
					router.GET("/protected", requireAuthenticatedUser(), func(c *gin.Context) { c.Status(204) })
					router.GET("/preauthkey", getPreAuthKey)
					for _, path := range []string{"/protected", "/preauthkey"} {
						req := httptest.NewRequest(http.MethodGet, path, nil)
						req.Header.Set("X-Authorization", "test-token")
						resp := httptest.NewRecorder()
						router.ServeHTTP(resp, req)
						if resp.Code != tc.want {
							t.Fatalf("%s: got %d want %d: %s", path, resp.Code, tc.want, resp.Body.String())
						}
					}
					if identityState.Load() != identityValidated {
						t.Fatal("verification failure closed startup gate")
					}
				})
			}
		})
	}
}

func TestAuthenticationStatusDistinguishesDirectoryFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	valid := `{"users":[{"id":"admin"},{"id":"alice","uuid":"11111111-1111-3111-8111-111111111111","creationDate":"2026-01-01T00:00:00Z"}]}`
	cases := []struct {
		name         string
		body         string
		status       int
		iat          int64
		invalidToken bool
		want         int
	}{
		{name: "directory unavailable", status: 503, want: 503},
		{name: "invalid directory response", body: `not-json`, want: 503},
		{name: "incomplete directory", body: `{"users":[]}`, want: 503},
		{name: "missing account", body: `{"users":[{"id":"admin"}]}`, want: 401},
		{name: "invalid creation time", body: `{"users":[{"id":"admin"},{"id":"alice","uuid":"11111111-1111-3111-8111-111111111111","creationDate":"bad"}]}`, want: 503},
		{name: "old session", body: valid, iat: 1767225599, want: 401},
		{name: "same-second session", body: valid, iat: 1767225600, want: 401},
		{name: "invalid token", body: valid, invalidToken: true, want: 401},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			testIdentityMode(t, identityModeUUID)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.invalidToken {
					t.Error("invalid token reached directory")
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(server.Close)
			t.Setenv("LLDAP_READONLY_URL", server.URL)
			previous := verifySessionToken
			t.Cleanup(func() { verifySessionToken = previous })
			verifySessionToken = func(context.Context, string) (tokenClaims, error) {
				if tc.invalidToken {
					return tokenClaims{}, errors.New("invalid token")
				}
				iat := tc.iat
				if iat == 0 {
					iat = 1767225601
				}
				return tokenClaims{Username: "alice", IssuedAt: iat}, nil
			}
			router := gin.New()
			router.GET("/protected", requireAuthenticatedUser(), func(c *gin.Context) { c.Status(204) })
			router.GET("/preauthkey", getPreAuthKey)
			for _, path := range []string{"/protected", "/preauthkey"} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set("X-Authorization", "test-token")
				resp := httptest.NewRecorder()
				router.ServeHTTP(resp, req)
				if resp.Code != tc.want {
					t.Fatalf("%s: got %d want %d: %s", path, resp.Code, tc.want, resp.Body.String())
				}
			}
			if identityState.Load() != identityValidated {
				t.Fatal("request failure closed startup gate")
			}
		})
	}
}
