package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func testIdentityValidated(t *testing.T) {
	t.Helper()
	previous := identityState.Load()
	identityState.Store(identityValidated)
	t.Cleanup(func() { identityState.Store(previous) })
}
func testIdentityMode(t *testing.T, mode string) {
	t.Helper()
	previous := identityMode
	identityMode = mode
	t.Cleanup(func() { identityMode = previous })
	testIdentityValidated(t)
}

func TestIdentityGateTransitions(t *testing.T) {
	testIdentityMode(t, identityModeUserID)
	if err := configureIdentityMode("auto"); err == nil {
		t.Fatal("accepted automatic mode")
	}
	if err := configureIdentityMode(identityModeUserID); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(identityWriteGuard())
	router.GET("/readyz", identityReadiness)
	writes := 0
	for _, path := range []string{"/policy", "/bootstrap/tailscale-authkey"} {
		router.POST(path, func(c *gin.Context) { writes++; c.Status(200) })
	}
	router.GET(proxyPrefix+preauthkeyStr, func(c *gin.Context) { writes++; c.Status(200) })
	cases := []struct {
		err     error
		state   uint32
		ready   int
		allowed bool
	}{
		{errors.New("directory down"), identityPending, 200, false},
		{errIdentityConflict, identityConflict, 503, false},
		{errors.New("directory down"), identityConflict, 503, false},
		{nil, identityValidated, 200, true},
		{errors.New("directory down after startup"), identityValidated, 200, true},
	}
	for _, tc := range cases {
		identityValidationResult(tc.err)
		if identityState.Load() != tc.state {
			t.Fatalf("state=%d want=%d", identityState.Load(), tc.state)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		if w.Code != tc.ready {
			t.Fatalf("readiness %d", w.Code)
		}
		for _, req := range [][2]string{{"POST", "/policy"}, {"POST", "/bootstrap/tailscale-authkey"}, {"GET", proxyPrefix + preauthkeyStr}} {
			before := writes
			w = httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(req[0], req[1], nil))
			if tc.allowed && w.Code != 200 || !tc.allowed && (w.Code != 503 || writes != before) {
				t.Fatalf("gate %v code=%d writes=%d", req, w.Code, writes)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if checkIdentityWrite(ctx) == nil {
		t.Fatal("canceled write allowed")
	}
}

func TestLegacySessionDoesNotRequireUUIDOrDirectory(t *testing.T) {
	testIdentityMode(t, identityModeUserID)
	t.Setenv("LLDAP_READONLY_URL", "http://127.0.0.1:1")
	previous := verifySessionToken
	t.Cleanup(func() { verifySessionToken = previous })
	verifySessionToken = func(context.Context, string) (tokenClaims, error) { return tokenClaims{Username: "alice"}, nil }
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Authorization", "legacy-token")
	if user, err := authenticatedUser(req); err != nil || user != "alice" {
		t.Fatalf("user=%q err=%v", user, err)
	}
}
