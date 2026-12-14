package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beclab/lldap/clients/go/client"
	"github.com/gin-gonic/gin"
)

func testIdentityGate(t *testing.T, validated bool) {
	t.Helper()
	previous := identityValidated.Swap(validated)
	t.Cleanup(func() { identityValidated.Store(previous) })
}

func testIdentityValidated(t *testing.T) {
	t.Helper()
	testIdentityGate(t, true)
}

func TestAPIUserWritesWaitForIdentityValidation(t *testing.T) {
	testIdentityGate(t, false)
	router := newAPIRouter()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, proxyPrefix+nodePath+"/19", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected identity gate before user authentication, got %d", w.Code)
	}
}

func TestAPIReadyWhileUserWritesWaitForBothSnapshots(t *testing.T) {
	b := newIdentityBackend(t)
	identityValidated.Store(false)
	router := newAPIRouter()
	check := func(writesEnabled bool) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("HTTP readiness=%d want=200", w.Code)
		}
		if err := checkIdentityWrite(context.Background()); (writesEnabled && err != nil) || (!writesEnabled && !errors.Is(err, errIdentityNotValidated)) {
			t.Fatalf("writesEnabled=%t, gate error=%v", writesEnabled, err)
		}
	}
	s := &headscaleUserSource{}
	ctx := context.Background()
	check(false)
	if err := s.reconcileSnapshot(ctx, nil); err == nil {
		t.Fatal("accepted incomplete directory")
	}
	check(false)
	snapshot := []client.User{{ID: "admin"}}
	b.failList = true
	if err := s.reconcileSnapshot(ctx, snapshot); err == nil {
		t.Fatal("accepted unavailable Headscale list")
	}
	check(false)
	b.failList = false
	b.users["admin"] = "7"
	if err := s.reconcileSnapshot(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	check(true)
	b.failList = true
	if err := s.reconcileSnapshot(ctx, snapshot); err == nil {
		t.Fatal("expected list failure")
	}
	check(true)
}

func TestIdentityWriteGuard(t *testing.T) {
	testIdentityGate(t, false)
	router := gin.New()
	router.Use(identityWriteGuard())
	writes := 0
	handler := func(c *gin.Context) { writes++; c.Status(http.StatusOK) }
	router.PUT("/internal/policy/application-ports", handler)
	router.GET(proxyPrefix+preauthkeyStr, handler)
	for _, req := range [][2]string{{http.MethodPut, "/internal/policy/application-ports"}, {http.MethodGet, proxyPrefix + preauthkeyStr}} {
		for _, ready := range []bool{false, true} {
			identityValidated.Store(ready)
			before := writes
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(req[0], req[1], nil))
			if ready && (w.Code != http.StatusOK || writes != before+1) || !ready && (w.Code != http.StatusServiceUnavailable || writes != before) {
				t.Fatalf("gate %v ready=%t code=%d writes=%d", req, ready, w.Code, writes)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(checkIdentityWrite(ctx), context.Canceled) {
		t.Fatal("canceled write allowed")
	}
}
