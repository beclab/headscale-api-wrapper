package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestDeviceHelpersFilterOwnershipAndUseRESTPaths(t *testing.T) {
	testDirectory(t)
	preAuthKey := map[string]any{"id": "3", "ephemeral": true, "key": "test-key", "used": true, "future": "keep", "user": map[string]string{"id": "41", "name": "u-" + aliceUUID}}
	nodes := []map[string]any{
		{"id": "1", "name": "alice-laptop", "preAuthKey": preAuthKey, "user": map[string]string{"id": "41", "name": "u-" + aliceUUID}},
		{"id": "2", "name": "bob-laptop", "user": map[string]string{"id": "42", "name": "u-" + bobUUID}},
	}
	deleted := ""
	renamed := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/user" && r.Method == http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"users": []headscaleUser{{ID: "41", Name: "u-" + aliceUUID}, {ID: "42", Name: "u-" + bobUUID}}})
		case r.URL.Path == "/node" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": nodes})
		case strings.HasPrefix(r.URL.Path, "/node/") && r.Method == http.MethodDelete:
			deleted = strings.TrimPrefix(r.URL.Path, "/node/")
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": deleted})
		case strings.HasPrefix(r.URL.Path, "/node/") && r.Method == http.MethodPost:
			renamed = r.URL.EscapedPath()
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "name": "alice mac", "future": "keep", "preAuthKey": preAuthKey, "user": map[string]string{"id": "41"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	oldURL, oldHeaders := url, headers
	url, headers = server.URL, map[string]string{}
	t.Cleanup(func() {
		url, headers = oldURL, oldHeaders
		server.Close()
	})

	ctx := context.Background()
	filtered, err := getDevicesForUser(ctx, "alice")
	if err != nil || len(filtered.Nodes) != 1 {
		t.Fatalf("filtered nodes=%d err=%v", len(filtered.Nodes), err)
	}
	assertPresentedNode := func(node map[string]any) {
		t.Helper()
		owner := node["user"].(map[string]any)
		wantKey := map[string]any{"id": "3", "ephemeral": true, "key": "test-key", "used": true, "future": "keep", "user": map[string]any{"id": "41", "name": "alice"}}
		if owner["name"] != "alice" || owner["id"] != "41" || !reflect.DeepEqual(node["preAuthKey"], wantKey) {
			t.Fatalf("incorrect node user presentation: %#v", node)
		}
	}
	var listed map[string]any
	if err := json.Unmarshal(filtered.Nodes[0], &listed); err != nil {
		t.Fatal(err)
	}
	assertPresentedNode(listed)
	if owns, err := userOwnsNode(ctx, "alice", "1"); err != nil || !owns {
		t.Fatalf("alice ownership=%t err=%v", owns, err)
	}
	if owns, err := userOwnsNode(ctx, "alice", "2"); err != nil || owns {
		t.Fatalf("foreign ownership=%t err=%v", owns, err)
	}

	// Ownership is known before the mutation; response presentation needs no directory.
	t.Setenv("LLDAP_READONLY_URL", "http://127.0.0.1:1")
	result, err := renameDevice(ctx, "1", "alice mac", "alice")
	if err != nil {
		t.Fatal(err)
	}
	node := result.(map[string]interface{})["node"].(map[string]interface{})
	assertPresentedNode(node)
	owner := node["user"].(map[string]interface{})
	if owner["name"] != "alice" || owner["id"] != "41" || node["id"] != "1" || node["name"] != "alice mac" || node["future"] != "keep" {
		t.Fatalf("changed rename response contract: %#v", result)
	}
	if renamed != "/node/1/rename/alice%20mac" {
		t.Fatalf("rename path=%q", renamed)
	}
	if _, err := removeDevice(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	if deleted != "1" {
		t.Fatalf("deleted node=%q", deleted)
	}
}
