package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func userJSON(name, zone string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"annotations":{"bytetrade.io/zone":%q}}}`, name, zone)
}

func readZonesFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSyncSplitDNSZonesListsThenAppliesWatchEvents(t *testing.T) {
	var watchQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("watch") == "1" {
			watchQuery = r.URL.RawQuery
			for _, event := range []string{
				`{"type":"ADDED","object":` + userJSON("bob", " Bob.Olares.com ") + `}`,
				`{"type":"MODIFIED","object":` + userJSON("carol", "bad zone") + `}`,
				`{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"8"}}}`,
				`{"type":"DELETED","object":` + userJSON("alice", "alice.olares.com") + `}`,
			} {
				fmt.Fprintln(w, event)
			}
			return
		}
		fmt.Fprintf(w, `{"metadata":{"resourceVersion":"7"},"items":[%s,%s]}`,
			userJSON("alice", "alice.olares.com"), userJSON("pending", ""))
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "split-dns-zones")
	api := &olaresUserAPI{endpoint: server.URL, token: "token", transport: &http.Transport{}}
	if err := syncTestUserZones(context.Background(), api, path); err != nil {
		t.Fatal(err)
	}
	if got := readZonesFile(t, path); got != "{\"bob.olares.com\":[\"100.64.0.2\"]}\n" {
		t.Fatalf("zones = %q", got)
	}
	if want := "watch=1&allowWatchBookmarks=true&timeoutSeconds=300&resourceVersion=7"; watchQuery != want {
		t.Fatalf("watch query = %q, want %q", watchQuery, want)
	}
}

func TestSyncSplitDNSZonesKeepsFileWhenListFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "split-dns-zones")
	if err := os.WriteFile(path, []byte("alice.olares.com\n"), 0640); err != nil {
		t.Fatal(err)
	}
	api := &olaresUserAPI{endpoint: server.URL, token: "token", transport: &http.Transport{}}
	if err := syncTestUserZones(context.Background(), api, path); err == nil {
		t.Fatal("expected list failure")
	}
	if got := readZonesFile(t, path); got != "alice.olares.com\n" {
		t.Fatalf("zones = %q", got)
	}
}

func TestSplitDNSZonesRejectsInvalidDomains(t *testing.T) {
	zones := map[string]string{
		"valid": " A-b.Example.com ", "duplicate": "a-b.example.com",
		"leading": "-foo.example.com", "trailing": "foo-.example.com",
		"longLabel":  strings.Repeat("a", 64) + ".example.com",
		"longName":   strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 62),
		"emptyLabel": "foo..com", "single": "localhost",
	}
	if got := splitDNSZones(zones); !reflect.DeepEqual(got, []string{"a-b.example.com"}) {
		t.Fatalf("zones = %q", got)
	}
}

func TestSyncSplitDNSZonesRejectsMalformedList(t *testing.T) {
	for _, body := range []string{
		`{}`, `null`, `{"items":[]}`, `{"metadata":{"resourceVersion":"7"}}`, `{"metadata":{"resourceVersion":"7"},"items":null}`,
		`{"metadata":{"resourceVersion":"7"},"items":[{}]}`,
	} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, body)
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "zones")
			if err := os.WriteFile(path, []byte("old.example.com\n"), 0640); err != nil {
				t.Fatal(err)
			}
			api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
			defer api.transport.CloseIdleConnections()
			if err := syncTestUserZones(context.Background(), api, path); err == nil {
				t.Fatal("expected invalid list error")
			}
			if got := readZonesFile(t, path); got != "old.example.com\n" {
				t.Fatalf("zones = %q", got)
			}
		})
	}
}

func syncTestUserZones(ctx context.Context, api *olaresUserAPI, path string) error {
	ipPath := filepath.Join(filepath.Dir(path), "tailscale.ip")
	if err := os.WriteFile(ipPath, []byte("100.64.0.2\n"), 0644); err != nil {
		return err
	}
	return syncSplitDNSZones(ctx, api, func(z []string) {
		plan, err := planSplitDNS(nil, splitSnapshot{domains: z, ready: true}, splitSnapshot{}, false, "100.64.0.2")
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(path, []byte(plan.values[splitMergedKey]+"\n"), 0600); err != nil {
			panic(err)
		}
	})
}

func testIPFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tailscale.ip")
	if err := os.WriteFile(path, []byte("100.64.0.2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSyncSplitDNSZonesIgnoresBookmarksAndUnknownEvents(t *testing.T) {
	for _, endWithError := range []bool{false, true} {
		t.Run(fmt.Sprint(endWithError), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("watch") != "1" {
					fmt.Fprintf(w, `{"metadata":{"resourceVersion":"7"},"items":[%s]}`, userJSON("alice", "alice.example.com"))
					return
				}
				for _, event := range []string{
					`{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"8"}}}`,
					`{"type":"UNKNOWN","object":"ignored"}`,
					`{"type":"ADDED","object":` + userJSON("bob", "bob.example.com") + `}`,
					`{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9"}}}`,
					`{"type":"MODIFIED","object":` + userJSON("bob", "carol.example.com") + `}`,
					`{"type":"DELETED","object":` + userJSON("bob", "carol.example.com") + `}`,
				} {
					fmt.Fprintln(w, event)
				}
				if endWithError {
					fmt.Fprintln(w, `{"type":"ERROR","object":{"code":410,"message":"expired"}}`)
					// Nothing after ERROR may be applied; the caller must relist instead.
					fmt.Fprintln(w, `{"type":"ADDED","object":`+userJSON("late", "late.example.com")+`}`)
				}
			}))
			defer server.Close()
			api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
			defer api.transport.CloseIdleConnections()
			var snapshots [][]string
			err := syncSplitDNSZones(context.Background(), api, func(z []string) { snapshots = append(snapshots, z) })
			if endWithError {
				if err == nil || !strings.Contains(err.Error(), "code=410") {
					t.Fatalf("expired watch not returned: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			want := [][]string{{"alice.example.com"}, {"alice.example.com", "bob.example.com"}, {"alice.example.com", "carol.example.com"}, {"alice.example.com"}}
			if !reflect.DeepEqual(snapshots, want) {
				t.Fatalf("published snapshots=%v, want=%v", snapshots, want)
			}
		})
	}
}
