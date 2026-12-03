package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
)

func dnsApp(name, domain string, users map[string]string) splitDNSApplication {
	var app splitDNSApplication
	app.Metadata.Name = name
	blob := func(d string) string {
		b, _ := json.Marshal(map[string]any{"web": map[string]string{"third_party_domain": d, "third_level_domain": "alias"}})
		return string(b)
	}
	app.Spec.Settings = map[string]string{"customDomain": blob(domain)}
	app.Spec.UserSettings = make(map[string]map[string]string)
	for user, domain := range users {
		app.Spec.UserSettings[user] = map[string]string{"customDomain": blob(domain)}
	}
	return app
}

func TestApplicationDomains(t *testing.T) {
	app := dnsApp("photos", " Photos.Example.COM ", map[string]string{"alice": "alice.example.com", "bob": "photos.example.com", "invalid": "*.example.com"})
	got, err := app.domains()
	if err != nil || !reflect.DeepEqual(got, []string{"alice.example.com", "photos.example.com"}) {
		t.Fatalf("domains = %v, %v", got, err)
	}
	app.Spec.Settings["customDomain"] = "{broken"
	if _, err := app.domains(); err == nil {
		t.Fatal("malformed settings accepted")
	}
	deleted := "2026-12-02T00:00:00Z"
	app.Metadata.DeletionTimestamp = &deleted
	if got, err := app.domains(); err != nil || len(got) != 0 {
		t.Fatalf("deleting app = %v, %v", got, err)
	}
}

func TestSyncApplicationsLifecycle(t *testing.T) {
	first := dnsApp("one", "shared.example.com", map[string]string{"alice": "alice.example.com"})
	second := dnsApp("two", "shared.example.com", nil)
	changed := dnsApp("one", "new.example.com", nil)
	unbound := dnsApp("one", "", nil)
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != applicationsResourcePath || r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(403)
			return
		}
		enc := json.NewEncoder(w)
		if r.URL.Query().Get("watch") == "1" {
			query = r.URL.RawQuery
			for _, event := range []struct {
				Type   string `json:"type"`
				Object any    `json:"object"`
			}{
				{"ADDED", second}, {"MODIFIED", changed}, {"BOOKMARK", map[string]any{}}, {"MODIFIED", unbound}, {"DELETED", second},
			} {
				if err := enc.Encode(event); err != nil {
					t.Error(err)
				}
			}
			return
		}
		enc.Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "7"}, "items": []splitDNSApplication{first}})
	}))
	defer server.Close()
	api := &olaresUserAPI{endpoint: server.URL + applicationsResourcePath, token: "token", transport: &http.Transport{}}
	defer api.transport.CloseIdleConnections()
	var snapshots [][]string
	if err := syncSplitDNSApplications(context.Background(), api, func(z []string) { snapshots = append(snapshots, z) }, make(map[string][]string)); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"alice.example.com", "shared.example.com"}, {"alice.example.com", "shared.example.com"}, {"new.example.com", "shared.example.com"}, {"shared.example.com"}, {}}
	if !reflect.DeepEqual(snapshots, want) {
		t.Fatalf("snapshots = %#v, want %#v", snapshots, want)
	}
	if query != "watch=1&allowWatchBookmarks=true&timeoutSeconds=300&resourceVersion=7" {
		t.Fatalf("watch query = %s", query)
	}
}

func TestApplicationSyncFailuresPreserveSnapshot(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `{"metadata":{"resourceVersion":"1"},"items":[{}]}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
			defer server.Close()
			api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
			defer api.transport.CloseIdleConnections()
			calls := 0
			if err := syncSplitDNSApplications(context.Background(), api, func([]string) { calls++ }, make(map[string][]string)); err == nil {
				t.Fatal("expected list failure")
			}
			if calls != 0 {
				t.Fatal("invalid list published")
			}
		})
	}
	for _, failure := range []string{"forbidden", "expired", "malformed"} {
		t.Run(failure, func(t *testing.T) {
			lists := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("watch") == "1" {
					switch failure {
					case "forbidden":
						w.WriteHeader(403)
					case "expired":
						fmt.Fprint(w, `{"type":"ERROR","object":{"code":410}}`)
					case "malformed":
						fmt.Fprint(w, `{"type":"MODIFIED","object":`)
					}
					return
				}
				lists++
				app := dnsApp("one", "old.example.com", nil)
				if lists > 1 {
					app = dnsApp("one", "new.example.com", nil)
				}
				json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "1"}, "items": []splitDNSApplication{app}})
			}))
			defer server.Close()
			api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
			defer api.transport.CloseIdleConnections()
			var snapshots [][]string
			publish := func(z []string) { snapshots = append(snapshots, z) }
			cache := make(map[string][]string)
			for i := 0; i < 2; i++ {
				if err := syncSplitDNSApplications(context.Background(), api, publish, cache); err == nil {
					t.Fatal("expected watch failure")
				}
			}
			if !reflect.DeepEqual(snapshots, [][]string{{"old.example.com"}, {"new.example.com"}}) {
				t.Fatalf("relist snapshots = %v", snapshots)
			}
		})
	}
}

func TestApplicationErrorsAreIsolatedAcrossWatchAndRelist(t *testing.T) {
	good := dnsApp("good", "good.example.com", nil)
	old := dnsApp("bad", "old.example.com", map[string]string{"alice": "alice.example.com"})
	broken := dnsApp("bad", "partial.example.com", nil)
	broken.Spec.UserSettings["alice"] = map[string]string{"customDomain": "{broken"}
	changed := dnsApp("good", "new.example.com", nil)
	repaired := dnsApp("bad", "repaired.example.com", nil)
	deleting := broken
	timestamp := "2026-12-02T00:00:00Z"
	deleting.Metadata.DeletionTimestamp = &timestamp
	lists := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		if r.URL.Query().Get("watch") == "1" {
			switch lists {
			case 1:
				for _, app := range []splitDNSApplication{broken, changed} {
					enc.Encode(map[string]any{"type": "MODIFIED", "object": app})
				}
				enc.Encode(map[string]any{"type": "ERROR", "object": map[string]int{"code": 410}})
			case 2:
				for _, app := range []splitDNSApplication{repaired, broken, deleting} {
					enc.Encode(map[string]any{"type": "MODIFIED", "object": app})
				}
				enc.Encode(map[string]any{"type": "ADDED", "object": old})
				enc.Encode(map[string]any{"type": "DELETED", "object": broken})
				enc.Encode(map[string]any{"type": "ADDED", "object": old})
			}
			return
		}
		lists++
		items := []splitDNSApplication{good, old}
		if lists == 2 {
			items = []splitDNSApplication{changed, broken}
		}
		if lists == 3 {
			items = []splitDNSApplication{changed}
		}
		enc.Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "1"}, "items": items})
	}))
	defer server.Close()
	api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
	defer api.transport.CloseIdleConnections()
	cache := make(map[string][]string)
	var got [][]string
	publish := func(z []string) { got = append(got, z) }
	for i := 0; i < 3; i++ {
		err := syncSplitDNSApplications(context.Background(), api, publish, cache)
		if (i == 0) != (err != nil) {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	want := [][]string{
		{"alice.example.com", "good.example.com", "old.example.com"},
		{"alice.example.com", "good.example.com", "old.example.com"},
		{"alice.example.com", "new.example.com", "old.example.com"},
		{"alice.example.com", "new.example.com", "old.example.com"},
		{"new.example.com", "repaired.example.com"},
		{"new.example.com", "repaired.example.com"},
		{"new.example.com"},
		{"alice.example.com", "new.example.com", "old.example.com"},
		{"new.example.com"},
		{"alice.example.com", "new.example.com", "old.example.com"},
		{"new.example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshots = %#v, want %#v", got, want)
	}
}

func TestMalformedApplicationDoesNotBlockInitialPublication(t *testing.T) {
	broken := dnsApp("bad", "", nil)
	broken.Spec.Settings["customDomain"] = "{broken"
	for _, onlyBroken := range []bool{false, true} {
		t.Run(fmt.Sprint(onlyBroken), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("watch") == "1" {
					return
				}
				items := []splitDNSApplication{broken}
				if !onlyBroken {
					items = append(items, dnsApp("good", "good.example.com", nil))
				}
				json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "1"}, "items": items})
			}))
			defer server.Close()
			api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
			defer api.transport.CloseIdleConnections()
			var got []string
			calls := 0
			sources := newSplitDNSSources()
			sources.updateUsers([]string{"user.olares.com"})
			if err := syncSplitDNSApplications(context.Background(), api, func(z []string) {
				sources.updateApplications(z)
				calls++
				u, a := sources.snapshots()
				p, err := planSplitDNS(nil, u, a, true, "100.64.0.2")
				if err != nil {
					t.Fatal(err)
				}
				var merged map[string][]string
				if err := json.Unmarshal([]byte(p.values[splitMergedKey]), &merged); err != nil {
					t.Fatal(err)
				}
				got = got[:0]
				for d := range merged {
					got = append(got, d)
				}
				sort.Strings(got)
			}, make(map[string][]string)); err != nil {
				t.Fatal(err)
			}
			want := []string{"good.example.com", "user.olares.com"}
			if onlyBroken {
				want = []string{"user.olares.com"}
			}
			if calls != 1 || !reflect.DeepEqual(got, want) {
				t.Fatalf("calls=%d domains=%v", calls, got)
			}
		})
	}
}

func TestFailedApplicationRelistDoesNotMutateCache(t *testing.T) {
	for _, body := range []string{
		`{"metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"good"},"spec":{"settings":{"customDomain":"{}"}}},{}]}`,
		`{"metadata":{"resourceVersion":"1"},"items":[`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
		cache := map[string][]string{"/good": {"old.example.com"}}
		err := syncSplitDNSApplications(context.Background(), api, func([]string) { t.Error("failed relist published") }, cache)
		api.transport.CloseIdleConnections()
		server.Close()
		if err == nil || !reflect.DeepEqual(cache, map[string][]string{"/good": {"old.example.com"}}) {
			t.Fatalf("cache=%v err=%v", cache, err)
		}
	}
}
