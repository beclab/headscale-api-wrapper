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
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func ready(domains ...string) splitSnapshot { return splitSnapshot{domains: domains, ready: true} }
func TestSplitDNSPlan(t *testing.T) {
	old := map[string]string{splitUsersKey: `["alice.example.com"]`, splitAppsKey: `["photos.example.com"]`, splitMergedKey: `{"never-infer.example.com":["100.64.0.1"]}`}
	for _, tc := range []struct {
		name        string
		data        map[string]string
		users, apps splitSnapshot
		enabled     bool
		ip          string
		want        map[string]string
		appReason   string
		fail        bool
	}{
		{name: "User immediately publishes without Application", users: ready("bob.example.com"), enabled: true, ip: "100.64.0.2", want: map[string]string{splitUsersKey: `["bob.example.com"]`, splitMergedKey: `{"bob.example.com":["100.64.0.2"]}`}, appReason: "unavailable"},
		{name: "restart uses persisted sources", data: old, enabled: true, ip: "100.64.0.2", want: map[string]string{splitUsersKey: old[splitUsersKey], splitAppsKey: old[splitAppsKey], splitMergedKey: `{"alice.example.com":["100.64.0.2"],"photos.example.com":["100.64.0.2"]}`}, appReason: "persisted"},
		{name: "memory wins and both sources are written", data: old, users: ready("bob.example.com"), apps: ready("new.example.com"), enabled: true, ip: "100.64.0.3", want: map[string]string{splitUsersKey: `["bob.example.com"]`, splitAppsKey: `["new.example.com"]`, splitMergedKey: `{"bob.example.com":["100.64.0.3"],"new.example.com":["100.64.0.3"]}`}, appReason: "memory"},
		{name: "empty successful list is authoritative", data: old, users: ready(), apps: ready(), enabled: true, want: map[string]string{splitUsersKey: "[]", splitAppsKey: "[]", splitMergedKey: "{}"}, appReason: "empty-list"},
		{name: "disable without IP when User empty", data: old, users: ready(), want: map[string]string{splitUsersKey: "[]", splitAppsKey: "[]", splitMergedKey: "{}"}, appReason: "disabled"},
		{name: "disable needs valid User", data: map[string]string{splitUsersKey: "null", splitMergedKey: old[splitMergedKey]}, fail: true},
		{name: "Application alone cannot replace unknown User", apps: ready("photos.example.com"), enabled: true, ip: "100.64.0.2", fail: true},
		{name: "nonempty invalid IP writes nothing", data: old, users: ready("bob.example.com"), enabled: true, ip: "bad", fail: true},
		{name: "disabled cleanup also waits for IP", data: old, users: ready("bob.example.com"), fail: true},
		{name: "shared parent and child remain", users: ready("EXAMPLE.COM", "example.com"), apps: ready("example.com", "child.example.com"), enabled: true, ip: "100.64.0.2", want: map[string]string{splitUsersKey: `["example.com"]`, splitAppsKey: `["child.example.com","example.com"]`, splitMergedKey: `{"child.example.com":["100.64.0.2"],"example.com":["100.64.0.2"]}`}, appReason: "memory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := planSplitDNS(tc.data, tc.users, tc.apps, tc.enabled, tc.ip)
			if (err != nil) != tc.fail {
				t.Fatalf("plan=%+v err=%v", p, err)
			}
			if tc.fail {
				if p.values != nil {
					t.Fatal("failed plan has writes")
				}
				return
			}
			if !reflect.DeepEqual(p.values, tc.want) || p.applicationReason != tc.appReason {
				t.Fatalf("plan=%+v want=%v reason=%s", p, tc.want, tc.appReason)
			}
		})
	}
	for _, bad := range []string{"", "null", "{}", "[null]", `["bad name"]`, `["a.example",42]`, "broken"} {
		t.Run("invalid source "+bad, func(t *testing.T) {
			p, err := planSplitDNS(map[string]string{splitAppsKey: bad, splitMergedKey: old[splitMergedKey]}, ready("bob.example.com"), splitSnapshot{}, true, "100.64.0.2")
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := p.values[splitAppsKey]; ok {
				t.Fatal("bad source was cleared")
			}
			if p.values[splitMergedKey] != `{"bob.example.com":["100.64.0.2"]}` {
				t.Fatal(p)
			}
			p, err = planSplitDNS(map[string]string{splitAppsKey: bad}, ready(), ready("fixed.example.com"), true, "100.64.0.2")
			if err != nil || p.values[splitAppsKey] != `["fixed.example.com"]` {
				t.Fatalf("repair=%+v err=%v", p, err)
			}
		})
	}
}

type splitCMServer struct {
	mu                                 sync.Mutex
	data                               map[string]string
	version                            int
	requests                           []string
	patches                            []map[string]string
	failGet, failPatch                 int
	conflict, loseResponse, createRace bool
}

func (f *splitCMServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method)
	switch r.Method {
	case "GET":
		if f.failGet != 0 {
			w.WriteHeader(f.failGet)
			return
		}
		if f.data == nil {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"resourceVersion": strconv.Itoa(f.version), "labels": map[string]string{"keep": "yes"}}, "data": f.data})
	case "POST":
		if f.createRace {
			f.data = map[string]string{splitUsersKey: `["winner.example.com"]`, splitAppsKey: "[]", splitMergedKey: "{}", "unrelated": "keep"}
			f.version++
			w.WriteHeader(409)
			return
		}
		var cm splitConfigMap
		if err := json.NewDecoder(r.Body).Decode(&cm); err != nil {
			w.WriteHeader(400)
			return
		}
		f.data = cm.Data
		f.version++
		w.WriteHeader(201)
	case "PATCH":
		if r.Header.Get("Content-Type") != "application/merge-patch+json" {
			w.WriteHeader(415)
			return
		}
		var patch struct {
			Metadata map[string]string `json:"metadata"`
			Data     map[string]string `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			w.WriteHeader(400)
			return
		}
		f.patches = append(f.patches, patch.Data)
		if f.failPatch != 0 {
			w.WriteHeader(f.failPatch)
			return
		}
		if f.conflict {
			f.conflict = false
			f.version++
			f.data[splitAppsKey] = `["external.example.com"]`
			w.WriteHeader(409)
			return
		}
		if patch.Metadata["resourceVersion"] != strconv.Itoa(f.version) {
			w.WriteHeader(409)
			return
		}
		if len(patch.Metadata) != 1 {
			w.WriteHeader(400)
			return
		}
		for k, v := range patch.Data {
			f.data[k] = v
		}
		f.version++
		if f.loseResponse {
			f.loseResponse = false
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		fmt.Fprint(w, "{}")
	default:
		w.WriteHeader(405)
	}
}
func testPublisher(t *testing.T, f *splitCMServer) *splitDNSPublisher {
	t.Helper()
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	api := &olaresUserAPI{endpoint: server.URL, transport: &http.Transport{}}
	t.Cleanup(api.transport.CloseIdleConnections)
	return &splitDNSPublisher{sources: newSplitDNSSources(), namespace: "os-network", name: "headscale-split-dns", ipPath: testIPFile(t), applicationsEnabled: true, api: api}
}
func TestSplitDNSConfigMapLifecycle(t *testing.T) {
	f := &splitCMServer{}
	p := testPublisher(t, f)
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.data, map[string]string{splitUsersKey: "[]", splitAppsKey: "[]", splitMergedKey: "{}"}) {
		t.Fatal(f.data)
	}
	f.data["unrelated"] = "keep"
	notifications := 0
	p.onPublished = func() { notifications++ }
	p.sources.updateUsers([]string{"bob.example.com"})
	p.sources.updateApplications([]string{"photos.example.com"})
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 || f.data["unrelated"] != "keep" {
		t.Fatalf("notifications=%d data=%v", notifications, f.data)
	}
	patches := len(f.patches)
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != patches {
		t.Fatal("rewrote unchanged data")
	}
	if err := os.WriteFile(p.ipPath, []byte("100.64.0.3"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.patches[len(f.patches)-1]) != 1 || f.patches[len(f.patches)-1][splitMergedKey] == "" {
		t.Fatal("IP update rewrote sources")
	}
	p.sources = newSplitDNSSources() // Process restart: no list has succeeded yet.
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.data[splitUsersKey] != `["bob.example.com"]` {
		t.Fatal("restart erased User")
	}
	p.applicationsEnabled = false
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.data[splitAppsKey] != "[]" || f.data[splitMergedKey] != `{"bob.example.com":["100.64.0.3"]}` {
		t.Fatal(f.data)
	}
}
func TestSplitDNSReReadsAfterConflictAndUnknownCommit(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprint(unknown), func(t *testing.T) {
			f := &splitCMServer{data: map[string]string{splitUsersKey: "[]", splitAppsKey: "[]", splitMergedKey: "{}"}, version: 1, conflict: !unknown, loseResponse: unknown}
			p := testPublisher(t, f)
			p.sources.updateUsers([]string{"bob.example.com"})
			if err := p.reconcile(context.Background()); err == nil {
				t.Fatal("expected unsuccessful response")
			}
			if err := p.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if unknown {
				if len(f.patches) != 1 {
					t.Fatal("replayed already committed patch")
				}
			} else if f.data[splitAppsKey] != `["external.example.com"]` || f.data[splitMergedKey] != `{"bob.example.com":["100.64.0.2"],"external.example.com":["100.64.0.2"]}` {
				t.Fatal("lost conflict winner", f.data)
			}
			if !reflect.DeepEqual(f.requests[:3], []string{"GET", "PATCH", "GET"}) {
				t.Fatal(f.requests)
			}
		})
	}
}
func TestSplitDNSReadFailureAndCreateRace(t *testing.T) {
	f := &splitCMServer{failGet: 403}
	p := testPublisher(t, f)
	if err := p.reconcile(context.Background()); err == nil {
		t.Fatal("expected forbidden")
	}
	if !reflect.DeepEqual(f.requests, []string{"GET"}) {
		t.Fatal(f.requests)
	}
	f.failGet = 0
	f.createRace = true
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.data[splitUsersKey] != `["winner.example.com"]` || f.data["unrelated"] != "keep" {
		t.Fatal(f.data)
	}
}
func TestSplitDNSWriteFailureNeverClearsSources(t *testing.T) {
	for _, status := range []int{403, 422, 500} {
		f := &splitCMServer{data: map[string]string{splitUsersKey: `["alice.example.com"]`, splitAppsKey: `["photos.example.com"]`, splitMergedKey: "{}"}, version: 1, failPatch: status}
		p := testPublisher(t, f)
		p.sources.updateUsers([]string{"bob.example.com"})
		if err := p.reconcile(context.Background()); err == nil {
			t.Fatal("expected error")
		}
		if len(f.patches) != 1 || f.data[splitUsersKey] != `["alice.example.com"]` || f.data[splitAppsKey] != `["photos.example.com"]` {
			t.Fatal(f.data)
		}
	}
}
func TestSplitDNSRotatedTokenForEveryMethod(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	var got []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
		fmt.Fprint(w, "{}")
	}))
	defer server.Close()
	api := &olaresUserAPI{endpoint: server.URL, tokenPath: path, transport: &http.Transport{}}
	defer api.transport.CloseIdleConnections()
	for i, method := range []string{"GET", "POST", "PATCH", "PATCH"} {
		token := fmt.Sprintf("token-%d", i)
		if err := os.WriteFile(path, []byte(token), 0600); err != nil {
			t.Fatal(err)
		}
		if err := splitRequest(context.Background(), api, method, "/resource", nil, nil); err != nil {
			t.Fatal(err)
		}
		if got[i] != "Bearer "+token {
			t.Fatal(got)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := splitRequest(context.Background(), api, "GET", "/resource", nil, nil); err == nil {
		t.Fatal("missing credential accepted")
	}
	if len(got) != 4 {
		t.Fatal("sent request without token")
	}
}
func TestSplitDNSRefreshBatchBoundaries(t *testing.T) {
	r := newSplitDNSRefresh()
	start := time.Now()
	r.add(start)
	if !r.deadline().Equal(start.Add(500 * time.Millisecond)) {
		t.Fatal(r.deadline())
	}
	r.add(start.Add(1900 * time.Millisecond))
	if !r.deadline().Equal(start.Add(2 * time.Second)) {
		t.Fatal(r.deadline())
	}
	if r.take(start.Add(time.Second)) {
		t.Fatal("took batch early")
	}
	if !r.take(start.Add(2*time.Second)) || !r.deadline().IsZero() {
		t.Fatal("batch not taken")
	}
	r.add(start.Add(2100 * time.Millisecond))
	if !r.deadline().Equal(start.Add(2600 * time.Millisecond)) {
		t.Fatal("next batch lost")
	}
}
func TestSplitDNSRefreshOneAttemptAndPreservesNewBatch(t *testing.T) {
	r := newSplitDNSRefresh()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.run(ctx, func(ctx context.Context) error {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return errors.New("failed")
		})
	}()
	defer func() { cancel(); <-done }()
	r.add(time.Now().Add(-time.Second))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no refresh")
	}
	r.add(time.Now().Add(-time.Second))
	close(release)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("new batch erased by old failure")
	}
	select {
	case <-entered:
		t.Fatal("unexpected retry")
	case <-time.After(100 * time.Millisecond):
	}
}
func TestSplitDNSBackoffDoesNotBlockSnapshots(t *testing.T) {
	f := &splitCMServer{failGet: 503}
	p := testPublisher(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.run(ctx, 5*time.Millisecond, 50*time.Millisecond, 200*time.Millisecond) }()
	started := time.Now()
	for i := 0; i < 25; i++ {
		p.sources.updateUsers([]string{"bob.example.com"})
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	f.mu.Lock()
	defer f.mu.Unlock()
	if limit := 1 + int(time.Since(started)/(50*time.Millisecond)); len(f.requests) > limit || len(f.requests) == 0 {
		t.Fatalf("event/periodic storm bypassed retry interval: %v (limit %d)", f.requests, limit)
	}
	u, _ := p.sources.snapshots()
	if !u.ready {
		t.Fatal("collector blocked")
	}
}
func TestSplitDNSApplicationSwitch(t *testing.T) {
	for _, value := range []string{"", "true", "false"} {
		got, err := splitApplicationEnabled(value)
		if err != nil || got != (value != "false") {
			t.Fatalf("%q: %v %v", value, got, err)
		}
	}
	if _, err := splitApplicationEnabled("typo"); err == nil {
		t.Fatal("invalid switch accepted")
	}
}

func TestSplitDNSIPWatchAndMissingConfigMapRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailscale.ip")
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() { defer close(done); watchSplitDNSIP(ctx, path, func() { signals <- struct{}{} }) }()
	defer func() { cancel(); <-done }()
	select {
	case <-signals:
	case <-time.After(time.Second):
		t.Fatal("watch not installed")
	}
	if err := replaceFile(path, []byte("100.64.0.8")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-signals:
	case <-time.After(time.Second):
		t.Fatal("atomic IP replacement not observed")
	}
	f := &splitCMServer{}
	p := testPublisher(t, f)
	p.ipPath = path
	p.sources.updateUsers([]string{"bob.example.com"})
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := f.data[splitMergedKey]
	f.data = nil
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.data[splitMergedKey] != want {
		t.Fatal("deleted ConfigMap did not recover")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	p.sources.updateUsers([]string{"new.example.com"})
	count := len(f.patches)
	if err := p.reconcile(context.Background()); err == nil {
		t.Fatal("missing IP accepted")
	}
	if len(f.patches) != count || f.data[splitUsersKey] != `["bob.example.com"]` {
		t.Fatal("sources changed without valid IP")
	}
}

func TestSplitDNSSourceOnlyChangeDoesNotAccelerate(t *testing.T) {
	f := &splitCMServer{}
	p := testPublisher(t, f)
	notifications := 0
	p.onPublished = func() { notifications++ }
	p.sources.updateUsers([]string{"shared.example.com"})
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.sources.updateApplications([]string{"shared.example.com"})
	if err := p.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 {
		t.Fatal("unchanged output triggered refresh")
	}
	patch := f.patches[len(f.patches)-1]
	if len(patch) != 1 || patch[splitAppsKey] != `["shared.example.com"]` {
		t.Fatal(patch)
	}
}

func captureSplitDNSLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &out
}

func TestSplitDNSApplicationStateLoggedWithoutWrites(t *testing.T) {
	out := captureSplitDNSLogs(t)
	f := &splitCMServer{version: 1, data: map[string]string{
		splitUsersKey: `["bob.example.com"]`, splitAppsKey: "broken",
		splitMergedKey: `{"bob.example.com":["100.64.0.2"]}`,
	}}
	p := testPublisher(t, f)
	reconcileTwice := func() {
		t.Helper()
		for i := 0; i < 2; i++ {
			if err := p.reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
	}
	reconcileTwice() // Application unavailable, but already-published output matches.
	if count := strings.Count(out.String(), "split DNS application source changed:"); count != 1 {
		t.Fatalf("initial state logged %d times: %s", count, out)
	}
	if !strings.Contains(out.String(), `current="unavailable"`) {
		t.Fatalf("missing degraded state: %s", out)
	}
	f.data[splitAppsKey] = "[]" // Valid persisted source recovers without a write.
	reconcileTwice()
	p.sources.updateApplications(nil) // An observed empty list is a distinct reason.
	reconcileTwice()
	p.applicationsEnabled = false
	reconcileTwice()
	if len(f.patches) != 0 {
		t.Fatalf("logging caused writes: %v", f.patches)
	}
	for _, transition := range []string{
		`previous="unavailable" current="persisted"`,
		`previous="persisted" current="empty-list"`,
		`previous="empty-list" current="disabled"`,
	} {
		if !strings.Contains(out.String(), transition) {
			t.Fatalf("missing %s: %s", transition, out)
		}
	}
	if count := strings.Count(out.String(), "split DNS application source changed:"); count != 4 {
		t.Fatalf("state repeats were not suppressed: %s", out)
	}
	if strings.Contains(out.String(), "ConfigMap published") {
		t.Fatalf("source change claimed publication: %s", out)
	}
}

func TestSplitDNSApplicationStateLoggedWhenPublicationBlocked(t *testing.T) {
	for _, failure := range []string{"User-unavailable", "IP-invalid", "PATCH-forbidden"} {
		t.Run(failure, func(t *testing.T) {
			out := captureSplitDNSLogs(t)
			f := &splitCMServer{version: 1, data: map[string]string{splitUsersKey: `["bob.example.com"]`, splitAppsKey: "broken", splitMergedKey: "{}"}}
			p := testPublisher(t, f)
			switch failure {
			case "User-unavailable":
				f.data[splitUsersKey] = "null"
			case "IP-invalid":
				if err := os.Remove(p.ipPath); err != nil {
					t.Fatal(err)
				}
			case "PATCH-forbidden":
				f.failPatch = http.StatusForbidden
			}
			for i := 0; i < 2; i++ {
				if err := p.reconcile(context.Background()); err == nil {
					t.Fatal("expected publication failure")
				}
			}
			p.sources.updateApplications([]string{"photos.example.com"})
			for i := 0; i < 2; i++ {
				if err := p.reconcile(context.Background()); err == nil {
					t.Fatal("expected continued publication failure")
				}
			}
			if count := strings.Count(out.String(), "split DNS application source changed:"); count != 2 {
				t.Fatalf("expected degradation then recovery once each: %s", out)
			}
			if !strings.Contains(out.String(), `current="unavailable"`) || !strings.Contains(out.String(), `previous="unavailable" current="memory"`) {
				t.Fatalf("missing source recovery: %s", out)
			}
			if strings.Contains(out.String(), "ConfigMap published") {
				t.Fatalf("source recovery claimed publication: %s", out)
			}
			if f.data[splitAppsKey] != "broken" || f.data[splitMergedKey] != "{}" {
				t.Fatalf("failed publication modified data: %v", f.data)
			}
		})
	}
}
