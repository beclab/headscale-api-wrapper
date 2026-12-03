package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

const (
	splitUsersKey          = "user-resolvers.json"
	splitAppsKey           = "application-resolvers.json"
	splitMergedKey         = "split-resolvers.json"
	splitAPIRequestTimeout = 10 * time.Second
)

type splitSnapshot struct {
	domains []string
	ready   bool
}

// The collectors only replace snapshots and send a coalesced signal. Network
// operations never hold this mutex, including when Application is unavailable.
type splitDNSSources struct {
	mu                  sync.Mutex
	users, applications splitSnapshot
	changed             chan struct{}
}

func newSplitDNSSources() *splitDNSSources {
	return &splitDNSSources{changed: make(chan struct{}, 1)}
}
func (s *splitDNSSources) notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}
func (s *splitDNSSources) updateUsers(z []string)        { s.update(z, true) }
func (s *splitDNSSources) updateApplications(z []string) { s.update(z, false) }
func (s *splitDNSSources) update(z []string, users bool) {
	snapshot := splitSnapshot{domains: append([]string{}, z...), ready: true}
	s.mu.Lock()
	if users {
		s.users = snapshot
	} else {
		s.applications = snapshot
	}
	s.mu.Unlock()
	s.notify()
}
func (s *splitDNSSources) snapshots() (splitSnapshot, splitSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Stored slices are immutable after replacement.
	return s.users, s.applications
}

func canonicalDomains(domains []string) ([]string, bool) {
	set := make(map[string]bool, len(domains))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !validSplitDNSZone(d) {
			return nil, false
		}
		set[d] = true
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, true
}

func storedSplitSnapshot(raw string) splitSnapshot {
	var domains []string
	if err := json.Unmarshal([]byte(raw), &domains); err != nil || domains == nil {
		return splitSnapshot{}
	}
	domains, ok := canonicalDomains(domains)
	return splitSnapshot{domains: domains, ready: ok}
}

func chooseSplitSnapshot(memory splitSnapshot, raw string) (splitSnapshot, string) {
	if memory.ready {
		if domains, ok := canonicalDomains(memory.domains); ok {
			reason := "memory"
			if len(domains) == 0 {
				reason = "empty-list"
			}
			return splitSnapshot{domains: domains, ready: true}, reason
		}
		// An invalid new complete snapshot is not an authoritative empty list.
	}
	stored := storedSplitSnapshot(raw)
	if stored.ready {
		return stored, "persisted"
	}
	return splitSnapshot{}, "unavailable"
}

type splitDNSPlan struct {
	values                        map[string]string // Absent keys are preserved, not cleared.
	userReason, applicationReason string
}

// Pure calculation. The merged output is never used to infer either source.
func planSplitDNS(data map[string]string, users, apps splitSnapshot, enabled bool, rawIP string) (splitDNSPlan, error) {
	var p splitDNSPlan
	users, p.userReason = chooseSplitSnapshot(users, data[splitUsersKey])
	if enabled {
		apps, p.applicationReason = chooseSplitSnapshot(apps, data[splitAppsKey])
	} else {
		apps = splitSnapshot{domains: []string{}, ready: true}
		p.applicationReason = "disabled"
	}
	if !users.ready {
		return p, errors.New("User source unavailable; retaining published configuration")
	}
	union := append(append([]string{}, users.domains...), apps.domains...)
	domains, _ := canonicalDomains(union)
	resolvers := make(map[string][]string, len(domains))
	if len(domains) > 0 {
		ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
			return p, errors.New("valid Tailscale IPv4 required; no source or merged keys written")
		}
		for _, domain := range domains {
			resolvers[domain] = []string{ip.String()}
		}
	}
	encode := func(value any) string { b, _ := json.Marshal(value); return string(b) }
	p.values = map[string]string{splitUsersKey: encode(users.domains), splitMergedKey: encode(resolvers)}
	if apps.ready {
		p.values[splitAppsKey] = encode(apps.domains)
	}
	return p, nil
}

type splitConfigMap struct {
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Metadata   struct {
		Name            string `json:"name,omitempty"`
		Namespace       string `json:"namespace,omitempty"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Data map[string]string `json:"data"`
}

type splitAPIError struct {
	method string
	status int
}

func (e *splitAPIError) Error() string {
	return fmt.Sprintf("Kubernetes %s failed: status %d", e.method, e.status)
}
func splitStatus(err error, status int) bool {
	var e *splitAPIError
	return errors.As(err, &e) && e.status == status
}

// Do not log response bodies: only the status is needed to classify errors.
func splitRequest(ctx context.Context, api *olaresUserAPI, method, path string, body any, result any) error {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	contentType := "application/json"
	if method == http.MethodPatch {
		contentType = "application/merge-patch+json"
	}
	resp, err := api.request(ctx, method, path, bytes.NewReader(payload), contentType, splitAPIRequestTimeout)
	if err != nil {
		return err
	}
	defer func() {
		// Drain responses so the shared transport can reuse connections.
		// The HTTP timeout also bounds this read.
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &splitAPIError{method: method, status: resp.StatusCode}
	}
	if result != nil {
		return json.NewDecoder(resp.Body).Decode(result)
	}
	return nil
}

type splitDNSPublisher struct {
	sources                 *splitDNSSources
	namespace, name, ipPath string
	applicationsEnabled     bool
	api                     *olaresUserAPI // Owned exclusively by the coordinator.
	onPublished             func()
	lastApplicationReason   string // Coordinator-owned; suppress repeated state logs.
}

func (p *splitDNSPublisher) collectionPath() string {
	return "/api/v1/namespaces/" + neturl.PathEscape(p.namespace) + "/configmaps"
}
func (p *splitDNSPublisher) reconcile(ctx context.Context) error {
	if p.api == nil {
		api, err := newOlaresAPI("")
		if err != nil {
			return err
		}
		p.api = api
	}
	path := p.collectionPath() + "/" + neturl.PathEscape(p.name)
	var cm splitConfigMap
	err := splitRequest(ctx, p.api, http.MethodGet, path, nil, &cm)
	if splitStatus(err, http.StatusNotFound) {
		initial := splitConfigMap{APIVersion: "v1", Kind: "ConfigMap", Data: map[string]string{
			splitUsersKey: "[]", splitAppsKey: "[]", splitMergedKey: "{}",
		}}
		initial.Metadata.Name, initial.Metadata.Namespace = p.name, p.namespace
		err = splitRequest(ctx, p.api, http.MethodPost, p.collectionPath(), initial, nil)
		if err != nil && !splitStatus(err, http.StatusConflict) {
			return err
		}
		// AlreadyExists and successful creation both require the actual version.
		err = splitRequest(ctx, p.api, http.MethodGet, path, nil, &cm)
	}
	if err != nil {
		return err
	}
	if cm.Metadata.ResourceVersion == "" {
		return errors.New("ConfigMap response missing resourceVersion")
	}
	users, apps := p.sources.snapshots()
	rawIP, _ := os.ReadFile(p.ipPath) // Missing/invalid IP gates nonempty plans only.
	plan, err := planSplitDNS(cm.Data, users, apps, p.applicationsEnabled, string(rawIP))
	// Source selection is observable even when output is unchanged or a write
	// cannot proceed. This is not a publication-success notification.
	if reason := plan.applicationReason; reason != "" && reason != p.lastApplicationReason {
		log.Printf("split DNS application source changed: previous=%q current=%q", p.lastApplicationReason, reason)
		p.lastApplicationReason = reason
	}
	if err != nil {
		return err
	}
	changes := make(map[string]string)
	for key, value := range plan.values {
		if cm.Data[key] != value {
			changes[key] = value
		}
	}
	if len(changes) == 0 {
		return nil
	}
	patch := map[string]any{
		"metadata": map[string]string{"resourceVersion": cm.Metadata.ResourceVersion},
		"data":     changes,
	}
	// Conflict or uncertain result: next attempt always starts with GET and
	// recalculates from the newest snapshots. Never replay this patch.
	if err := splitRequest(ctx, p.api, http.MethodPatch, path, patch, nil); err != nil {
		return err
	}
	log.Printf("split DNS ConfigMap published: user=%s application=%s sha256=%x", plan.userReason, plan.applicationReason, sha256.Sum256([]byte(plan.values[splitMergedKey])))
	if _, mergedChanged := changes[splitMergedKey]; mergedChanged && p.onPublished != nil {
		p.onPublished()
	}
	return nil
}

// One coordinator is the only writer. New snapshots can shorten a failed
// attempt's backoff, but never reset it or bypass the minimum retry interval.
func (p *splitDNSPublisher) run(ctx context.Context, interval, minimumRetry, maximumRetry time.Duration) {
	defer func() {
		if p.api != nil {
			p.api.transport.CloseIdleConnections()
		}
	}()
	periodic := time.NewTicker(interval)
	defer periodic.Stop()
	timer := time.NewTimer(0) // Reconcile persisted sources immediately on startup.
	defer timer.Stop()
	armed := true
	var lastAttempt time.Time
	var failed bool
	backoff := minimumRetry
	arm := func(delay time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(delay)
		armed = true
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.sources.changed:
			delay := time.Duration(0)
			if failed {
				delay = time.Until(lastAttempt.Add(minimumRetry))
				if delay < 0 {
					delay = 0
				}
			}
			arm(delay)
		case <-periodic.C:
			// Periodic ticks must not bypass an already scheduled failure backoff.
			if !armed {
				arm(0)
			}
		case <-timer.C:
			armed = false
			lastAttempt = time.Now()
			err := p.reconcile(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				failed = true
				log.Printf("split DNS coordination failed; retaining published data: %v", err)
				arm(backoff)
				backoff *= 2
				if backoff > maximumRetry {
					backoff = maximumRetry
				}
			} else {
				failed = false
				backoff = minimumRetry
			}
		}
	}
}

// Only the IP input is watched. ConfigMap is read through the API on each
// coordination, never from Headscale's projected file or a legacy output file.
func watchSplitDNSIP(ctx context.Context, path string, notify func()) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		log.Printf("split DNS IP watcher unavailable; periodic coordination remains active: %v", err)
		return
	}
	defer watcher.Close()
	events, errs := watcher.Events, watcher.Errors
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	add := func() {
		if err := watcher.Add(filepath.Dir(path)); err != nil {
			log.Printf("split DNS IP directory watch failed: %v", err)
		}
	}
	add()
	notify() // Close the gap between installing the watch and startup reading.
	for {
		select {
		case <-ctx.Done():
			return
		case e, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if filepath.Clean(e.Name) == filepath.Clean(path) {
				notify()
			}
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			log.Printf("split DNS IP watch error: %v", err)
			notify()
		case <-ticker.C:
			add()
		}
	}
}

// A refresh batch is taken before issuing HTTP. Later publications form a new
// batch and are never erased by completion of the in-flight annotation request.
type splitDNSRefresh struct {
	mu          sync.Mutex
	first, last time.Time
	changed     chan struct{}
}

func newSplitDNSRefresh() *splitDNSRefresh { return &splitDNSRefresh{changed: make(chan struct{}, 1)} }
func (r *splitDNSRefresh) published()      { r.add(time.Now()) }
func (r *splitDNSRefresh) add(now time.Time) {
	r.mu.Lock()
	if r.first.IsZero() {
		r.first = now
	}
	r.last = now
	r.mu.Unlock()
	select {
	case r.changed <- struct{}{}:
	default:
	}
}
func (r *splitDNSRefresh) deadline() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return refreshDeadline(r.first, r.last)
}
func refreshDeadline(first, last time.Time) time.Time {
	if first.IsZero() {
		return time.Time{}
	}
	due := last.Add(500 * time.Millisecond)
	if limit := first.Add(2 * time.Second); due.After(limit) {
		due = limit
	}
	return due
}
func (r *splitDNSRefresh) take(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	due := refreshDeadline(r.first, r.last)
	if due.IsZero() || now.Before(due) {
		return false
	}
	r.first, r.last = time.Time{}, time.Time{}
	return true
}
func (r *splitDNSRefresh) run(ctx context.Context, patch func(context.Context) error) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var timerC <-chan time.Time
		if due := r.deadline(); !due.IsZero() {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(time.Until(due))
			timerC = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-r.changed:
			continue
		case <-timerC:
			if !r.take(time.Now()) {
				continue
			}
			if err := patch(ctx); err != nil && ctx.Err() == nil {
				log.Printf("split DNS annotation acceleration failed; kubelet periodic projection will catch up: %v", err)
			}
		}
	}
}

func splitApplicationEnabled(value string) (bool, error) {
	if strings.TrimSpace(value) == "" {
		return true, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("invalid SPLIT_DNS_APPLICATION_ENABLED: %w", err)
	}
	return enabled, nil
}

func startSplitDNSZoneSync(ctx context.Context) error {
	name := strings.TrimSpace(os.Getenv("SPLIT_DNS_CONFIGMAP_NAME"))
	if name == "" {
		return nil
	} // Independent of the removed hostPath setting.
	namespace := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if namespace == "" {
		return errors.New("POD_NAMESPACE required for Split DNS ConfigMap")
	}
	enabled, err := splitApplicationEnabled(os.Getenv("SPLIT_DNS_APPLICATION_ENABLED"))
	if err != nil {
		return err
	}
	ipPath := strings.TrimSpace(os.Getenv("TAILSCALE_IP_FILE"))
	if ipPath == "" {
		ipPath = "/var/lib/headscale/bootstrap/tailscale.ip"
	}
	sources := newSplitDNSSources()
	publisher := &splitDNSPublisher{sources: sources, namespace: namespace, name: name, ipPath: ipPath, applicationsEnabled: enabled}
	if pod := strings.TrimSpace(os.Getenv("POD_NAME")); pod != "" {
		refresh := newSplitDNSRefresh()
		publisher.onPublished = refresh.published
		go func() {
			var api *olaresUserAPI
			defer func() {
				if api != nil {
					api.transport.CloseIdleConnections()
				}
			}()
			refresh.run(ctx, func(ctx context.Context) error {
				if api == nil {
					var err error
					api, err = newOlaresAPI("")
					if err != nil {
						return err
					}
				}
				patch := map[string]any{"metadata": map[string]any{"annotations": map[string]string{
					"headscale.olares.com/split-dns-refresh": strconv.FormatInt(time.Now().UnixNano(), 10),
				}}}
				return splitRequest(ctx, api, http.MethodPatch, "/api/v1/namespaces/"+neturl.PathEscape(namespace)+"/pods/"+neturl.PathEscape(pod), patch, nil)
			})
		}()
	} else {
		log.Print("split DNS annotation acceleration disabled: POD_NAME is unset")
	}
	go publisher.run(ctx, 30*time.Second, time.Second, 30*time.Second)
	go watchSplitDNSIP(ctx, ipPath, sources.notify)
	go func() {
		for ctx.Err() == nil {
			api, err := newOlaresUserAPI()
			if err == nil {
				err = syncSplitDNSZones(ctx, api, sources.updateUsers)
				api.transport.CloseIdleConnections()
			}
			if err != nil && ctx.Err() == nil {
				log.Printf("split DNS User collection failed: %v", err)
			}
			if !waitForUserSyncRetry(ctx, splitDNSRetryInterval) {
				return
			}
		}
	}()
	if enabled {
		go runSplitDNSApplicationSync(ctx, sources.updateApplications)
	}
	return nil
}
