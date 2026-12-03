package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"strings"
	"time"
)

const applicationsResourcePath = "/apis/app.bytetrade.io/v1alpha1/applications"

func runSplitDNSApplicationSync(ctx context.Context, publish func([]string)) {
	// Retain per-application state across watch reconnects and relists.
	applications := make(map[string][]string)
	for ctx.Err() == nil {
		api, err := newOlaresAPI(applicationsResourcePath)
		if err == nil {
			err = syncSplitDNSApplications(ctx, api, publish, applications)
			api.transport.CloseIdleConnections()
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("split DNS application sync failed: %v; retrying in %s", err, splitDNSRetryInterval)
		}
		if !waitForUserSyncRetry(ctx, splitDNSRetryInterval) {
			return
		}
	}
}

type splitDNSApplication struct {
	Metadata struct {
		Name              string  `json:"name"`
		Namespace         string  `json:"namespace"`
		DeletionTimestamp *string `json:"deletionTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Settings     map[string]string            `json:"settings"`
		UserSettings map[string]map[string]string `json:"userSettings"`
	} `json:"spec"`
}

func (a splitDNSApplication) domains() ([]string, error) {
	if a.Metadata.DeletionTimestamp != nil {
		return nil, nil
	}
	settings := []map[string]string{a.Spec.Settings}
	for _, userSettings := range a.Spec.UserSettings {
		settings = append(settings, userSettings)
	}
	domains := make(map[string]string)
	for _, setting := range settings {
		blob := setting["customDomain"]
		if strings.TrimSpace(blob) == "" {
			continue
		}
		var entrances map[string]struct {
			ThirdPartyDomain string `json:"third_party_domain"`
		}
		if err := json.Unmarshal([]byte(blob), &entrances); err != nil {
			return nil, fmt.Errorf("application %s/%s customDomain: %w", a.Metadata.Namespace, a.Metadata.Name, err)
		}
		for _, entrance := range entrances {
			domains[entrance.ThirdPartyDomain] = entrance.ThirdPartyDomain
		}
	}
	return splitDNSZones(domains), nil
}

func syncSplitDNSApplications(ctx context.Context, api *olaresUserAPI, publish func([]string), applications map[string][]string) error {
	resp, err := api.get(ctx, "", 30*time.Second)
	if err != nil {
		return fmt.Errorf("list Applications: %w", err)
	}
	var list struct {
		Items    []splitDNSApplication `json:"items"`
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("status %d", resp.StatusCode)
	} else {
		err = json.NewDecoder(resp.Body).Decode(&list)
	}
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("list Applications: %w", err)
	}
	if list.Items == nil || strings.TrimSpace(list.Metadata.ResourceVersion) == "" {
		return errors.New("list Applications: missing resourceVersion")
	}
	apply := func(app splitDNSApplication, deleted bool) error {
		if strings.TrimSpace(app.Metadata.Name) == "" {
			return errors.New("Application missing name")
		}
		key := app.Metadata.Namespace + "/" + app.Metadata.Name
		if deleted {
			delete(applications, key)
			return nil
		}
		domains, err := app.domains()
		if err != nil {
			log.Printf("split DNS application %s rejected; retaining last valid snapshot: %v", key, err)
			return nil
		}
		applications[key] = domains
		return nil
	}
	publishSnapshot := func() {
		union := make(map[string]string)
		for _, domains := range applications {
			for _, domain := range domains {
				union[domain] = domain
			}
		}
		publish(splitDNSZones(union))
	}
	// Validate identities before mutating the cache: a failed list must not
	// partially apply or remove previously known applications.
	seen := make(map[string]bool, len(list.Items))
	for _, app := range list.Items {
		if strings.TrimSpace(app.Metadata.Name) == "" {
			return errors.New("Application missing name")
		}
		seen[app.Metadata.Namespace+"/"+app.Metadata.Name] = true
	}
	for _, app := range list.Items {
		if err := apply(app, false); err != nil {
			return err
		}
	}
	// A complete relist is authoritative for deletions, including events
	// missed while disconnected. Invalid but present apps retain their cache.
	for key := range applications {
		if !seen[key] {
			delete(applications, key)
		}
	}
	publishSnapshot()
	resp, err = api.get(ctx, fmt.Sprintf("?watch=1&allowWatchBookmarks=true&timeoutSeconds=%d&resourceVersion=%s", splitDNSWatchTimeoutSeconds, neturl.QueryEscape(list.Metadata.ResourceVersion)), (splitDNSWatchTimeoutSeconds+30)*time.Second)
	if err != nil {
		return fmt.Errorf("watch Applications: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("watch Applications: status %d", resp.StatusCode)
	}
	decoder := json.NewDecoder(resp.Body)
	for {
		var event struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := decoder.Decode(&event); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read Application watch: %w", err)
		}
		switch event.Type {
		case "ERROR":
			return errors.New("Application watch error; relist required")
		case "ADDED", "MODIFIED", "DELETED":
			var app splitDNSApplication
			if err := json.Unmarshal(event.Object, &app); err != nil {
				return fmt.Errorf("decode Application: %w", err)
			}
			if err := apply(app, event.Type == "DELETED"); err != nil {
				return err
			}
			publishSnapshot()
		}
	}
}
