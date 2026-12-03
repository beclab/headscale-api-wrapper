package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	olaresZoneAnnotation        = "bytetrade.io/zone"
	splitDNSWatchTimeoutSeconds = 300
	splitDNSRetryInterval       = time.Second
)

var splitDNSLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)

// syncSplitDNSZones publishes the zones of a fresh user list, then applies watch
// events until the watch ends. Each call relists, so events missed between two
// watches cannot leave the source stale. A failed list returns before publishing
// a snapshot, so the previous zones stay in place.
func syncSplitDNSZones(ctx context.Context, api *olaresUserAPI, publish func([]string)) error {
	resp, err := api.get(ctx, "", 30*time.Second)
	if err != nil {
		return fmt.Errorf("list Olares users: %w", err)
	}
	var list struct {
		Items    []olaresUser `json:"items"`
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
		return fmt.Errorf("list Olares users: %w", err)
	}
	if list.Items == nil || strings.TrimSpace(list.Metadata.ResourceVersion) == "" {
		return errors.New("list Olares users: missing resourceVersion")
	}
	zones := make(map[string]string, len(list.Items))
	for _, user := range list.Items {
		if strings.TrimSpace(user.Metadata.Name) == "" {
			return errors.New("list Olares users: missing user name")
		}
		zones[user.Metadata.Name] = user.Metadata.Annotations[olaresZoneAnnotation]
	}
	publish(splitDNSZones(zones))

	// The client timeout covers the streamed body, so a silently dropped
	// connection still ends the watch shortly after the server-side timeout.
	resp, err = api.get(ctx, fmt.Sprintf("?watch=1&allowWatchBookmarks=true&timeoutSeconds=%d&resourceVersion=%s",
		splitDNSWatchTimeoutSeconds, neturl.QueryEscape(list.Metadata.ResourceVersion)),
		(splitDNSWatchTimeoutSeconds+30)*time.Second)
	if err != nil {
		return fmt.Errorf("watch Olares users: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("watch Olares users: status %d", resp.StatusCode)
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
			return fmt.Errorf("read Olares user watch: %w", err)
		}
		if err := applyOlaresUserEvent(zones, event.Type, event.Object); err != nil {
			return err
		}
		// BOOKMARK and unknown events carry no domain update. ERROR is still
		// handled above so an expired watch returns to the relist loop.
		switch event.Type {
		case "ADDED", "MODIFIED", "DELETED":
			publish(splitDNSZones(zones))
		}
	}
}

// applyOlaresUserEvent updates the user-to-zone map. An ERROR event (for example
// 410 Gone for an expired resourceVersion) ends the watch so the caller relists.
func applyOlaresUserEvent(zones map[string]string, eventType string, object json.RawMessage) error {
	switch eventType {
	case "ADDED", "MODIFIED", "DELETED":
	case "ERROR":
		var status struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(object, &status)
		return fmt.Errorf("Olares user watch error: code=%d message=%q", status.Code, status.Message)
	default:
		return nil
	}
	var user olaresUser
	if err := json.Unmarshal(object, &user); err != nil {
		return fmt.Errorf("decode Olares user watch event: %w", err)
	}
	if strings.TrimSpace(user.Metadata.Name) == "" {
		return errors.New("Olares user watch event: missing user name")
	}
	if eventType == "DELETED" {
		delete(zones, user.Metadata.Name)
	} else {
		zones[user.Metadata.Name] = user.Metadata.Annotations[olaresZoneAnnotation]
	}
	return nil
}

// splitDNSZones skips invalid zones so one bad annotation cannot drop every
// other zone. Each DNS label must fit in 63 bytes, with no leading/trailing dash.
func splitDNSZones(zones map[string]string) []string {
	set := make(map[string]struct{}, len(zones))
	for _, zone := range zones {
		zone = strings.ToLower(strings.TrimSpace(zone))
		if validSplitDNSZone(zone) {
			set[zone] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for zone := range set {
		result = append(result, zone)
	}
	sort.Strings(result)
	return result
}

func validSplitDNSZone(zone string) bool {
	if len(zone) > 253 {
		return false
	}
	labels := strings.Split(zone, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) > 63 || !splitDNSLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}
