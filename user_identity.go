package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"

	"github.com/beclab/lldap/clients/go/client"
	"github.com/tailscale/hujson"
)

type identityDirectoryKey struct{}
type identityDirectory struct {
	Users map[string]client.User
	Names map[string]string // Headscale name -> business username
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func uuidUserName(uuid string) (string, error) {
	if !uuidPattern.MatchString(uuid) {
		return "", errors.New("directory UUID must be a canonical lowercase UUID")
	}
	return "u-" + uuid, nil
}
func newIdentityDirectory(users []client.User) (*identityDirectory, error) {
	d := &identityDirectory{Users: map[string]client.User{}, Names: map[string]string{}}
	seen := map[string]bool{}
	admin := false
	for _, u := range users {
		if u.ID == "" || u.ID != strings.TrimSpace(u.ID) || u.ID != strings.ToLower(u.ID) {
			return nil, errors.New("invalid directory account name")
		}
		if seen[u.ID] {
			return nil, fmt.Errorf("duplicate directory account %q", u.ID)
		}
		seen[u.ID] = true
		if u.ID == lldapBootstrapAdmin {
			admin = true
			continue
		}
		if err := validatePolicyUsername(u.ID); err != nil {
			return nil, err
		}
		name, err := uuidUserName(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("account %q: %w", u.ID, err)
		}
		if _, ok := d.Names[name]; ok {
			return nil, errors.New("duplicate directory UUID")
		}
		d.Users[u.ID] = u
		d.Names[name] = u.ID
	}
	if !admin {
		return nil, errors.New("directory snapshot is missing built-in admin")
	}
	return d, nil
}
func loadIdentityDirectory(ctx context.Context) (*identityDirectory, error) {
	base := strings.TrimSpace(os.Getenv("LLDAP_READONLY_URL"))
	if base == "" {
		return nil, errors.New("UUID identity requires LLDAP_READONLY_URL")
	}
	snap, err := client.New(client.Config{BaseURL: base}).Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	return newIdentityDirectory(snap.Users)
}
func directoryForContext(ctx context.Context) (*identityDirectory, error) {
	if d, ok := ctx.Value(identityDirectoryKey{}).(*identityDirectory); ok {
		return d, nil
	}
	return loadIdentityDirectory(ctx)
}
func (d *identityDirectory) headscaleName(username string) (string, error) {
	u, ok := d.Users[username]
	if !ok {
		return "", fmt.Errorf("account %q is absent from directory", username)
	}
	return uuidUserName(u.UUID)
}
func (d *identityDirectory) mapping(toHeadscale bool) map[string]string {
	m := map[string]string{}
	for name, username := range d.Names {
		if toHeadscale {
			m[username] = name
		} else {
			m[name] = username
		}
	}
	return m
}
func requireUUIDUsers(users map[string]headscaleUser) error {
	for name := range users {
		if name == lldapBootstrapAdmin {
			continue
		}
		if !strings.HasPrefix(name, "u-") || !uuidPattern.MatchString(strings.TrimPrefix(name, "u-")) {
			return fmt.Errorf("%w: unexpected user %q in UUID mode", errIdentityConflict, name)
		}
	}
	return nil
}
func (s *headscaleUserSource) reconcileIdentitySnapshot(ctx context.Context, users []client.User) error {
	var desiredUsers []client.User
	var desired map[string]struct{}
	var d *identityDirectory
	var err error
	if identityMode == identityModeUUID {
		d, err = newIdentityDirectory(users)
		if err == nil {
			desired = map[string]struct{}{}
			for name, username := range d.Names {
				desired[name] = struct{}{}
				desiredUsers = append(desiredUsers, d.Users[username])
			}
		}
	} else {
		desiredUsers, desired, err = s.validateSnapshot(users)
	}
	if err != nil {
		return err
	}
	current, err := listHeadscaleUsers(ctx)
	if err != nil {
		return err
	}
	if identityState.Load() != identityValidated {
		if identityMode == identityModeUUID {
			err = requireUUIDUsers(current)
		} else {
			for name := range current {
				if _, exists := desired[name]; !exists && strings.HasPrefix(name, "u-") && uuidPattern.MatchString(strings.TrimPrefix(name, "u-")) {
					err = fmt.Errorf("%w: unexpected user %q in user-ID mode", errIdentityConflict, name)
					break
				}
			}
		}
		identityValidationResult(err)
		if err != nil {
			return err
		}
	}
	if d != nil {
		if s.auditNames == nil {
			s.auditNames = map[string]string{}
		}
		for name := range s.auditNames {
			if _, exists := current[name]; !exists {
				delete(s.auditNames, name)
			}
		}
		for name, username := range d.Names {
			s.auditNames[name] = username
		}
	}
	stale := []string{}
	for name := range current {
		if name != lldapBootstrapAdmin {
			if _, exists := desired[name]; !exists {
				stale = append(stale, name)
			}
		}
	}
	cleanupErr := s.removeUsersFromCurrent(ctx, stale, current)
	createErr := s.ensureUsers(ctx, desiredUsers, current)
	return errors.Join(cleanupErr, createErr)
}

// Translate only policy selector fields. Unknown schema containing aliases fails
// closed, rather than accidentally changing arbitrary metadata or losing access rules.
func translatePolicy(policy string, names map[string]string) (string, error) {
	standard, err := hujson.Standardize([]byte(policy))
	if err != nil {
		return "", err
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(standard, &doc); err != nil {
		return "", err
	}
	if doc == nil {
		return "", errors.New("policy must be an object")
	}
	alias := func(v string) (string, error) {
		at := strings.Index(v, "@")
		if at < 0 {
			return v, nil
		}
		suffix := v[at+1:]
		if suffix != "" && !strings.HasPrefix(suffix, ":") {
			return "", fmt.Errorf("unsupported policy identity %q", v)
		}
		name := v[:at]
		if to, ok := names[name]; ok {
			return to + "@" + suffix, nil
		}
		return "", fmt.Errorf("unmapped policy identity %q", name)
	}
	rewriteList := func(raw json.RawMessage) (json.RawMessage, error) {
		var values []string
		if err := json.Unmarshal(raw, &values); err != nil {
			return nil, err
		}
		for i, v := range values {
			n, e := alias(v)
			if e != nil {
				return nil, e
			}
			values[i] = n
		}
		return json.Marshal(values)
	}
	// Reject aliases in opaque fields: no best-effort migration of unfamiliar schema.
	hasAlias := func(raw json.RawMessage) bool {
		return strings.Contains(string(raw), "@") || strings.Contains(string(raw), `\u0040`)
	}
	for field, raw := range doc {
		switch field {
		case "groups", "tagOwners":
			var groups map[string]json.RawMessage
			if err = json.Unmarshal(raw, &groups); err != nil {
				return "", err
			}
			for k, v := range groups {
				groups[k], err = rewriteList(v)
				if err != nil {
					return "", err
				}
			}
			doc[field], err = json.Marshal(groups)
		case "acls", "ssh", "grants":
			var rules []map[string]json.RawMessage
			if err = json.Unmarshal(raw, &rules); err != nil {
				return "", err
			}
			for _, rule := range rules {
				for k, v := range rule {
					if k == "src" || k == "dst" {
						rule[k], err = rewriteList(v)
						if err != nil {
							return "", err
						}
					} else if hasAlias(v) {
						return "", fmt.Errorf("unsupported identity in %s.%s", field, k)
					}
				}
			}
			doc[field], err = json.Marshal(rules)
		case "autoApprovers":
			var a map[string]json.RawMessage
			if err = json.Unmarshal(raw, &a); err != nil {
				return "", err
			}
			for k, v := range a {
				if k == "exitNode" {
					a[k], err = rewriteList(v)
				} else if k == "routes" {
					var routes map[string]json.RawMessage
					if err = json.Unmarshal(v, &routes); err != nil {
						return "", err
					}
					for prefix, vs := range routes {
						routes[prefix], err = rewriteList(vs)
						if err != nil {
							return "", err
						}
					}
					a[k], err = json.Marshal(routes)
				} else if hasAlias(v) {
					return "", fmt.Errorf("unsupported autoApprovers field %s", k)
				}
				if err != nil {
					return "", err
				}
			}
			doc[field], err = json.Marshal(a)
		default:
			if hasAlias(raw) {
				return "", fmt.Errorf("unsupported policy identity in field %s", field)
			}
		}
		if err != nil {
			return "", err
		}
	}
	out, err := json.Marshal(doc)
	return string(out), err
}
func getHeadscalePolicy(ctx context.Context) (headscalePolicyResponse, error) {
	if identityMode == identityModeUserID {
		return getRawHeadscalePolicy(ctx)
	}
	result, err := getRawHeadscalePolicy(ctx)
	if err != nil {
		return result, err
	}
	d, ok := ctx.Value(identityDirectoryKey{}).(*identityDirectory)
	if !ok {
		return result, errors.New("policy access requires pinned identity directory")
	}
	result.Policy, err = translatePolicy(result.Policy, d.mapping(false))
	return result, err
}
func setHeadscalePolicy(ctx context.Context, policy string) error {
	if identityMode == identityModeUserID {
		return setRawHeadscalePolicy(ctx, policy)
	}
	d, ok := ctx.Value(identityDirectoryKey{}).(*identityDirectory)
	if !ok {
		return errors.New("policy write requires pinned identity directory")
	}
	fresh, err := loadIdentityDirectory(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(d.mapping(true), fresh.mapping(true)) {
		return errors.New("directory changed during policy operation; retry")
	}
	policy, err = translatePolicy(policy, d.mapping(true))
	if err != nil {
		return err
	}
	return setRawHeadscalePolicy(ctx, policy)
}

// Present the already authenticated/authorized owner without another lookup.
// A successful mutation must not become an error solely for response decoration.
func presentResponseUser(result interface{}, field, username string) {
	if identityMode == identityModeUserID {
		return
	}
	root, _ := result.(map[string]interface{})
	object, _ := root[field].(map[string]interface{})
	if object == nil {
		return
	}
	owner, _ := object["user"].(map[string]interface{})
	if owner == nil {
		owner = map[string]interface{}{}
		object["user"] = owner
	}
	owner["name"] = username
	if field == "node" {
		presentResponseUser(object, "preAuthKey", username)
	}
}
