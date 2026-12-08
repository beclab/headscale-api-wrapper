package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/tailscale/hujson"
	"gorm.io/gorm"
)

// Local projections of the persisted Headscale schema. Never AutoMigrate these
// in production: they deliberately include only the migration's inputs.
type migrationUser struct {
	gorm.Model
	Name               string
	Email              string
	Provider           string
	ProviderIdentifier sql.NullString
}

func (migrationUser) TableName() string { return "users" }

type migrationNode struct {
	gorm.Model
	UserID *uint
}

func (migrationNode) TableName() string { return "nodes" }

type migrationPolicy struct {
	gorm.Model
	Data string
}

func (migrationPolicy) TableName() string { return "policies" }

type migrationPolicyInputs struct {
	Users []migrationUser
	Nodes []migrationNode
}

func (in migrationPolicyInputs) canonical() (migrationPolicyInputs, error) {
	out := migrationPolicyInputs{Users: append([]migrationUser(nil), in.Users...), Nodes: append([]migrationNode(nil), in.Nodes...)}
	sort.Slice(out.Users, func(i, j int) bool { return out.Users[i].ID < out.Users[j].ID })
	users := map[uint]bool{}
	for _, u := range out.Users {
		if users[u.ID] {
			return out, fmt.Errorf("duplicate user ID %d", u.ID)
		}
		users[u.ID] = true
	}
	for i := range out.Nodes {
		n := &out.Nodes[i]
		// Only node identity and the persisted user reference are migration inputs.
		n.Model = gorm.Model{ID: n.ID}
		if n.UserID != nil {
			id := *n.UserID
			if !users[id] {
				return out, fmt.Errorf("node %d has unknown user %d", n.ID, id)
			}
			n.UserID = &id
		}
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].ID < out.Nodes[j].ID })
	return out, nil
}

// Reuse the wrapper's strict identity conversion. This is not Headscale policy
// compilation and makes no claim of authorization equivalence. Unknown schema
// and embedded tests are deferred rather than migrated without validation.
func translateMigrationPolicy(raw string, names map[string]string) (string, error) {
	standard, err := hujson.Standardize([]byte(raw))
	if err != nil {
		return "", err
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(standard, &doc); err != nil {
		return "", err
	}
	for field := range doc {
		switch field {
		case "groups", "tagOwners", "acls", "ssh", "grants", "autoApprovers", "hosts":
		default:
			return "", fmt.Errorf("unsupported migration policy field %s", field)
		}
	}
	return translatePolicy(raw, names)
}
