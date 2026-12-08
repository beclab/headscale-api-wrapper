package main

import (
	"encoding/json"
	"gorm.io/gorm"
	"reflect"
	"strings"
	"testing"
)

func migrationPolicyFixture() (migrationPolicyInputs, migrationPolicyInputs) {
	users := []migrationUser{{Model: gorm.Model{ID: 1}, Name: "alice"}, {Model: gorm.Model{ID: 2}, Name: "bob"}}
	in := migrationPolicyInputs{Users: users}
	for i := range users {
		id := users[i].ID
		in.Nodes = append(in.Nodes, migrationNode{Model: gorm.Model{ID: uint(i + 1)}, UserID: &id})
	}
	out := migrationPolicyInputs{Users: append([]migrationUser(nil), users...), Nodes: in.Nodes}
	out.Users[0].Name = "u-" + aliceUUID
	out.Users[1].Name = "u-" + bobUUID
	return in, out
}
func TestMigrationPolicySupportedReplacements(t *testing.T) {
	cases := []string{
		`{"groups":{"group:people":["alice@"]}}`,
		`{"tagOwners":{"tag:service":["alice@"]}}`,
		`{"acls":[{"action":"accept","src":["alice@"],"dst":["bob@:80"]}]}`,
		`{"ssh":[{"action":"accept","src":["alice@"],"dst":["bob@"],"users":["root"]}]}`,
		`{"grants":[{"src":["alice@"],"dst":["bob@"],"ip":["tcp:80"]}]}`,
		`{"autoApprovers":{"routes":{"0.0.0.0/0":["alice@"],"::/0":["bob@"]},"exitNode":["alice@"]}}`,
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			got, err := translateMigrationPolicy(raw, map[string]string{"alice": "u-" + aliceUUID, "bob": "u-" + bobUUID})
			if err != nil {
				t.Fatal(err)
			}
			expected := strings.ReplaceAll(strings.ReplaceAll(raw, "alice@", "u-"+aliceUUID+"@"), "bob@", "u-"+bobUUID+"@")
			var a, b any
			if err = json.Unmarshal([]byte(got), &a); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal([]byte(expected), &b); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("unexpected conversion: %s", got)
			}
		})
	}
}
func TestMigrationPolicyRejectsUncertainInputs(t *testing.T) {
	for _, raw := range []string{
		`{"acls":[{"src":["missing@"]}]}`,
		`{"acls":[{"src":["alice@example.com"]}]}`,
		`{"grants":[{"app":{"unknown":["alice@"]}}]}`,
		`{"tests":[{"src":"100.64.0.1"}]}`,
		`{"sshTests":[{"src":"alice@"}]}`,
		`{"unknown":[]}`, `null`, `invalid`,
	} {
		if _, err := translateMigrationPolicy(raw, map[string]string{"alice": "u-" + aliceUUID}); err == nil {
			t.Fatalf("uncertain policy accepted: %s", raw)
		}
	}
}
