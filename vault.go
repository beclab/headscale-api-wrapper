package main

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	vaultServiceAccount = "system:serviceaccount:os-framework:bfl-vault"
	vaultAudience       = "headscale-authkey-svc.os-network.svc"
)

func registerVault(router *gin.Engine) {
	vault := router.Group("/internal/vault/users/:uuid")
	vault.Use(func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Next()
	}, requireAllowedServiceAccount(vaultServiceAccount, vaultAudience))
	vault.POST(preauthkeyStr, withVaultUser(issueVaultKey))
	vault.GET("/preauthkeys", withVaultUser(vaultKeys))
	vault.POST("/preauthkey/:id/expire", withVaultUser(vaultKeys))
	vault.GET(nodePath, withVaultUser(listVaultNodes))
	vault.DELETE(nodePath+"/:nodeID", withVaultUser(deleteVaultNode))
}

// Cleanup must keep working after directory deletion. Never resolve a deleted
// account by its reusable login name, or create a missing Headscale user.
func withVaultUser(handler func(*gin.Context, headscaleUser)) gin.HandlerFunc {
	return func(c *gin.Context) {
		uuid := c.Param("uuid")
		name, err := uuidUserName(uuid)
		if err != nil || uuid == "00000000-0000-0000-0000-000000000000" {
			c.JSON(http.StatusBadRequest, response{Code: requestHeadscaleError, Message: "invalid directory UUID"})
			return
		}
		users, err := listHeadscaleUsers(c.Request.Context())
		if err != nil {
			c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: "cannot list Headscale users"})
			return
		}
		target, ok := users[name]
		if !ok {
			c.JSON(http.StatusNotFound, response{Code: requestHeadscaleError, Message: "Headscale user not found"})
			return
		}
		handler(c, target)
	}
}

func issueVaultKey(c *gin.Context, target headscaleUser) {
	ephemeral, ok := preAuthKeyEphemeral(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	d, err := directoryForContext(ctx)
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: "cannot read directory"})
		return
	}
	username, exists := d.Names[target.Name]
	if !exists {
		c.JSON(http.StatusForbidden, response{Code: requestHeadscaleError, Message: "directory user is not available"})
		return
	}
	if !checkPreAuthKeyUser(c, username) {
		return
	}

	request := userKeyRequest(target.ID, ephemeral)
	var result struct {
		Key struct {
			headscaleKey
			Secret string `json:"key"`
		} `json:"preAuthKey"`
	}
	err = createPreAuthKey(ctx, request, &result)
	k := result.Key
	if err != nil || k.User.ID != target.ID || resourceID(k.ID) == "" || !bootstrapKeyPattern.MatchString(k.Secret) ||
		k.Reusable || k.Used || k.Ephemeral != ephemeral || len(k.ACLTags) != 0 ||
		k.Expiration == nil || *k.Expiration != request.Expiration {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: "cannot issue a valid Headscale preauth key"})
		return
	}
	logMutation(c, "vault.preauthkey.create", true, "keyID="+k.ID)
	c.JSON(http.StatusOK, response{Data: gin.H{"preAuthKey": gin.H{
		"id": k.ID, "key": k.Secret, "ephemeral": k.Ephemeral, "reusable": k.Reusable, "expiration": k.Expiration,
	}}})
}

func vaultKeys(c *gin.Context, target headscaleUser) {
	var id string
	if c.Request.Method == http.MethodPost {
		id = resourceID(c.Param("id"))
		if id == "" {
			c.JSON(http.StatusBadRequest, response{Code: requestHeadscaleError, Message: "invalid preauth key ID"})
			return
		}
	}
	keys, err := listKeysForUserID(c.Request.Context(), target.ID, false)
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	if id != "" {
		expireListedKey(c, keys, id, true)
		return
	}
	c.JSON(http.StatusOK, response{Data: gin.H{"preAuthKeys": keys}})
}

// Only expose the association needed for reconciliation. In particular, a
// legacy node's nested preAuthKey can contain a plaintext registration key.
type vaultNode struct {
	ID         string `json:"id"`
	PreAuthKey *struct {
		ID        string `json:"id"`
		Ephemeral bool   `json:"ephemeral"`
	} `json:"preAuthKey"`
}

func listVaultNodes(c *gin.Context, target headscaleUser) {
	result, err := listDevices(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	nodes := make([]vaultNode, 0)
	for _, raw := range result.Nodes {
		var owner nodeIdentity
		if err := json.Unmarshal(raw, &owner); err != nil || resourceID(owner.ID) == "" {
			c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: "invalid Headscale node identity"})
			return
		}
		if !owner.ownedBy(target.ID) {
			continue
		}
		var node vaultNode
		if err := json.Unmarshal(raw, &node); err != nil || (node.PreAuthKey != nil && resourceID(node.PreAuthKey.ID) == "") {
			c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: "invalid Headscale node key"})
			return
		}
		nodes = append(nodes, node)
	}
	c.JSON(http.StatusOK, response{Data: gin.H{"nodes": nodes}})
}

func deleteVaultNode(c *gin.Context, target headscaleUser) {
	id := resourceID(c.Param("nodeID"))
	if id == "" {
		c.JSON(http.StatusBadRequest, response{Code: requestHeadscaleError, Message: "invalid node ID"})
		return
	}
	ctx := c.Request.Context()
	owned, err := headscaleUserOwnsNode(ctx, target.ID, id)
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: "cannot verify Headscale node owner"})
		return
	}
	if !owned {
		c.JSON(http.StatusNotFound, response{Code: requestHeadscaleError, Message: "node not found"})
		return
	}
	if _, err := removeDevice(ctx, id); err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	logMutation(c, "vault.node.delete", true, "nodeID="+id)
	c.JSON(http.StatusOK, response{Data: gin.H{}})
}
