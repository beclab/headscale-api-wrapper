package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	resty "github.com/go-resty/resty/v2"
)

func registerPreAuthKeys(router *gin.Engine) {
	keys := router.Group(proxyPrefix, requireAuthenticatedUser(), requireAvailablePreAuthKeyUser)
	keys.GET(preauthkeyStr, getPreAuthKey)
	keys.GET("/preauthkeys", getPreAuthKeys)
	keys.POST("/preauthkey/:id/expire", expirePreAuthKey)
}

func requireAvailablePreAuthKeyUser(c *gin.Context) {
	if checkPreAuthKeyUser(c, c.GetString(authenticatedUserContextKey)) {
		c.Next()
	}
}

func checkPreAuthKeyUser(c *gin.Context, username string) bool {
	available, err := verifyOlaresUserAvailable(c.Request.Context(), username)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return false
	}
	if !available {
		c.AbortWithStatusJSON(http.StatusForbidden, response{Code: requestHeadscaleError, Message: "Olares user is not available"})
		return false
	}
	return true
}

func preAuthKeyEphemeral(c *gin.Context) (bool, bool) {
	value := c.DefaultQuery("ephemeral", "false")
	if value != "false" && value != "true" {
		c.JSON(http.StatusBadRequest, response{Code: requestHeadscaleError, Message: "ephemeral must be true or false"})
		return false, false
	}
	return value == "true", true
}

// Response bodies and raw errors can contain credentials. Log only the failure category and status.
func checkHeadscaleResponse(operation string, resp *resty.Response, err error) error {
	if err != nil {
		log.Printf("%s failed: transport error (%T)", operation, err)
		return fmt.Errorf("%s failed: transport error", operation)
	}
	if resp.StatusCode() != http.StatusOK {
		log.Printf("%s failed: status=%d", operation, resp.StatusCode())
		return fmt.Errorf("%s failed: status %d", operation, resp.StatusCode())
	}
	return nil
}

// Keep a metadata allowlist: Headscale may return plaintext legacy keys.
type keyMetadata struct {
	ID         string  `json:"id"`
	Reusable   bool    `json:"reusable"`
	Ephemeral  bool    `json:"ephemeral"`
	Used       bool    `json:"used"`
	Expiration *string `json:"expiration"`
	CreatedAt  *string `json:"createdAt"`
}

func listUserKeys(ctx context.Context, username string) ([]keyMetadata, error) {
	uid, err := resolveHeadscaleUserID(ctx, username)
	if err != nil {
		return nil, err
	}
	return listKeysForUserID(ctx, uid, true)
}

type headscaleKey struct {
	keyMetadata
	User    headscaleUser `json:"user"`
	ACLTags []string      `json:"aclTags"`
}

func listKeysForUserID(ctx context.Context, uid string, includeTagged bool) ([]keyMetadata, error) {
	if uid == "" {
		return nil, fmt.Errorf("missing Headscale user ID")
	}
	// ListPreAuthKeys returns keys for the entire cluster. A tagged key's
	// user is its creator, not its owner. Only the legacy API includes those.
	var result struct {
		Keys []headscaleKey `json:"preAuthKeys"`
	}
	resp, err := resty.New().SetTimeout(downstreamTimeout).R().SetContext(ctx).SetHeaders(headers).
		Get(url + preauthkeyStr)
	if err := checkHeadscaleResponse("list preauth keys", resp, err); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(resp.Body(), &result); err != nil || result.Keys == nil {
		log.Printf("list preauth keys failed: invalid response status=%d", resp.StatusCode())
		return nil, fmt.Errorf("invalid Headscale preauth key list")
	}
	keys := make([]keyMetadata, 0)
	for _, key := range result.Keys {
		if key.User.ID == uid && (includeTagged || len(key.ACLTags) == 0) {
			if resourceID(key.ID) == "" {
				return nil, fmt.Errorf("invalid Headscale preauth key ID")
			}
			keys = append(keys, key.keyMetadata)
		}
	}
	return keys, nil
}

func getPreAuthKeys(c *gin.Context) {
	keys, err := listUserKeys(c.Request.Context(), c.GetString(authenticatedUserContextKey))
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	c.JSON(http.StatusOK, response{Data: gin.H{"preAuthKeys": keys}})
}

func resourceID(raw string) string {
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func expirePreAuthKey(c *gin.Context) {
	id := resourceID(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, response{Code: requestHeadscaleError, Message: "invalid preauth key ID"})
		return
	}
	ctx := c.Request.Context()
	keys, err := listUserKeys(ctx, c.GetString(authenticatedUserContextKey))
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	expireListedKey(c, keys, id, false)
}

func expireListedKey(c *gin.Context, keys []keyMetadata, id string, unusedOnly bool) {
	ctx := c.Request.Context()
	for _, key := range keys {
		if key.ID != id {
			continue
		}
		if unusedOnly && key.Used {
			c.JSON(http.StatusConflict, response{Code: requestHeadscaleError, Message: "preauth key already used"})
			return
		}
		if err := checkIdentityWrite(ctx); err != nil {
			c.JSON(http.StatusServiceUnavailable, response{Code: requestHeadscaleError, Message: err.Error()})
			return
		}
		resp, err := resty.New().SetTimeout(downstreamTimeout).R().SetContext(ctx).SetHeaders(headers).
			SetBody(gin.H{"id": id}).Post(url + preauthkeyStr + "/expire")
		if err := checkHeadscaleResponse("expire preauth key", resp, err); err != nil {
			c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
			return
		}
		logMutation(c, "preauthkey.expire", true, "keyID="+id)
		c.JSON(http.StatusOK, response{Data: gin.H{}})
		return
	}
	c.JSON(http.StatusNotFound, response{Code: requestHeadscaleError, Message: "preauth key not found"})
}
