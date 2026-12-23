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
	available, err := verifyOlaresUserAvailable(c.Request.Context(), c.GetString(authenticatedUserContextKey))
	if err != nil {
		c.AbortWithStatusJSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	if !available {
		c.AbortWithStatusJSON(http.StatusForbidden, response{Code: requestHeadscaleError, Message: "Olares user is not available"})
		return
	}
	c.Next()
}

// Response bodies and raw errors can contain credentials. Log only the failure category and status.
func checkPreAuthKeyResponse(operation string, resp *resty.Response, err error) error {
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
	if uid == "" {
		return nil, fmt.Errorf("missing Headscale user ID")
	}
	// ListPreAuthKeys returns keys for the entire cluster.
	var result struct {
		Keys []struct {
			keyMetadata
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"preAuthKeys"`
	}
	resp, err := resty.New().SetTimeout(downstreamTimeout).R().SetContext(ctx).SetHeaders(headers).
		Get(url + preauthkeyStr)
	if err := checkPreAuthKeyResponse("list preauth keys", resp, err); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(resp.Body(), &result); err != nil || result.Keys == nil {
		log.Printf("list preauth keys failed: invalid response status=%d", resp.StatusCode())
		return nil, fmt.Errorf("invalid Headscale preauth key list")
	}
	keys := make([]keyMetadata, 0)
	for _, key := range result.Keys {
		if key.User.ID == uid {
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

func expirePreAuthKey(c *gin.Context) {
	n, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || n == 0 {
		c.JSON(http.StatusBadRequest, response{Code: requestHeadscaleError, Message: "invalid preauth key ID"})
		return
	}
	id := strconv.FormatUint(n, 10)
	ctx := c.Request.Context()
	keys, err := listUserKeys(ctx, c.GetString(authenticatedUserContextKey))
	if err != nil {
		c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
		return
	}
	for _, key := range keys {
		if key.ID != id {
			continue
		}
		if err := checkIdentityWrite(ctx); err != nil {
			c.JSON(http.StatusServiceUnavailable, response{Code: requestHeadscaleError, Message: err.Error()})
			return
		}
		resp, err := resty.New().SetTimeout(downstreamTimeout).R().SetContext(ctx).SetHeaders(headers).
			SetBody(gin.H{"id": id}).Post(url + preauthkeyStr + "/expire")
		if err := checkPreAuthKeyResponse("expire preauth key", resp, err); err != nil {
			c.JSON(http.StatusBadGateway, response{Code: requestHeadscaleError, Message: err.Error()})
			return
		}
		logMutation(c, "preauthkey.expire", true, "keyID="+id)
		c.JSON(http.StatusOK, response{Data: gin.H{}})
		return
	}
	c.JSON(http.StatusNotFound, response{Code: requestHeadscaleError, Message: "preauth key not found"})
}
