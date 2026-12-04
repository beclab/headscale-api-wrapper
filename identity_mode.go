package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

const (
	identityModeUserID = "user-id"
	identityModeUUID   = "uuid"
)

const (
	identityPending uint32 = iota
	identityValidated
	identityConflict
)

var identityMode = identityModeUserID
var identityState atomic.Uint32
var errIdentityConflict = errors.New("identity mode conflicts with Headscale users")
var errIdentityNotValidated = errors.New("identity validation pending or conflicted; retry after synchronization")

func configureIdentityMode(mode string) error {
	if mode != identityModeUserID && mode != identityModeUUID {
		return fmt.Errorf("invalid identity mode %q", mode)
	}
	identityMode = mode
	identityState.Store(identityPending)
	return nil
}

// Only startup validation controls the gate. Once open, request/sync failures
// are local errors and do not require another full validation to recover.
func identityValidationResult(err error) {
	if identityState.Load() == identityValidated {
		return
	}
	if err == nil {
		identityState.Store(identityValidated)
		return
	}
	if errors.Is(err, errIdentityConflict) {
		identityState.Store(identityConflict)
		return
	}
}

func checkIdentityWrite(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if identityState.Load() != identityValidated {
		return errIdentityNotValidated
	}
	return nil
}

// Include the legacy GET endpoint which creates preauth keys.
func identityWriteGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead || c.Request.URL.Path == proxyPrefix+preauthkeyStr {
			if err := checkIdentityWrite(c.Request.Context()); err != nil {
				c.AbortWithStatusJSON(http.StatusServiceUnavailable, response{Code: requestHeadscaleError, Message: err.Error()})
				return
			}
		}
		c.Next()
	}
}

func identityReadiness(c *gin.Context) {
	if identityState.Load() == identityConflict {
		c.Status(http.StatusServiceUnavailable)
		return
	}
	c.Status(http.StatusOK)
}
