package main

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

// The first valid directory and Headscale snapshots open the gate for this
// process. Later synchronization errors are retried without closing it.
var identityValidated atomic.Bool
var errIdentityNotValidated = errors.New("initial identity validation pending; retry later")

func checkIdentityWrite(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !identityValidated.Load() {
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
