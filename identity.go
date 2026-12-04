package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	resty "github.com/go-resty/resty/v2"
)

const defaultTokenVerifyURL = "http://lldap-service.os-platform:17170/auth/token/verify"

type tokenClaims struct {
	Username string `json:"username"`
	IssuedAt int64  `json:"iat"`
}

var verifySessionToken = verifyOlaresSessionToken

var errIdentityDirectoryUnavailable = errors.New("identity directory unavailable")
var errTokenVerificationUnavailable = errors.New("token verification unavailable")

func authenticationStatus(err error) int {
	if errors.Is(err, errIdentityDirectoryUnavailable) || errors.Is(err, errTokenVerificationUnavailable) {
		return http.StatusServiceUnavailable
	}
	return http.StatusUnauthorized
}

// authenticatedUser returns the identity asserted by the verified Olares
// session. X-BFL-USER is diagnostic-only; it never selects the Headscale
// user or causes an otherwise valid request to be rejected.
func authenticatedUser(r *http.Request) (string, error) {
	token := strings.TrimSpace(r.Header.Get("X-Authorization"))
	token = strings.TrimPrefix(token, "Bearer ")
	if token == "" {
		return "", errors.New("missing X-Authorization header")
	}

	claims, err := verifySessionToken(r.Context(), token)
	if err != nil {
		return "", err
	}
	username := strings.TrimSpace(claims.Username)
	if username == "" {
		return "", errors.New("Olares session has no username")
	}

	if asserted := strings.TrimSpace(r.Header.Get("X-BFL-USER")); asserted != "" && asserted != username {
		log.Printf("warning: X-BFL-USER=%q does not match token username=%q", asserted, username)
	}
	if identityMode == identityModeUserID {
		return username, nil
	}
	d, err := loadIdentityDirectory(r.Context())
	if err != nil {
		return "", fmt.Errorf("%w: %v", errIdentityDirectoryUnavailable, err)
	}
	u, ok := d.Users[username]
	if !ok {
		return "", errors.New("account is absent from directory")
	}
	// The current verified token identifies the username and issuance time.
	// Reject issuance at or before creation to avoid binding an old account.
	created, err := time.Parse(time.RFC3339Nano, u.CreationDate)
	if err != nil {
		return "", fmt.Errorf("%w: invalid account creation time", errIdentityDirectoryUnavailable)
	}
	if claims.IssuedAt <= created.Unix() {
		return "", errors.New("session predates current account; sign in again")
	}
	*r = *r.WithContext(context.WithValue(r.Context(), identityDirectoryKey{}, d))
	return username, nil
}

func verifyOlaresSessionToken(ctx context.Context, token string) (tokenClaims, error) {
	verifyURL := strings.TrimSpace(os.Getenv("TOKEN_VERIFY_URL"))
	if verifyURL == "" {
		verifyURL = defaultTokenVerifyURL
	}
	resp, err := resty.New().SetTimeout(10*time.Second).R().SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetAuthToken(token).
		SetBody(map[string]string{"access_token": token}).
		Post(verifyURL)
	if err != nil {
		return tokenClaims{}, fmt.Errorf("%w: %w", errTokenVerificationUnavailable, err)
	}
	switch resp.StatusCode() {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		// LLDAP's /auth/token/verify returns 400 for invalid, expired or revoked JWTs.
		return tokenClaims{}, fmt.Errorf("verify Olares session: status %d", resp.StatusCode())
	default:
		return tokenClaims{}, fmt.Errorf("%w: status %d", errTokenVerificationUnavailable, resp.StatusCode())
	}
	var claims tokenClaims
	if err := json.Unmarshal(resp.Body(), &claims); err != nil {
		return tokenClaims{}, fmt.Errorf("%w: decode response: %w", errTokenVerificationUnavailable, err)
	}
	if strings.TrimSpace(claims.Username) == "" {
		return tokenClaims{}, fmt.Errorf("%w: response has no username", errTokenVerificationUnavailable)
	}
	return claims, nil
}
