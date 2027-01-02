package server

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/netbirdio/dex/storage"
)

// TestMFAStepPerUser checks that a finished MFA step only counts for the user who finished it,
// also when another user logs in with the same auth request.
func TestMFAStepPerUser(t *testing.T) {
	ctx := t.Context()
	setSessionsEnabled(t, true)

	const (
		first  = "first@example.com"
		second = "second@example.com"
	)

	setup := func(t *testing.T) *Server {
		t.Helper()

		httpServer, s := newTestServer(t, func(c *Config) {
			c.SessionConfig = &SessionConfig{CookieName: "dex_session", AbsoluteLifetime: time.Hour, ValidIfNotUsedFor: time.Hour}
			c.MFAProviders = map[string]MFAProvider{"totp": NewTOTPProvider("test-issuer", nil)}
			c.DefaultMFAChain = []string{"totp"}
		})
		t.Cleanup(httpServer.Close)

		require.NoError(t, s.storage.CreateConnector(ctx, storage.Connector{
			ID: LocalConnector, Type: LocalConnector, Name: "Email", ResourceVersion: "1",
		}))
		require.NoError(t, s.storage.CreateClient(ctx, storage.Client{
			ID: "test-client", Secret: "secret", Name: "Test", RedirectURIs: []string{"https://example.com/callback"},
		}))
		hash, err := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.DefaultCost)
		require.NoError(t, err)
		for _, email := range []string{first, second} {
			require.NoError(t, s.storage.CreatePassword(ctx, storage.Password{
				Email: email, Username: email, UserID: "id-of-" + email, Hash: hash,
			}))
		}
		require.NoError(t, s.storage.CreateAuthRequest(ctx, storage.AuthRequest{
			ID:            "auth-req",
			ClientID:      "test-client",
			ConnectorID:   LocalConnector,
			RedirectURI:   "https://example.com/callback",
			ResponseTypes: []string{responseTypeCode},
			Scopes:        []string{"openid"},
			Expiry:        time.Now().Add(time.Hour),
			HMACKey:       storage.NewHMACKey(crypto.SHA256),
			MaxAge:        -1,
		}))
		return s
	}

	// login enters the password of the user and returns the stored auth request.
	login := func(t *testing.T, s *Server, email string) storage.AuthRequest {
		t.Helper()

		form := url.Values{"state": {"auth-req"}, "back": {""}, "login": {email}, "password": {"password"}}
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/auth/local/login?"+form.Encode(), nil))
		require.Equal(t, http.StatusSeeOther, rr.Code)
		require.Contains(t, rr.Header().Get("Location"), "/mfa/totp", "a password alone is not enough")

		authReq, err := s.storage.GetAuthRequest(ctx, "auth-req")
		require.NoError(t, err)
		require.Equal(t, email, authReq.Claims.Email)
		return authReq
	}

	open := func(s *Server, target string) string {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, target, nil))
		return rr.Header().Get("Location")
	}

	t.Run("same user finishes the login", func(t *testing.T) {
		s := setup(t)
		approvalURL, err := s.completeMFAStep(ctx, login(t, s, first), "totp")
		require.NoError(t, err)
		require.Contains(t, open(s, approvalURL), "https://example.com/callback?code=")
	})

	t.Run("another user logs in after the MFA step", func(t *testing.T) {
		s := setup(t)
		approvalURL, err := s.completeMFAStep(ctx, login(t, s, first), "totp")
		require.NoError(t, err)

		authReq := login(t, s, second)
		require.False(t, authReq.MFAValidated)
		require.Contains(t, open(s, approvalURL), "/mfa/totp", "the second user has to finish MFA")
	})

	t.Run("another user logs in during the MFA step", func(t *testing.T) {
		s := setup(t)
		firstLogin := login(t, s, first)
		login(t, s, second)

		_, err := s.completeMFAStep(ctx, firstLogin, "totp")
		require.Error(t, err)
		authReq, err := s.storage.GetAuthRequest(ctx, "auth-req")
		require.NoError(t, err)
		require.False(t, authReq.MFAValidated)
	})
}
