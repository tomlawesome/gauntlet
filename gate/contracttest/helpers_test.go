package contracttest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/tomlawesome/gauntlet"
	"github.com/tomlawesome/gauntlet/gate"
	"github.com/tomlawesome/gauntlet/gauntlettest"
	"github.com/tomlawesome/gauntlet/internal/testutil"
	"github.com/tomlawesome/gauntlet/oidc"
	"github.com/tomlawesome/gauntlet/passkey"
	"github.com/tomlawesome/gauntlet/persist"
)

// TestMain runs with cheap password hashes (gauntlettest), as
// package gate's own tests do: nothing here is about the Argon2id cost.
func TestMain(m *testing.M) {
	gauntlettest.UseCheapPasswordHashes(m)
	os.Exit(m.Run())
}

// Fixture configuration, the same values package gate's own tests use.
const (
	testCSRFValue    = "test-frontend"
	testCookieName   = "gate_test_session"
	testProductName  = "Gate Test Suite"
	testLoginPath    = "/login"
	oidcTestClientID = "test-client"
)

// Wire names the document fixes (docs/api/auth.yaml); gate's own
// constants for them are unexported.
const (
	csrfHeaderName             = "X-Requested-With"
	authGateHeader             = "X-Auth-Gate"
	authGateMustChangePassword = "must-change-password"
)

// fixture is a gate built only from exported API, with the store behind
// it and the setup code that store announced when it opened.
type fixture struct {
	g         *gate.Gate
	users     *gauntlet.Store
	setupCode string
}

// newTestGate builds a gate over fresh, empty, in-memory stores.
func newTestGate(t *testing.T) *fixture {
	t.Helper()
	return newTestGateWith(t, persist.NewMemory(), nil)
}

// newTestGateWith is newTestGate with the accounts kept in backend and,
// when tokens is non-nil, that token store.
func newTestGateWith(t *testing.T, backend persist.Backend, tokens *gauntlet.TokenStore) *fixture {
	t.Helper()
	users, code := openStore(t, backend)
	return &fixture{g: newGate(t, gate.Deps{Users: users, Tokens: tokens}), users: users, setupCode: code}
}

// newSignInsGate is newTestGate with a sign-in history in memory behind
// Deps.SignIns, closed when the test ends.
func newSignInsGate(t *testing.T) *fixture {
	t.Helper()
	history, err := gauntlet.OpenSignInHistory(nil, gauntlet.SignInHistoryOptions{})
	if err != nil {
		t.Fatalf("OpenSignInHistory: %v", err)
	}
	t.Cleanup(func() { _ = history.Close() })
	users, code := openStore(t, persist.NewMemory())
	return &fixture{g: newGate(t, gate.Deps{Users: users, SignIns: history}), users: users, setupCode: code}
}

// openStore opens a store over backend and returns the setup code it
// announced, the one an operator would read from the log.
func openStore(t *testing.T, backend persist.Backend) (*gauntlet.Store, string) {
	t.Helper()
	var code string
	users, err := gauntlet.OpenStore(backend, gauntlet.Options{
		OnSetupCode: gauntlet.SetupCodeFunc(func(c string) { code = c }),
	})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	return users, code
}

// newGate builds a gate over deps, giving it fresh in-memory session,
// token and limiter stores wherever deps leaves one nil.
func newGate(t *testing.T, deps gate.Deps) *gate.Gate {
	t.Helper()
	return newGateWith(t, deps, nil)
}

// newGateWith is newGate with configure applied to the Config before
// gate.New sees it.
func newGateWith(t *testing.T, deps gate.Deps, configure func(*gate.Config)) *gate.Gate {
	t.Helper()
	if deps.Tokens == nil {
		tokens, err := gauntlet.OpenTokenStore(persist.NewMemory(), gauntlet.TokenOptions{})
		if err != nil {
			t.Fatalf("OpenTokenStore: %v", err)
		}
		deps.Tokens = tokens
	}
	if deps.Limiter == nil {
		limiter, err := gauntlet.NewLoginLimiter(5, 5*time.Minute)
		if err != nil {
			t.Fatalf("NewLoginLimiter: %v", err)
		}
		deps.Limiter = limiter
	}
	if deps.Sessions == nil {
		deps.Sessions = gauntlet.NewSessionStore(gauntlet.MaxSessionIdle, gauntlet.MaxSessionLifetime)
	}
	cfg := gate.Config{
		CookieName:      testCookieName,
		CSRFHeaderValue: testCSRFValue,
		ClientIP:        func(*http.Request) string { return "198.51.100.1" },
		ProductName:     testProductName,
		LoginPath:       testLoginPath,
		// Several fixtures wire a relying party that is not ready, which
		// "required" refuses at start; a test about the rule sets it.
		AdminPasskey: gate.AdminPasskeyOptional,
	}
	if configure != nil {
		configure(&cfg)
	}
	g, err := gate.New(cfg, deps)
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	return g
}

// budgetBackend is package gate's test backend of the same name: once
// armed (left >= 0) it allows left more saves, then refuses every one.
type budgetBackend struct {
	inner persist.Backend
	left  int // saves allowed once armed; -1 = unarmed
}

func (b *budgetBackend) Load(ctx context.Context) (persist.Snapshot, error) {
	return b.inner.Load(ctx)
}

func (b *budgetBackend) Save(ctx context.Context, payload []byte, expect int64) (int64, error) {
	if b.left >= 0 {
		if b.left == 0 {
			return 0, errors.New("budget backend: save refused")
		}
		b.left--
	}
	return b.inner.Save(ctx, payload, expect)
}

func (b *budgetBackend) Close() error     { return b.inner.Close() }
func (b *budgetBackend) Describe() string { return "budget test backend" }

// ProtectedAtRest: a test backend over persist.Memory has no storage
// to copy (persist.AtRest), so OpenStore accepts it as it does Memory.
func (b *budgetBackend) ProtectedAtRest() bool { return true }

// newOIDCTestServer serves a gate with SSO on against a fake provider,
// with "setup-admin" already registered as the local admin. It returns
// the gate's flow-cookie codec, so a test can read the nonce the way the
// callback does.
func newOIDCTestServer(t *testing.T) (*oidc.StateCodec, *httptest.Server, *testutil.FakeProvider) {
	t.Helper()
	fp := testutil.NewFakeProvider(t)
	client, err := oidc.New(context.Background(), oidc.Config{
		IssuerURL:   fp.Issuer(),
		ClientID:    oidcTestClientID,
		RedirectURL: "http://app.example/api/auth/oidc/callback",
	})
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}
	codec, err := oidc.NewStateCodec()
	if err != nil {
		t.Fatalf("oidc.NewStateCodec: %v", err)
	}
	users, code := openStore(t, persist.NewMemory())
	// Passkeys are wired too, so an SSO-provisioned account can be shown
	// the 409 register/begin gives an account with no local password.
	rp, err := passkey.New(passkey.Config{PublicURL: "https://passkeys.example.org", DisplayName: testProductName})
	if err != nil {
		t.Fatal(err)
	}
	// Roles from groups (#76): the fake provider's default claims carry no
	// group, so an SSO sign-in lands on the viewer fallback.
	policy := oidc.Policy{RoleFromGroups: map[string]string{"staff": "user"}}
	g := newGate(t, gate.Deps{Users: users, OIDC: client, OIDCState: codec, OIDCPolicy: policy, Passkeys: rp})
	ts := newTestServer(t, g)

	b, err := json.Marshal(registerRequest{"setup-admin", "setup-admin-password", code})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/register", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(csrfHeaderName, testCSRFValue)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("registering setup-admin: status %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	return codec, ts, fp
}

// testProtectedHandler stands in for an application's own protected
// route.
func testProtectedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

// newTestServer mounts g.Routes() beside one protected application route
// and wraps both in g.Protect, the shape docs/design.md §1.5 specifies.
func newTestServer(t *testing.T, g *gate.Gate) *httptest.Server {
	t.Helper()
	appMux := http.NewServeMux()
	appMux.Handle("GET /api/protected", testProtectedHandler())
	appMux.Handle("/", g.Routes())
	ts := httptest.NewServer(g.Protect(appMux))
	t.Cleanup(ts.Close)
	return ts
}

func bearerRequest(t *testing.T, base, path, raw string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+raw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func totpCounterNow(now time.Time) uint64 {
	return uint64(now.Unix()) / 30
}

// enrolTOTPFactor drives TOTP enrol+confirm end to end for client,
// already signed in with password and holding no second factor yet,
// then confirms the held app's recovery codes (#58) --
// the minimal way to clear the forced-enrolment door gate/protect.go
// holds shut for every local-password account (#49), for a fixture
// whose point is not that door.
//
// It returns the recovery codes the confirmation issued.
func enrolTOTPFactor(t *testing.T, c *contractChecker, base string, client *http.Client, password string) []string {
	t.Helper()
	var enrolled totpEnrolResponse
	c.do(client, base, call{method: "POST", path: "/api/auth/totp/enrol", body: totpEnrolRequest{Password: password}}, 200, &enrolled)
	secret, err := gauntlet.DecodeTOTPSecret(enrolled.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := gauntlet.GenerateTOTPCode(secret, totpCounterNow(time.Now()))
	var confirmed totpConfirmResponse
	c.do(client, base, call{method: "POST", path: "/api/auth/totp/confirm", body: totpConfirmRequest{Code: code}}, 200, &confirmed)
	c.do(client, base, call{method: "POST", path: enrolmentConfirmPath}, 200, nil)
	return confirmed.RecoveryCodes
}

// enrolmentConfirmPath is where a held first factor's recovery codes
// are confirmed (#58).
const enrolmentConfirmPath = "/api/auth/recovery-codes/confirm"

func mustCookieJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return jar
}

// The bodies below are this test's own copies of the document's
// schemas: gate's handler types are unexported, so out of reach from
// this module. Every request sent is checked against the document
// (contractTransport), and TestContractRequestBodiesMatchHandlers checks
// gate's own request types against the document, so a field cannot
// drift on either side unnoticed. Response copies hold only the fields
// the test reads; the full response is checked on the wire.

type credentialsRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type registerRequest struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	SetupCode string `json:"setupCode"`
}

type loginFactorRequest struct {
	Code      string          `json:"code,omitempty"`
	Assertion json.RawMessage `json:"assertion,omitempty"`
}

type passkeyRegisterFinishRequest struct {
	Credential json.RawMessage `json:"credential"`
	Name       string          `json:"name"`
}

type passkeyRenameRequest struct {
	Name string `json:"name"`
}

type passwordRequest struct {
	Password string `json:"password"`
}

type passkeyRow struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	LastUsedAt time.Time `json:"lastUsedAt"`
	Stale      bool      `json:"stale"`
}

type passkeyRegisterFinishResponse struct {
	Passkey             passkeyRow `json:"passkey"`
	RecoveryCodes       []string   `json:"recoveryCodes"`
	PendingConfirmation bool       `json:"pendingConfirmation"`
	AlreadyIssued       bool       `json:"alreadyIssued"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type createUserRequest struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	Role          string `json:"role"`
	AdminPassword string `json:"adminPassword,omitempty"`
	AdminCode     string `json:"adminCode,omitempty"`
}

type setRoleRequest struct {
	Role      string          `json:"role"`
	Password  string          `json:"password,omitempty"`
	Code      string          `json:"code,omitempty"`
	Assertion json.RawMessage `json:"assertion,omitempty"`
}

type setRoleResponse struct {
	Username      string `json:"username"`
	From          string `json:"from"`
	To            string `json:"to"`
	SessionsEnded bool   `json:"sessionsEnded"`
}

type totpEnrolRequest struct {
	Password string `json:"password"`
}

type totpConfirmRequest struct {
	Code string `json:"code"`
}

type totpDeleteRequest struct {
	Password string `json:"password"`
}

type recoveryCodesRegenerateRequest struct {
	Password string `json:"password"`
}

type createTokenRequest struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Device   string `json:"device"`
	Password string `json:"password"`
	// ExpiresAt is left out of the body when nil (#74).
	ExpiresAt *string `json:"expiresAt,omitempty"`
}

type sessionResponse struct {
	SetupRequired bool   `json:"setupRequired"`
	Authenticated bool   `json:"authenticated"`
	Role          string `json:"role"`
	SignedInSince string `json:"signedInSince"`
	// MustEnrolPasskey and AdminPasskeyRequired report the admin passkey
	// rule (#82).
	MustEnrolPasskey     bool  `json:"mustEnrolPasskey"`
	AdminPasskeyRequired *bool `json:"adminPasskeyRequired"`
	Passkeys             *struct {
		Count  int    `json:"count"`
		Status string `json:"status"`
		Origin string `json:"origin"`
		SignIn bool   `json:"signIn"`
	} `json:"passkeys"`
}

type userSummary struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasskeyCount int    `json:"passkeyCount"`
}

type totpEnrolResponse struct {
	URI    string   `json:"uri"`
	Secret string   `json:"secret"`
	QR     []string `json:"qr"`
}

type totpConfirmResponse struct {
	Enabled             bool     `json:"enabled"`
	AlreadyIssued       bool     `json:"alreadyIssued"`
	PendingConfirmation bool     `json:"pendingConfirmation"`
	RecoveryCodes       []string `json:"recoveryCodes"`
}

type enrolmentConfirmResponse struct {
	Confirmed bool   `json:"confirmed"`
	Factor    string `json:"factor"`
}

type recoveryCodesRegenerateResponse struct {
	RecoveryCodes []string `json:"recoveryCodes"`
}

type resetPasswordResponse struct {
	Code string `json:"code"`
}

type unlockUserResponse struct {
	WasDisabled  bool `json:"wasDisabled"`
	WasLockedOut bool `json:"wasLockedOut"`
}

type unlockSelfRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

type allowSignInResponse struct {
	Username     string    `json:"username"`
	AllowedUntil time.Time `json:"allowedUntil"`
}

type adminLogoutAllRequest struct {
	Reason string `json:"reason,omitempty"`
}

type adminLogoutAllResponse struct {
	Username string `json:"username"`
	Ended    int    `json:"ended"`
	Notified bool   `json:"notified"`
}

type unlockCodeRequest struct {
	Username   string `json:"username"`
	UnlockCode string `json:"unlockCode"`
}

type tokenResponse struct {
	ID         string             `json:"id"`
	Kind       gauntlet.TokenKind `json:"kind"`
	Value      string             `json:"value"`
	LastUsedAt time.Time          `json:"lastUsedAt"`
	ExpiresAt  time.Time          `json:"expiresAt"`
}
