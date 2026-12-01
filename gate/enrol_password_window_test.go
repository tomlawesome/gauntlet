package gate

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/tomlawesome/gauntlet"
	"github.com/tomlawesome/gauntlet/oidc"
)

// First-factor enrolment continues the sign-in (#146): within
// FirstFactorPasswordWindow of the password being verified, POST
// /api/auth/totp/enrol and POST /api/auth/passkeys/register/begin on the
// forced door do not ask for it again. Session.PasswordProvenAt is the
// stamp; it is zero (fail closed) unless a request that verified the
// password issued the session. These tests were written from the issue's
// specification, before the code.

// firstFactorRoute is one of the two routes the window applies to.
type firstFactorRoute struct{ name, path string }

var firstFactorRoutes = []firstFactorRoute{
	{"totp enrol", "/api/auth/totp/enrol"},
	{"passkey register begin", passkeyRegisterBeginPath},
}

// The two ways a body carries no password.
var (
	bodyNoPassword    = map[string]any{}
	bodyEmptyPassword = map[string]any{"password": ""}
)

// windowEnv is "bilbo" (user role, no factor) signed in by password at
// t0 on a hand-moved clock, with a ready relying party for the passkey
// route.
type windowEnv struct {
	g     *Gate
	ts    *httptest.Server
	clock *testClock
	bilbo *http.Client
	id    string
	t0    time.Time
}

func newWindowEnv(t *testing.T) *windowEnv {
	t.Helper()
	g, ts, clock := heldPasskeyFixture(t)
	bilbo := loggedInClient(t, ts, passkeyBilboUsername, passkeyBilboPassword)
	return &windowEnv{g: g, ts: ts, clock: clock, bilbo: bilbo, id: passkeyBilboID(t, g), t0: clock.now()}
}

func (e *windowEnv) post(t *testing.T, c *http.Client, path string, body any) *http.Response {
	t.Helper()
	return postJSON(t, c, e.ts.URL+path, body)
}

// sessionOf is the stored session c's cookie names.
func (e *windowEnv) sessionOf(t *testing.T, c *http.Client) gauntlet.Session {
	t.Helper()
	return storedSession(t, e.g, e.ts, c, e.clock.now())
}

// zeroStampClient is a client holding a session made through
// SessionStore.Create, which never stamps the password: the stamp is zero.
func (e *windowEnv) zeroStampClient(t *testing.T) *http.Client {
	t.Helper()
	sess := e.g.deps.Sessions.Create(e.id, e.clock.now())
	if !sess.PasswordProvenAt.IsZero() {
		t.Fatalf("Create stamped the password proof at %v, want zero", sess.PasswordProvenAt)
	}
	u, err := url.Parse(e.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar := mustCookieJar(t)
	jar.SetCookies(u, []*http.Cookie{{Name: testCookieName, Value: sess.ID, Path: "/"}})
	return &http.Client{Jar: jar}
}

func storedSession(t *testing.T, g *Gate, ts *httptest.Server, c *http.Client, now time.Time) gauntlet.Session {
	t.Helper()
	sess, ok := g.deps.Sessions.Peek(sessionCookie(t, c, ts), now)
	if !ok {
		t.Fatal("the client's session is not live in the store")
	}
	return sess
}

func wantStamp(t *testing.T, what string, got, want time.Time) {
	t.Helper()
	if !got.Equal(want) {
		t.Errorf("%s: PasswordProvenAt = %v, want %v", what, got, want)
	}
}

// wantEnrolStarted fails unless resp is the 200 a started enrolment gets.
func wantEnrolStarted(t *testing.T, resp *http.Response) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (enrolment started without the password): %s", resp.StatusCode, raw)
	}
}

// wantPasswordRequired fails unless resp is the password-required
// refusal: exactly 401, in its own class, not the wrong-password one's.
func wantPasswordRequired(t *testing.T, resp *http.Response) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 with the password-required class: %s", resp.StatusCode, raw)
	}
	if got := decodeProblem(t, raw).Type; got != problemTypeBase+"password-required" {
		t.Fatalf("problem type = %q (status %d), want class password-required: %s", got, resp.StatusCode, raw)
	}
}

// wantWrongPassword fails unless resp is the wrong-password 401.
func wantWrongPassword(t *testing.T, resp *http.Response) {
	t.Helper()
	wantProblem(t, resp, http.StatusUnauthorized, classInvalidCredentials)
}

// enrolAndConfirmTOTP starts TOTP enrolment with body and confirms the
// first code, at the clock's now. The factor is then held for its codes.
func (e *windowEnv) enrolAndConfirmTOTP(t *testing.T, c *http.Client, body any) {
	t.Helper()
	resp := e.post(t, c, "/api/auth/totp/enrol", body)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("enrol returned %d: %s", resp.StatusCode, raw)
	}
	var enrolled totpEnrolResponse
	if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	secret, err := gauntlet.DecodeTOTPSecret(enrolled.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := gauntlet.GenerateTOTPCode(secret, totpCounterNow(e.clock.now()))
	confirm := e.post(t, c, "/api/auth/totp/confirm", totpConfirmRequest{Code: code})
	defer func() { _ = confirm.Body.Close() }()
	if confirm.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(confirm.Body)
		t.Fatalf("confirm returned %d: %s", confirm.StatusCode, raw)
	}
}

// withLiveTOTP gives bilbo a live app by the password-supplied route and
// checks the stamp from t0 survived the rotation, so the tests that
// follow really ask about an account with a factor on a fresh stamp.
func (e *windowEnv) withLiveTOTP(t *testing.T) {
	t.Helper()
	e.enrolAndConfirmTOTP(t, e.bilbo, totpEnrolRequest{Password: passkeyBilboPassword})
	confirmEnrolmentOK(t, e.bilbo, e.ts)
	if got := e.sessionOf(t, e.bilbo).PasswordProvenAt; !got.Equal(e.t0) {
		t.Fatalf("test setup: after confirming the app the stamp = %v, want it kept at %v", got, e.t0)
	}
}

func TestFirstFactorPasswordWindowIsFiveMinutes(t *testing.T) {
	if FirstFactorPasswordWindow != 5*time.Minute {
		t.Fatalf("FirstFactorPasswordWindow = %v, want 5m", FirstFactorPasswordWindow)
	}
}

// -- the skip ---------------------------------------------------------------

func TestFirstFactorEnrolSkipsThePasswordOnAFreshSignIn(t *testing.T) {
	for _, route := range firstFactorRoutes {
		for bodyName, body := range map[string]any{"absent password": bodyNoPassword, "empty password": bodyEmptyPassword} {
			t.Run(route.name+"/"+bodyName, func(t *testing.T) {
				e := newWindowEnv(t)
				e.clock.advance(time.Minute)
				wantEnrolStarted(t, e.post(t, e.bilbo, route.path, body))
			})
		}
	}
}

// Passkey begin re-reads the account itself on the skip path; the whole
// ceremony, finish and confirm included, must still work from it.
func TestPasskeyEnrolThatSkippedThePasswordStillFinishesAndHolds(t *testing.T) {
	e := newWindowEnv(t)
	resp := e.post(t, e.bilbo, passkeyRegisterBeginPath, bodyNoPassword)
	var creation protocol.CredentialCreation
	func() {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("register/begin without a password = %d: %s", resp.StatusCode, raw)
		}
		if err := json.NewDecoder(resp.Body).Decode(&creation); err != nil {
			t.Fatal(err)
		}
	}()
	out := passkeyRegisterFinishOK(t, e.bilbo, e.ts, newFake(e.g), &creation, "window key")
	if !out.PendingConfirmation || len(out.RecoveryCodes) != 10 {
		t.Fatalf("finish = %+v, want the first passkey held with ten codes", out)
	}
	confirmEnrolmentOK(t, e.bilbo, e.ts)
	if n := len(storedUser(t, e.g, e.id).Passkeys); n != 1 {
		t.Errorf("the account holds %d passkeys, want 1", n)
	}
}

func storedUser(t *testing.T, g *Gate, id string) gauntlet.User {
	t.Helper()
	u, ok := g.deps.Users.Get(id)
	if !ok {
		t.Fatal("account not found")
	}
	return *u
}

func TestFirstFactorEnrolSkipEndsAtFiveMinutes(t *testing.T) {
	cases := []struct {
		after time.Duration
		skips bool
	}{
		{time.Second, true},
		{FirstFactorPasswordWindow - time.Second, true},
		{FirstFactorPasswordWindow, false},
		{FirstFactorPasswordWindow + time.Second, false},
		{30 * time.Minute, false},
	}
	for _, route := range firstFactorRoutes {
		for _, c := range cases {
			t.Run(route.name+"/"+c.after.String(), func(t *testing.T) {
				e := newWindowEnv(t)
				e.clock.advance(c.after)
				resp := e.post(t, e.bilbo, route.path, bodyNoPassword)
				if c.skips {
					wantEnrolStarted(t, resp)
				} else {
					wantPasswordRequired(t, resp)
				}
			})
		}
	}
}

func TestFirstFactorEnrolAsksWhenTheStampIsZero(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			wantPasswordRequired(t, e.post(t, e.zeroStampClient(t), route.path, bodyNoPassword))
		})
	}
}

func TestFirstFactorEnrolAsksWhenTheStampIsInTheFuture(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			e.clock.advance(-time.Minute) // the stamp is now a minute ahead of the clock
			wantPasswordRequired(t, e.post(t, e.bilbo, route.path, bodyNoPassword))
		})
	}
}

// -- the refusals and the budget ----------------------------------------------

func TestASuppliedWrongPasswordStillRefusedAndCountedOnAFreshSession(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			wrong := map[string]any{"password": "wrong-password-placeholder"}
			refused, limited := 0, false
			for range 12 {
				resp := e.post(t, e.bilbo, route.path, wrong)
				if resp.StatusCode == http.StatusTooManyRequests {
					_ = resp.Body.Close()
					limited = true
					break
				}
				wantWrongPassword(t, resp) // fresh session or not, a supplied password is checked
				refused++
			}
			if refused == 0 || !limited {
				t.Fatalf("%d wrong passwords refused, limited = %v, want some 401s and then the 429: they must count on the re-check budget", refused, limited)
			}
			good := e.post(t, e.bilbo, route.path, map[string]any{"password": passkeyBilboPassword})
			wantProblem(t, good, http.StatusTooManyRequests, classRateLimited)
		})
	}
}

func TestPasswordRequiredIsNotCountedOnTheRecheckBudget(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			e.clock.advance(10 * time.Minute)
			for range 20 {
				wantPasswordRequired(t, e.post(t, e.bilbo, route.path, bodyNoPassword))
			}
			wantEnrolStarted(t, e.post(t, e.bilbo, route.path, map[string]any{"password": passkeyBilboPassword}))
		})
	}
}

// -- who sets the stamp ---------------------------------------------------------

func TestPasswordLoginStampsThePasswordTime(t *testing.T) {
	e := newWindowEnv(t)
	wantStamp(t, "first sign-in", e.sessionOf(t, e.bilbo).PasswordProvenAt, e.t0)
	e.clock.advance(7 * time.Minute)
	again := loggedInClient(t, e.ts, passkeyBilboUsername, passkeyBilboPassword)
	wantStamp(t, "a later sign-in", e.sessionOf(t, again).PasswordProvenAt, e.t0.Add(7*time.Minute))
}

func TestFirstRunRegisterStampsThePasswordTime(t *testing.T) {
	g := newTestGate(t)
	clock := &testClock{t: time.Now()}
	g.cfg.Now = clock.now
	ts := newTestServer(t, g)
	admin := registerAdminNoFactor(t, ts, "admin", testAdminPassword)
	wantStamp(t, "first-run register", storedSession(t, g, ts, admin, clock.now()).PasswordProvenAt, clock.now())
	// And so the fresh register session may enrol its first factor unasked.
	wantEnrolStarted(t, postJSON(t, admin, ts.URL+"/api/auth/totp/enrol", bodyNoPassword))
}

func TestPasswordChangeStampsThePasswordTime(t *testing.T) {
	e := newWindowEnv(t)
	e.withLiveTOTP(t) // the door holds an account with no factor away from this route
	e.clock.advance(7 * time.Minute)
	resp := e.post(t, e.bilbo, changePasswordPath, changePasswordRequest{CurrentPassword: passkeyBilboPassword, NewPassword: "bilbo-new-password-placeholder"})
	if status, body := readAll(t, resp); status != http.StatusOK {
		t.Fatalf("password change = %d %s", status, body)
	}
	wantStamp(t, "password change", e.sessionOf(t, e.bilbo).PasswordProvenAt, e.t0.Add(7*time.Minute))
}

func TestACorrectPasswordOnARecheckNeverReopensTheWindow(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			e.clock.advance(10 * time.Minute)
			wantEnrolStarted(t, e.post(t, e.bilbo, route.path, map[string]any{"password": passkeyBilboPassword}))
			wantStamp(t, "after a good re-check", e.sessionOf(t, e.bilbo).PasswordProvenAt, e.t0)
			wantPasswordRequired(t, e.post(t, e.bilbo, route.path, bodyNoPassword))
		})
	}
}

func TestACorrectPasswordOnARecheckLeavesAZeroStampZero(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			zero := e.zeroStampClient(t)
			wantEnrolStarted(t, e.post(t, zero, route.path, map[string]any{"password": passkeyBilboPassword}))
			if got := e.sessionOf(t, zero).PasswordProvenAt; !got.IsZero() {
				t.Errorf("PasswordProvenAt = %v after a good re-check, want it still zero", got)
			}
			wantPasswordRequired(t, e.post(t, zero, route.path, bodyNoPassword))
		})
	}
}

func TestSSOSignInNeverStampsThePasswordTime(t *testing.T) {
	g, ts, fp := newOIDCTestGate(t, oidc.Policy{})
	fs, err := oidc.NewFlowState(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp.NextIDToken = fp.SignRS256(t, fp.DefaultClaims(oidcTestClientID, fs.Nonce))
	resp, err := noRedirectClient().Do(oidcCallbackRequest(t, g, ts, fs, "state="+fs.State+"&code=test-code"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	c := cookieNamed(resp, testCookieName)
	if resp.StatusCode != http.StatusFound || c == nil {
		t.Fatalf("SSO callback = %d, session cookie %v, want a signed-in redirect", resp.StatusCode, c)
	}
	sess, ok := g.deps.Sessions.Peek(c.Value, time.Now())
	if !ok {
		t.Fatal("the SSO session is not live")
	}
	if !sess.PasswordProvenAt.IsZero() {
		t.Errorf("an SSO sign-in stamped PasswordProvenAt = %v, want zero", sess.PasswordProvenAt)
	}
}

// -- the sealed-state paths -------------------------------------------------------

// The emailed confirmation code carries the time its ticket was sealed,
// when the password was checked, not the time the code was typed.
func TestEmailedCodeSignInCarriesThePasswordTimeNotTheIssueTime(t *testing.T) {
	e, rec, b := confirmEnv(t)
	resp := postJSON(t, b.at(addrParis), e.ts.URL+"/api/auth/login", credentialsRequest{Username: totpBobUsername, Password: totpBobPassword})
	if status, body := readAll(t, resp); status != http.StatusOK {
		t.Fatalf("the password step = %d %s", status, body)
	}
	sealed := e.clock.now()
	e.advance(3 * time.Minute)
	if _, status, body := e.postConfirm(t, b, addrParis, confirmCode(t, rec)); status != http.StatusOK {
		t.Fatalf("confirm = %d %s", status, body)
	}
	wantStamp(t, "confirmed sign-in", e.newestSession(t).PasswordProvenAt, sealed)
	// Three minutes after the password: still inside the window.
	wantEnrolStarted(t, postJSON(t, b.at(addrParis), e.ts.URL+"/api/auth/totp/enrol", bodyNoPassword))
}

func TestEmailedCodeTypedAfterTheWindowStillAsksForThePassword(t *testing.T) {
	e, rec, b := confirmEnv(t)
	resp := postJSON(t, b.at(addrParis), e.ts.URL+"/api/auth/login", credentialsRequest{Username: totpBobUsername, Password: totpBobPassword})
	if status, body := readAll(t, resp); status != http.StatusOK {
		t.Fatalf("the password step = %d %s", status, body)
	}
	sealed := e.clock.now()
	e.advance(FirstFactorPasswordWindow + time.Minute) // inside the code's 15 minutes
	if _, status, body := e.postConfirm(t, b, addrParis, confirmCode(t, rec)); status != http.StatusOK {
		t.Fatalf("confirm = %d %s", status, body)
	}
	wantStamp(t, "late confirmed sign-in", e.newestSession(t).PasswordProvenAt, sealed)
	// The session is seconds old but the password is over the window.
	wantPasswordRequired(t, postJSON(t, b.at(addrParis), e.ts.URL+"/api/auth/totp/enrol", bodyNoPassword))
}

func TestEscapeCodeSignInCarriesThePasswordTime(t *testing.T) {
	e := loneAdminEnv(t)
	b, _ := e.refusedFrom(t, addrLondon2)
	sealed := e.clock.now()
	e.advance(3 * time.Minute)
	if _, status, body := e.postEscape(t, b, addrLondon2, e.loggedCode()); status != http.StatusOK {
		t.Fatalf("escape = %d %s", status, body)
	}
	wantStamp(t, "escape sign-in", e.newestSession(t).PasswordProvenAt, sealed)
}

// -- rotations keep the old stamp ----------------------------------------------------

func TestConfirmingAHeldFirstFactorKeepsTheStamp(t *testing.T) {
	e := newWindowEnv(t)
	e.clock.advance(time.Minute)
	e.enrolAndConfirmTOTP(t, e.bilbo, bodyNoPassword)
	before := sessionCookie(t, e.bilbo, e.ts)
	e.clock.advance(2 * time.Minute)
	confirmEnrolmentOK(t, e.bilbo, e.ts)
	if sessionCookie(t, e.bilbo, e.ts) == before {
		t.Fatal("the confirm did not rotate the session; the test cannot show a rotation")
	}
	wantStamp(t, "after the recovery-codes confirm", e.sessionOf(t, e.bilbo).PasswordProvenAt, e.t0)
}

func TestConfirmingALaterAppKeepsTheStamp(t *testing.T) {
	e := newWindowEnv(t)
	registerPasskey(t, e.bilbo, e.ts, e.g, "first key")
	e.clock.advance(2 * time.Minute)
	e.enrolAndConfirmTOTP(t, e.bilbo, totpEnrolRequest{Password: passkeyBilboPassword})
	wantStamp(t, "after a later app is confirmed", e.sessionOf(t, e.bilbo).PasswordProvenAt, e.t0)
}

func TestSignOutEverywhereKeepsTheStamp(t *testing.T) {
	e := newWindowEnv(t)
	e.withLiveTOTP(t) // the door holds an account with no factor away from this route
	e.clock.advance(2 * time.Minute)
	resp := e.post(t, e.bilbo, "/api/auth/logout-all", logoutAllRequest{Password: passkeyBilboPassword})
	if status, body := readAll(t, resp); status != http.StatusOK {
		t.Fatalf("logout-all = %d %s", status, body)
	}
	wantStamp(t, "after sign out everywhere", e.sessionOf(t, e.bilbo).PasswordProvenAt, e.t0)
}

func TestResumingATimedOutSessionKeepsTheStamp(t *testing.T) {
	f := newResumeFixture(t)
	before := storedSession(t, f.g, f.ts, f.bob, f.clock.now()).PasswordProvenAt
	if before.IsZero() {
		t.Fatal("test setup: the password sign-in left no stamp")
	}
	f.at(2 * time.Hour)
	if resp, body := reauth(t, f.bob, f.ts, totpBobPassword); resp.StatusCode != http.StatusOK {
		t.Fatalf("resume = %d: %s", resp.StatusCode, body)
	}
	wantStamp(t, "resumed session", storedSession(t, f.g, f.ts, f.bob, f.clock.now()).PasswordProvenAt, before)
}

func TestLinkingSSOKeepsTheStamp(t *testing.T) {
	g, ts, fp := newEmptyOIDCTestGate(t, oidc.Policy{})
	admin := registerAdmin(t, ts, "admin", testAdminPassword)
	before := storedSession(t, g, ts, admin, time.Now()).PasswordProvenAt
	if before.IsZero() {
		t.Fatal("test setup: registering left no stamp")
	}
	time.Sleep(10 * time.Millisecond) // a re-stamp at link time would differ
	oidcCompleteLinkFlow(t, g, ts, admin, testAdminPassword, fp)
	wantStamp(t, "after the SSO link", storedSession(t, g, ts, admin, time.Now()).PasswordProvenAt, before)
}

// -- what still asks -----------------------------------------------------------------

func TestAnAccountWithALiveAppStillAsksForThePasswordToAddAPasskey(t *testing.T) {
	e := newWindowEnv(t)
	e.withLiveTOTP(t)
	wantPasswordRequired(t, e.post(t, e.bilbo, passkeyRegisterBeginPath, bodyNoPassword))
}

func TestAnAccountWithALivePasskeyStillAsksForThePasswordToAddAnApp(t *testing.T) {
	e := newWindowEnv(t)
	registerPasskey(t, e.bilbo, e.ts, e.g, "first key")
	if got := e.sessionOf(t, e.bilbo).PasswordProvenAt; !got.Equal(e.t0) {
		t.Fatalf("test setup: after the passkey the stamp = %v, want it kept at %v", got, e.t0)
	}
	wantPasswordRequired(t, e.post(t, e.bilbo, "/api/auth/totp/enrol", bodyNoPassword))
}

func TestAnAccountWithAFirstFactorOnHoldStillAsksForThePassword(t *testing.T) {
	for _, route := range firstFactorRoutes {
		t.Run(route.name, func(t *testing.T) {
			e := newWindowEnv(t)
			e.enrolAndConfirmTOTP(t, e.bilbo, totpEnrolRequest{Password: passkeyBilboPassword})
			if storedUser(t, e.g, e.id).HeldEnrolment == nil {
				t.Fatal("test setup: nothing is on hold")
			}
			wantPasswordRequired(t, e.post(t, e.bilbo, route.path, bodyNoPassword))
		})
	}
}

// The admin passkey door (#82) is not changed: an admin holding an app
// but no passkey still gives the password to register one.
func TestTheAdminPasskeyDoorStillAsksForThePassword(t *testing.T) {
	g := adminPasskeyGate(t)
	ts := newTestServer(t, g)
	admin := registerAdmin(t, ts, "admin", doorTestPassword)
	wantPasswordRequired(t, postJSON(t, admin, ts.URL+passkeyRegisterBeginPath, bodyNoPassword))
}

// -- the session body -----------------------------------------------------------------

// passwordFreshOf reads the key off the raw session body: present and its
// value, or absent.
func passwordFreshOf(t *testing.T, c *http.Client, ts *httptest.Server) (value, present bool) {
	t.Helper()
	body := sessionState(t, c, ts)
	raw, present := body["passwordFresh"]
	if !present {
		return false, false
	}
	b, ok := raw.(bool)
	if !ok {
		t.Fatalf("passwordFresh = %v (%T), want a boolean", raw, raw)
	}
	return b, true
}

func TestSessionBodyReportsPasswordFreshWhileEnrolling(t *testing.T) {
	e := newWindowEnv(t)
	if body := sessionState(t, e.bilbo, e.ts); body["mustEnrolSecondFactor"] != true {
		t.Fatalf("test setup: mustEnrolSecondFactor = %v", body["mustEnrolSecondFactor"])
	}
	if v, present := passwordFreshOf(t, e.bilbo, e.ts); !present || !v {
		t.Errorf("passwordFresh = %v present = %v on a fresh sign-in, want true", v, present)
	}
	e.clock.advance(FirstFactorPasswordWindow - time.Second)
	if v, present := passwordFreshOf(t, e.bilbo, e.ts); !present || !v {
		t.Errorf("passwordFresh = %v present = %v one second inside the window, want true", v, present)
	}
}

func TestSessionBodyReportsPasswordNotFreshWhenTheSkipWouldNotApply(t *testing.T) {
	cases := map[string]func(t *testing.T, e *windowEnv) *http.Client{
		"at the window": func(t *testing.T, e *windowEnv) *http.Client {
			e.clock.advance(FirstFactorPasswordWindow)
			return e.bilbo
		},
		"stamp zero": func(t *testing.T, e *windowEnv) *http.Client { return e.zeroStampClient(t) },
		"stamp in the future": func(t *testing.T, e *windowEnv) *http.Client {
			e.clock.advance(-time.Minute)
			return e.bilbo
		},
		"first factor on hold": func(t *testing.T, e *windowEnv) *http.Client {
			e.enrolAndConfirmTOTP(t, e.bilbo, totpEnrolRequest{Password: passkeyBilboPassword})
			return e.bilbo
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			e := newWindowEnv(t)
			c := setup(t, e)
			if body := sessionState(t, c, e.ts); body["mustEnrolSecondFactor"] != true {
				t.Fatalf("test setup: mustEnrolSecondFactor = %v", body["mustEnrolSecondFactor"])
			}
			if v, present := passwordFreshOf(t, c, e.ts); !present || v {
				t.Errorf("passwordFresh = %v present = %v, want present and false", v, present)
			}
		})
	}
}

func TestSessionBodyOmitsPasswordFreshWhenNoEnrolmentIsOwed(t *testing.T) {
	t.Run("account with a live factor", func(t *testing.T) {
		e := newWindowEnv(t)
		e.withLiveTOTP(t)
		if _, present := passwordFreshOf(t, e.bilbo, e.ts); present {
			t.Error("passwordFresh is sent for an account whose second factor is live")
		}
	})
	t.Run("signed out", func(t *testing.T) {
		e := newWindowEnv(t)
		if _, present := passwordFreshOf(t, &http.Client{Jar: mustCookieJar(t)}, e.ts); present {
			t.Error("passwordFresh is sent to a signed-out caller")
		}
	})
}
