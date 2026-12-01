package gate

import (
	"errors"
	"net/http"

	"github.com/tomlawesome/gauntlet"
)

// -- Authenticator-app second factor (docs/design.md §1.6) -------------
//
// Four routes: enrol and confirm start and finish setting one up (an
// account's first second factor is then held until POST
// /api/auth/recovery-codes/confirm, recoverycodes_handler.go, #58), DELETE
// is the account owner turning it off with their password, and the
// admin route at the end is the Users-group path for a lost phone when
// the password still works. The fifth route this feature needs, POST
// /api/auth/login/factor, lives in login_handler.go since it is a
// login-flow endpoint first and a TOTP endpoint second.
//
// Every handler here re-reads the account from g.deps.Users rather than
// trusting UserFromContext's copy for anything beyond "who is calling"
// -- TOTPSecret, TOTPConfirmedAt and TOTPLastCounter are written by a
// *different* request than the one that reads them (enrol writes what
// confirm reads), so a copy resolved at the top of this request's
// session check is never new enough to check a code against.

type totpEnrolResponse struct {
	// URI is the otpauth:// URI the QR code encodes; QR below is that
	// code ready-made.
	URI string `json:"uri"`
	// Secret is the same value URI carries, base32, for typing in by
	// hand -- not every authenticator app's camera flow is reliable, so
	// the text secret is always shown beside the code.
	Secret string `json:"secret"`
	// QR is the module matrix of URI (gauntlet.TOTPEnrollmentQR), so the
	// frontend draws the code without a QR library.
	QR []string `json:"qr"`
}

// handleTOTPEnrol starts authenticator-app enrolment for the signed-in
// caller's own account: a fresh secret is generated and stored pending,
// not active until handleTOTPConfirm proves a code was produced from it
// (see gauntlet.Store.SetPendingTOTPSecretAt), within
// gauntlet.TOTPPendingLifetime of now (#58). Enrolling again before
// confirming simply replaces the pending secret -- that store method's
// own behaviour -- so this handler doesn't need to notice that case
// specially. Refused 409 while a first factor is on hold for its
// recovery codes to be confirmed (#58): one enrolment at a time.
func (g *Gate) handleTOTPEnrol(w http.ResponseWriter, r *http.Request) {
	user := UserFromContext(r)
	if user == nil {
		writeUnauthorized(w, classSignInRequired, "sign in first")
		return
	}
	// SSO accounts are never offered a local factor: their identity
	// provider owns identity. Checked on LocalPassword(), not on whether
	// an SSO identity is linked -- the admin keeps its password even
	// once linked, and is still offered one; it's an account with *no*
	// local password (provisioned or converted to SSO-only) that has
	// nothing here to gate a factor behind.
	if !user.LocalPassword() {
		writeProblem(w, http.StatusConflict, classConflict, "this account signs in through your identity provider -- an authenticator app is not offered", nil)
		return
	}

	var req totpEnrolRequest
	if err := g.decodeJSONBody(w, r, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, classInvalidRequest, "invalid request body", nil)
		return
	}

	// Password-gated (recheckEnrolPassword): planting a factor the
	// account's owner never sees locks them out at their next login. The
	// password may be left out within FirstFactorPasswordWindow of the
	// sign-in that checked it, for the account's first factor only (#146).
	now := g.now()
	if _, ok := g.recheckEnrolPassword(w, r, user, req.Password, now); !ok {
		return
	}

	secret, err := gauntlet.GenerateTOTPSecret()
	if err != nil {
		g.logError("generating TOTP secret for " + user.Username + ": " + err.Error())
		writeProblem(w, http.StatusInternalServerError, classServerError, "unable to start enrolment", nil)
		return
	}
	encoded := gauntlet.EncodeTOTPSecret(secret)
	uri := gauntlet.TOTPEnrollmentURI(g.cfg.ProductName, user.Username, secret)
	// Encoded before the secret is stored: a URI too long for a QR code
	// (an absurd Config.ProductName) must leave no pending secret behind.
	qr, err := gauntlet.TOTPEnrollmentQR(uri)
	if err != nil {
		g.logError("encoding enrolment QR for " + user.Username + ": " + err.Error())
		writeProblem(w, http.StatusInternalServerError, classServerError, "unable to start enrolment", nil)
		return
	}
	if err := g.deps.Users.SetPendingTOTPSecretAt(user.ID, encoded, now); err != nil {
		status, class := http.StatusInternalServerError, classServerError
		if errors.Is(err, gauntlet.ErrTOTPAlreadyActive) || errors.Is(err, gauntlet.ErrEnrolmentHeld) {
			status, class = http.StatusConflict, classConflict
		}
		g.writeAuthError(w, r, err, status, class)
		return
	}

	writeJSON(w, http.StatusOK, totpEnrolResponse{
		URI:    uri,
		Secret: encoded,
		QR:     qr,
	})
}

type totpConfirmRequest struct {
	Code string `json:"code"`
}

type totpConfirmResponse struct {
	// Enabled is true when the app is live: confirmed on an account that
	// already had a second factor. False while PendingConfirmation is
	// true.
	Enabled bool `json:"enabled"`
	// RecoveryCodes is the only place the ten codes ever exist in clear
	// outside a person's own saved copy, sent when this app is the
	// account's first second factor. Nothing on this account can show
	// them again; losing this response before saving it means waiting
	// for the hold to expire and enrolling again.
	//
	// nil (JSON null) when AlreadyIssued is true: an account keeps one
	// set of recovery codes across all its factors.
	RecoveryCodes []string `json:"recoveryCodes"`
	// PendingConfirmation is true when the app and RecoveryCodes are on
	// hold (#58): neither is live until POST
	// /api/auth/recovery-codes/confirm, and both are deleted if that
	// does not come within gauntlet.HeldEnrolmentLifetime.
	PendingConfirmation bool `json:"pendingConfirmation,omitempty"`
	// AlreadyIssued is true when the app went live on an account that
	// already had a second factor, whose recovery codes stand.
	AlreadyIssued bool `json:"alreadyIssued,omitempty"`
}

// handleTOTPConfirm checks one code against the pending secret
// handleTOTPEnrol stored.
//
// On the account's first second factor (#58) the app and ten new
// recovery codes are saved together, in one write, on hold
// (gauntlet.Store.HoldFirstTOTP), and the codes are answered once:
// nothing goes live, no session is rotated and nothing is audited until
// the caller confirms the codes were saved (handleEnrolmentConfirm,
// which does all three).
//
// On an account that already has a second factor (a passkey) the app is
// confirmed live at once (ConfirmLaterTOTP), with no codes -- or, if
// that passkey has gone by the time of the write, held with codes as a
// first factor (#80) -- and confirming live ends every other
// session on the account: turning on a second factor is exactly the
// moment a stale or forgotten session elsewhere should not get to ride
// along unchallenged without ever having to prove it. Same shape as
// handleChangePassword -- RevokeAllForUser, then reissue this browser
// its own fresh session -- since SessionStore.RevokeAllForUser has no
// notion of "except the caller".
//
// A pending secret set more than gauntlet.TOTPPendingLifetime ago is
// refused 401 step-expired: scan a new code.
func (g *Gate) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	user := UserFromContext(r)
	if user == nil {
		writeUnauthorized(w, classSignInRequired, "sign in first")
		return
	}

	var req totpConfirmRequest
	if err := g.decodeJSONBody(w, r, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, classInvalidRequest, "invalid request body", nil)
		return
	}

	now := g.now()
	// Re-read rather than trust UserFromContext's copy -- see this
	// file's header comment. The pending secret being checked here only
	// exists because of a *previous* request (handleTOTPEnrol); this one
	// has to see that write.
	current, ok := g.deps.Users.Get(user.ID)
	if !ok {
		writeUnauthorized(w, classSignInRequired, "sign in first")
		return
	}

	// An app already held for its codes to be confirmed is not confirmed
	// again here, and neither is one beside a held passkey.
	if current.EnrolmentHeld(now) {
		g.writeAuthError(w, r, gauntlet.ErrEnrolmentHeld, http.StatusConflict, classConflict)
		return
	}
	// Same "nothing pending" test ConfirmTOTP makes, asked first: with no
	// secret to check against, VerifyTOTP would fail every code and the
	// caller would be told to check their clock instead of the 409.
	if current.TOTPSecret == "" || !current.TOTPConfirmedAt.IsZero() {
		g.writeAuthError(w, r, gauntlet.ErrNoPendingTOTP, http.StatusConflict, classConflict)
		return
	}
	if !current.TOTPPending(now) {
		writeUnauthorized(w, classStepExpired, "this authenticator app setup has expired -- start again and scan the new code")
		return
	}

	// Throttled on the per-account re-check bucket, reserve-then-release
	// as recheckPassword does: this route asks only for the session
	// cookie, so without it a stolen cookie could guess the six digits
	// without limit while the owner's enrolment is pending -- and a hit
	// plants a factor and hands over the recovery codes.
	//
	// Both refusals are recorded as every other in-session re-check's
	// are (recheckPassword, recheckSecondFactor): a run of wrong codes
	// here is the same guessing from a stolen cookie, and would otherwise
	// leave no audit line and no Warn for anyone to notice.
	if !g.deps.Limiter.ReserveRecheck(user.ID, now) {
		g.recheckRefused(r, user)
		writeProblem(w, http.StatusTooManyRequests, classRateLimited, "too many attempts, try again later", nil)
		return
	}
	matched, ok := gauntlet.VerifyTOTP(current.TOTPSecret, req.Code, now, current.TOTPLastCounter)
	if !ok {
		g.recheckFailed(r, user, gauntlet.SignInFactorRefused, gauntlet.SignInMethodCode)
		writeProblem(w, http.StatusBadRequest, classInvalidRequest, "that code didn't match -- check your authenticator app's clock and try again", nil)
		return
	}
	g.deps.Limiter.ReleaseRecheck(user.ID, now)

	// The first factor: held with its codes, in one write. The store
	// decides again under its lock; one that lost to a passkey going
	// live in between is confirmed live below instead.
	holdFirst := func() (done bool) {
		codes, err := g.deps.Users.HoldFirstTOTP(user.ID, current.TOTPSecret, matched, now)
		if err == nil {
			writeJSON(w, http.StatusOK, totpConfirmResponse{RecoveryCodes: codes, PendingConfirmation: true})
			return true
		}
		if !errors.Is(err, gauntlet.ErrSecondFactorExists) {
			g.writeTOTPConfirmError(w, r, err)
			return true
		}
		return false
	}
	triedFirst := !current.HasSecondFactor()
	if triedFirst && holdFirst() {
		return
	}

	// Beside a live passkey, whose codes stand. The store refuses under
	// its lock if every passkey has gone since (taking the codes with
	// them), leaving the secret pending, so the app never goes live
	// without codes (#80): it is held with its own instead, once. A
	// factor that went live again in between answers 409.
	err := g.deps.Users.ConfirmLaterTOTP(user.ID, current.TOTPSecret, now, matched)
	if errors.Is(err, gauntlet.ErrNoOtherSecondFactor) {
		if !triedFirst && holdFirst() {
			return
		}
		g.writeAuthError(w, r, gauntlet.ErrSecondFactorExists, http.StatusConflict, classConflict)
		return
	}
	if err != nil {
		g.writeTOTPConfirmError(w, r, err)
		return
	}

	// The factor is committed from here on, so every other session ends.
	from := g.rotatedFrom(r, user.ID, now)
	g.deps.Sessions.RevokeAllForUser(user.ID)
	g.issueSession(w, r, user.ID, from.Client.Method, from.PasswordProvenAt, now)

	g.audit(r, user.Username, "account.totp_enabled", user.Username, "authenticator app confirmed; existing recovery codes unchanged")

	writeJSON(w, http.StatusOK, totpConfirmResponse{Enabled: true, RecoveryCodes: nil, AlreadyIssued: true})
	g.notify(r.Context(), &AccountNotice{
		Kind: NoticeSecondFactorAdded, UserID: user.ID, Username: user.Username, Role: user.Role, At: now,
		SecondFactor: &SecondFactorDetail{Method: "totp"},
	})
}

// writeTOTPConfirmError answers a refused confirmation: 401 for an
// account deleted mid-request (#95), 409 when there is nothing pending
// any more or another enrolment is on hold, 500 otherwise.
func (g *Gate) writeTOTPConfirmError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, gauntlet.ErrUserNotFound) { // deleted since the handler read it (#95)
		writeUnauthorized(w, classSignInRequired, "sign in first")
		return
	}
	status, class := http.StatusInternalServerError, classServerError
	if errors.Is(err, gauntlet.ErrNoPendingTOTP) || errors.Is(err, gauntlet.ErrEnrolmentHeld) {
		status, class = http.StatusConflict, classConflict
	}
	g.writeAuthError(w, r, err, status, class)
}

type totpDeleteRequest struct {
	Password string `json:"password"`
}

type totpEnrolRequest struct {
	Password string `json:"password"`
}

// handleTOTPDelete turns off the signed-in caller's own authenticator-
// app factor, gated by their password -- the one self-service way to
// remove it; the admin route at the end of this file is the only other
// path, for when the password is what's lost instead. An account with
// no authenticator app is answered 404, and nothing else happens.
func (g *Gate) handleTOTPDelete(w http.ResponseWriter, r *http.Request) {
	user := UserFromContext(r)
	if user == nil {
		writeUnauthorized(w, classSignInRequired, "sign in first")
		return
	}

	if refuseWithoutLocalPassword(w, user) {
		return
	}
	var req totpDeleteRequest
	if err := g.decodeJSONBody(w, r, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, classInvalidRequest, "invalid request body", nil)
		return
	}

	now := g.now()
	// Password-gated and throttled by recheckPassword.
	if _, ok := g.recheckPassword(w, r, user, req.Password, "incorrect password", now); !ok {
		return
	}

	if err := g.deps.Users.ClearTOTP(user.ID); err != nil {
		// Nothing to remove is the 404 passkey delete answers, and comes
		// before every revoke, record and notice below: a second click on
		// "Disable" must not sign the owner out everywhere or tell them a
		// factor was removed when none was.
		if errors.Is(err, gauntlet.ErrNoTOTP) {
			writeProblem(w, http.StatusNotFound, classNotFound, "this account has no authenticator app", nil)
			return
		}
		if errors.Is(err, gauntlet.ErrUserNotFound) { // deleted since recheckPassword read it (#95, #100)
			writeUnauthorized(w, classSignInRequired, "sign in first")
			return
		}
		g.writeAuthError(w, r, err, http.StatusInternalServerError, classServerError)
		return
	}

	// An account may remove its only second factor. When doing so leaves
	// the account with none, every session on it -- this one included --
	// is revoked at once, so the very next request goes through
	// Protect's forced-enrolment door instead of riding an existing
	// cookie past a requirement the account no longer satisfies.
	// signedOut tells the caller that happened.
	signedOut := false
	if updated, ok := g.deps.Users.Get(user.ID); ok && !updated.HasSecondFactor() {
		g.deps.Sessions.RevokeAllForUser(user.ID)
		signedOut = true
	}

	g.audit(r, user.Username, "account.totp_disabled", user.Username, "removed by account owner")
	writeJSON(w, http.StatusOK, map[string]any{"disabled": true, "signedOut": signedOut})
	g.notify(r.Context(), &AccountNotice{
		Kind: NoticeSecondFactorRemoved, UserID: user.ID, Username: user.Username, Role: user.Role, At: now,
		SecondFactor: &SecondFactorDetail{Method: "totp"},
	})
}

// handleTOTPAdminClear lets an admin remove another user's authenticator-
// app factor from the Users group -- the path for a lost phone when the
// account owner still has their password.
//
// Never on the caller's own account: an admin locked out of their own
// factor has no console-based recovery tool in this module (docs/
// design.md §1.7 -- the recovery-key CLI stays mikroview's own), so
// self-clearing here would need its own separate justification this
// route was never meant to provide.
//
// The caller's own password is asked for again on the request (#72,
// ASVS 7.5.3): stripping a colleague's second factor is exactly what a
// stolen admin session would be used for.
//
// An account with no authenticator app is answered 200 with cleared
// false, and nothing is recorded or sent.
func (g *Gate) handleTOTPAdminClear(w http.ResponseWriter, r *http.Request) {
	var req adminStepUpRequest
	if err := g.decodeJSONBody(w, r, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, classInvalidRequest, "invalid request body", nil)
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeProblem(w, http.StatusBadRequest, classInvalidRequest, "user id is required", nil)
		return
	}
	if caller := UserFromContext(r); caller != nil && caller.ID == id {
		writeProblem(w, http.StatusConflict, classConflict, "an administrator cannot clear their own authenticator app here", nil)
		return
	}

	if !g.recheckAdminPassword(w, r, req.Password, g.now()) {
		return
	}

	target, ok := g.deps.Users.Get(id)
	if !ok {
		writeProblem(w, http.StatusNotFound, classNotFound, "no such user", nil)
		return
	}
	if err := g.deps.Users.ClearTOTP(id); err != nil {
		// The account is already in the state asked for, so this is a
		// success, but one that changed nothing: no record and no notice
		// of a removal that did not happen.
		if errors.Is(err, gauntlet.ErrNoTOTP) {
			writeJSON(w, http.StatusOK, map[string]any{"username": target.Username, "cleared": false})
			return
		}
		if errors.Is(err, gauntlet.ErrUserNotFound) { // deleted since the read above
			writeProblem(w, http.StatusNotFound, classNotFound, "this account was deleted before the request finished", nil)
			return
		}
		g.writeAuthError(w, r, err, http.StatusInternalServerError, classServerError)
		return
	}

	by := auditActor(r)
	g.audit(r, by, "user.totp_cleared", target.Username, "authenticator app removed by admin")
	writeJSON(w, http.StatusOK, map[string]any{"username": target.Username, "cleared": true})
	g.notify(r.Context(), &AccountNotice{
		Kind: NoticeSecondFactorRemoved, UserID: target.ID, Username: target.Username, Role: target.Role, At: g.now(), By: by,
		SecondFactor: &SecondFactorDetail{Method: "totp", All: true},
	})
}
