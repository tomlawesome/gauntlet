package gate

import (
	"net/http"
	"time"

	"github.com/tomlawesome/gauntlet"
)

// First-factor enrolment continues the sign-in (#146, ADR-0019): within
// FirstFactorPasswordWindow of the password being verified, the two
// routes that start an account's first second factor -- POST
// /api/auth/totp/enrol and POST /api/auth/passkeys/register/begin -- do
// not ask for it again. gauntlet.Session.PasswordProvenAt is the stamp.
// Nothing else gains a window: application step-up (ADR-0017), adding a
// factor beside a live one, the admin passkey door for an admin who
// holds an authenticator app, and every other password re-check still
// ask. An account with a first factor on hold does not skip either, and
// a hold that has expired but not yet been cleared counts as on hold.

// FirstFactorPasswordWindow is how long after the password was verified
// for a session's sign-in that session may start its account's first
// second factor without typing the password again (#146, ADR-0019). It
// is fixed, with no setting, as ADR-0017 keeps one rule for every
// application; five minutes matches the pending-login and passkey
// ceremony cookies.
const FirstFactorPasswordWindow = 5 * time.Minute

// passwordProvedAt is the PasswordProvenAt a sign-in judged at now
// carries: now when its credential was the password, checked by this
// request, and zero otherwise. The held sign-ins seal it in their
// tickets (confirm, prove, escape), so the session they complete later
// carries the time of the password step.
func passwordProvedAt(method gauntlet.SignInMethod, now time.Time) time.Time {
	if method != gauntlet.SignInMethodPassword {
		return time.Time{}
	}
	return now
}

// firstFactorPasswordFresh reports whether the first-factor enrolment
// skip applies at now for u, a fresh read of the account, signed in on
// sess: u holds no live second factor and nothing on hold (an expired
// hold not yet dropped counts as on hold, so this fails closed), and
// sess's PasswordProvenAt is set, not in the future, and less than
// FirstFactorPasswordWindow old.
func firstFactorPasswordFresh(u *gauntlet.User, sess gauntlet.Session, now time.Time) bool {
	if u.HasSecondFactor() || u.HeldEnrolment != nil {
		return false
	}
	at := sess.PasswordProvenAt
	return !at.IsZero() && !at.After(now) && now.Sub(at) < FirstFactorPasswordWindow
}

// cookieSession is the live session r's cookie names when it belongs to
// userID, read with Peek: Protect has already slid it for this request.
func (g *Gate) cookieSession(r *http.Request, userID string, now time.Time) (gauntlet.Session, bool) {
	cookie, err := r.Cookie(g.sessionCookieName())
	if err != nil {
		return gauntlet.Session{}, false
	}
	sess, ok := g.deps.Sessions.Peek(cookie.Value, now)
	if !ok || sess.UserID != userID {
		return gauntlet.Session{}, false
	}
	return sess, true
}

// recheckEnrolPassword is recheckPassword for the two first-factor
// enrolment routes. A password that is sent is always checked, and
// counted on the re-check budget, exactly as recheckPassword does. With
// none sent, the account is read again and the call goes on unasked
// when firstFactorPasswordFresh holds for the caller's session;
// otherwise it is refused 401 password-required, which checks nothing
// and so is not counted on the budget. It returns a fresh copy of the
// account on success and writes every refusal itself.
func (g *Gate) recheckEnrolPassword(w http.ResponseWriter, r *http.Request, user *gauntlet.User, password string, now time.Time) (*gauntlet.User, bool) {
	if password != "" {
		return g.recheckPassword(w, r, user, password, "incorrect password", now)
	}
	current, ok := g.deps.Users.Get(user.ID)
	if !ok {
		writeUnauthorized(w, classSignInRequired, "sign in first")
		return nil, false
	}
	if sess, live := g.cookieSession(r, user.ID, now); live && firstFactorPasswordFresh(current, sess, now) {
		return current, true
	}
	writeUnauthorized(w, classPasswordRequired, "enter your password to continue")
	return nil, false
}
