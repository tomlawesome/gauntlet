package gauntlet

import (
	"slices"
	"time"
)

// Role is an account's privilege tier.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
	// RoleViewer is the lowest tier: read access to everything an
	// operator sees, but nothing that changes the deployment. Stacks
	// below RoleUser, which stacks below RoleAdmin -- see Role.AtLeast.
	RoleViewer Role = "viewer"
)

// rank orders roles from lowest privilege to highest, backing
// Role.AtLeast. An unrecognized Role -- including the zero value -- ranks
// below RoleViewer, so it is refused everything AtLeast ever gates for a
// legitimate min. The only way one reaches a live User.Role is a
// document written outside this package -- a hand-edited accounts file.
// That account then fails closed, denied by every role gate, which is
// the right direction for a role nobody legitimately assigned.
func (r Role) rank() int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleUser:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// AtLeast reports whether r's tier is at or above min: admin ⊇ user ⊇
// viewer. Every access gate built on this package should compare roles
// through AtLeast rather than comparing Role values directly, so there
// is exactly one place "who outranks whom" is decided.
func (r Role) AtLeast(min Role) bool {
	return r.rank() >= min.rank()
}

// User is one local account. PasswordHash is never exposed outside this
// package's JSON persistence -- a caller must never serialize a User
// directly into an HTTP response; see Store.List, which blanks every
// credential field before returning copies.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"passwordHash"`
	Role         Role      `json:"role"`
	CreatedAt    time.Time `json:"createdAt"`
	LastLogin    time.Time `json:"lastLogin,omitzero"`
	// PasswordChangedAt is when the password itself last changed
	// (SetPassword, IssueResetCode). The login limiter reads it as the
	// moment guesses at the old password stop counting (lockoutRecorder),
	// and it is one of SessionCutoff's two inputs: documents written
	// before SessionsEndedAt existed record an SSO link here too.
	PasswordChangedAt time.Time `json:"passwordChangedAt,omitzero"`
	// SessionsEndedAt is when every session issued before it was ended,
	// whatever ended them: a new password, a reset code, an SSO link, a
	// role downgrade, or a run of second-factor failures (#28, #44). It
	// lets a session be invalidated by a change that happens in a
	// *different process* -- a CLI recovery tool has no access to a
	// running server's in-memory SessionStore -- since a session's
	// IssuedAt is compared against it through the persisted store (see
	// SessionCutoff). Gauntlet's own field: mikroview's documents lack
	// it, and read it as zero.
	SessionsEndedAt time.Time `json:"sessionsEndedAt,omitzero"`
	// OIDCIssuer/OIDCSubject identify this account's linked SSO identity,
	// if any -- both empty for a purely local-password account. Together
	// they're the immutable identity key FindOrCreateOIDCUser matches
	// on, deliberately never email or username. A local-password account
	// can also carry these (see LinkOIDCIdentity) once linked to an SSO
	// identity, in which case both login paths reach the same account.
	OIDCIssuer  string `json:"oidcIssuer,omitempty"`
	OIDCSubject string `json:"oidcSubject,omitempty"`
	// HasLocalPassword distinguishes a real, user-chosen password from
	// the random unmatchable hash FindOrCreateOIDCUser issues to an
	// SSO-provisioned account. The hashes themselves cannot be told
	// apart -- both are valid Argon2id strings -- so this has to be
	// recorded rather than inferred from the credential.
	HasLocalPassword bool `json:"hasLocalPassword"`
	// RoleChangedAt records the last time this account's role changed:
	// an admin transfer (on both sides of it), SetRole, or the role an
	// SSO sign-in took from the provider's groups. For the audit trail
	// and the UI only: authorization always reads Role, never this.
	RoleChangedAt time.Time `json:"roleChangedAt,omitzero"`
	// ResetCodeHash is the Argon2id hash of the one-time code an admin
	// issued for this account -- the same hash function and parameters a
	// password gets, because for as long as it is live this *is* the
	// account's password. Empty whenever no reset is outstanding, and
	// cleared wherever the reset ends: Authenticate spends it (single
	// use), SetPassword replaces it with a real password, and
	// LinkOIDCIdentity voids it for a non-admin going SSO-only, since
	// there is no local password left to reset. IssueResetCode
	// (resetcode.go) issues one; Authenticate redeems a live one (§1.3).
	ResetCodeHash string `json:"resetCodeHash,omitempty"`
	// ResetCodeExpiresAt ends an unspent code, 24 hours after it was
	// issued. Checked against, never the only check -- see
	// User.resetCodeLive.
	ResetCodeExpiresAt time.Time `json:"resetCodeExpiresAt,omitzero"`
	// ResetCodeSpentHash keeps ResetCodeHash once a sign-in has spent
	// the code, until the forced change it led to is made. The code was
	// a password someone else saw -- the admin who issued it, and
	// whatever carried it to the account's owner -- and the forced
	// change exists to retire it, so Store.PasswordMatches refuses it as
	// the new password. Set by Authenticate in the write that spends the
	// code; cleared by SetPassword, by a new IssueResetCode, and
	// wherever ResetCodeHash is voided. Never a way in: nothing signs in
	// against it.
	ResetCodeSpentHash string `json:"resetCodeSpentHash,omitempty"`
	// MustChangePassword is set by an admin reset, and by a LoginLimiter
	// once a run of second-factor failures shows someone else knows the
	// password (SecondFactorFailed, #44). It is cleared only where a new
	// password ends it: SetPassword (a real password is chosen), or
	// LinkOIDCIdentity voiding it for a non-admin going SSO-only, where
	// there is no local password left to force a change on. Recorded on
	// the account rather than on the session: the flag has to survive the
	// login that redeems the code, and outlive a restart (sessions do
	// not).
	MustChangePassword bool `json:"mustChangePassword,omitempty"`
	// BreachCheckPending marks an account whose password was accepted
	// while the live breach check (Options.BreachCheck) could not
	// answer (#43). The next sign-in with the password checks it again
	// (Authenticate): a hit sets MustChangePassword, a clean answer
	// clears this. A new password (SetPassword) sets or clears it by its
	// own check; a reset code and an SSO link that removes the local
	// password clear it. Gauntlet's own field: older documents lack it
	// and read it as false, since no build that wrote them deferred a
	// check.
	BreachCheckPending bool `json:"breachCheckPending,omitempty"`
	// LoginLockedUntil is when a login lockout on this account ends, zero
	// when none is in force. Written by a LoginLimiter only as a lockout
	// begins or clears, never per failed attempt (see ReserveAccount), so
	// a lockout survives a restart without every wrong guess becoming a
	// disk write. A new password (SetPassword, IssueResetCode) clears it
	// in the same write; LinkOIDCIdentity, which ends sessions but leaves
	// the admin's password working, does not.
	LoginLockedUntil time.Time `json:"loginLockedUntil,omitzero"`
	// LoginLockoutCount is how many login lockouts this account has had
	// since its last completed sign-in (#44): each lasts three times as
	// long as the one before (ReserveAccount). Written in the same write
	// that starts a lockout, never per attempt. A completed sign-in
	// (LoginLimiter.SignedIn), a new password (SetPassword,
	// IssueResetCode) and UnlockLogin set it back to zero; a lockout
	// running out does not. Gauntlet's own field: older documents lack
	// it and read it as zero.
	LoginLockoutCount int `json:"loginLockoutCount,omitempty"`
	// LoginDisabledAt is when this account's local sign-in was disabled
	// after MaxConsecutiveLoginFailures failures in a row (#44), zero
	// while it is not. A disabled account is refused at the password step
	// exactly as a locked one is: no sign-in can complete while it is in
	// force, and a new password does not lift it. UnlockLogin does, and
	// so does the clock: it lifts itself LoginDisableDuration after this
	// time (#70), and the next attempt then restarts the count of
	// failures. The field keeps the old time until then, so read it with
	// LoginDisabled, not as non-zero. It disables the local password
	// sign-in, not the account's sessions, its SSO identity or its second
	// factors.
	LoginDisabledAt time.Time `json:"loginDisabledAt,omitzero"`
	// KnownBrowsers are the browsers that have completed a sign-in on
	// this account and keep a small allowance of their own while it is
	// locked out (#44; knownbrowser.go): at most MaxKnownBrowsers, each
	// for KnownBrowserLifetime after its latest sign-in. Each holds the
	// SHA-256 of the token its browser carries, never the token.
	// RememberBrowser adds and renews them; sign out everywhere
	// (ClearKnownBrowsers) and IssueResetCode clear them. Gauntlet's own
	// field: older documents lack it and read it as none remembered.
	KnownBrowsers []KnownBrowser `json:"knownBrowsers,omitempty"`
	// SeenCountries are the countries this account's completed sign-ins
	// came from (#55; unusual.go): at most MaxSeenCountries, each for
	// SeenCountryLifetime after its latest sign-in. LastPlace is where
	// its latest located sign-in came from, for impossible travel.
	// RememberSignIn keeps both; they are cleared wherever KnownBrowsers
	// are. Never shown by any route. Gauntlet's own fields: older
	// documents lack them and read them as nothing remembered.
	SeenCountries []SeenCountry `json:"seenCountries,omitempty"`
	LastPlace     *LastPlace    `json:"lastPlace,omitempty"`
	// SignInAllowedUntil is the end of an administrator's allowance of this
	// account's next sign-in (#81): until then a sign-in the unusual-sign-in
	// policy would hold or refuse completes instead, and is remembered as
	// any completed sign-in is. Set by AllowNextSignIn (SignInAllowanceLifetime
	// from issue, replacing any earlier window); cleared by RememberSignIn in
	// the write that remembers the next completed sign-in -- whatever browser
	// it came from, and whether or not the policy would have stopped it --
	// and wherever known browsers are cleared (ClearKnownBrowsers,
	// IssueResetCode). Read with SignInAllowanceLive, never as non-zero. Never shown
	// by any route. Gauntlet's own field: older documents lack it and read it
	// as none.
	SignInAllowedUntil time.Time `json:"signInAllowedUntil,omitzero"`
	// HeldSignIn is the latest sign-in gate's unusual-sign-in policy held
	// for this account (#107): every credential right, no session issued.
	// Set by HoldSignIn, replacing any earlier value, unless the account
	// completed a sign-in at or after the hold's time (the newest
	// KnownBrowsers IssuedAt), which has already answered it (#145);
	// cleared wherever SignInAllowedUntil is, and by AllowNextSignIn. It
	// has no expiry.
	// Shown only by the admin account list. Gauntlet's own field: older
	// documents lack it and read it as nil.
	HeldSignIn *HeldSignIn `json:"heldSignIn,omitempty"`
	// TOTPSecret is the shared secret behind the authenticator-app second
	// factor, stored in the clear -- unlike a password or a recovery
	// code, it has to be reversible: verifying a 30-second code means
	// recomputing HMAC-SHA1 over it, not comparing a hash. RFC 6238 code
	// verification is in totp.go.
	//
	// A non-empty secret alone is not an active factor: see
	// TOTPConfirmedAt and HasActiveTOTP.
	TOTPSecret string `json:"totpSecret,omitempty"`
	// TOTPConfirmedAt is when the account owner proved they could produce
	// a valid code from TOTPSecret, which is what activates the factor.
	// Zero means a secret exists but was never confirmed, and
	// HasActiveTOTP is false until this is set.
	TOTPConfirmedAt time.Time `json:"totpConfirmedAt,omitzero"`
	// TOTPLastCounter is the RFC 6238 30-second time-step counter of the
	// most recently accepted code, so that code (or an earlier one still
	// inside the verification window) cannot be replayed.
	TOTPLastCounter uint64 `json:"totpLastCounter,omitzero"`
	// TOTPPendingSince is when the pending (scanned, not yet confirmed)
	// TOTPSecret was set: it stops being confirmable TOTPPendingLifetime
	// later (#58; see TOTPPending). Zero once the secret is confirmed or
	// cleared. A pending secret from a document written before this
	// field existed reads it as zero, and so as expired: enrolling again
	// is all it costs. Gauntlet's own field.
	TOTPPendingSince time.Time `json:"totpPendingSince,omitzero"`
	// RecoveryCodes are the single-use fallback codes for signing in
	// without the authenticator app -- hashed with HashPassword, the same
	// Argon2id treatment a password gets, never stored in clear.
	// Generation and redemption are in recoverycodes.go.
	RecoveryCodes []RecoveryCode `json:"recoveryCodes,omitempty"`
	// Passkeys are this account's registered WebAuthn credentials -- zero
	// or more, unlike TOTPSecret's single shared secret. The ceremony
	// is in the gauntlet/passkey package (G8); this package only stores
	// what it produces.
	Passkeys []Passkey `json:"passkeys,omitempty"`
	// HeldEnrolment is the account's first second factor and its
	// recovery codes, saved together but not live until the account's
	// owner confirms they have saved the codes (#58; enrolhold.go). Nil
	// when nothing is on hold. Nothing that reads Passkeys,
	// RecoveryCodes or the TOTP fields sees what is held here, so a held
	// factor signs nobody in and HasSecondFactor stays false until
	// Store.ConfirmHeldEnrolment moves it across. Gauntlet's own field.
	HeldEnrolment *HeldEnrolment `json:"heldEnrolment,omitempty"`

	// totpSecretBlanked is set only on a copy blankCredentials has
	// blanked, and only when it blanked a TOTPSecret that was there, so
	// HasActiveTOTP on that copy gives the answer it would have given
	// before the blanking. Unexported, so it never reaches JSON; it says
	// that a secret exists, never what it is.
	totpSecretBlanked bool
	// blankedPasskeyCount is the same for Passkeys, but a count rather
	// than a flag: how many passkeys blankCredentials has stripped from
	// this copy, accumulated across repeated blanking so it is never
	// lost. It is what PasskeyCount and HasSecondFactor read once
	// Passkeys itself has been blanked to nil. Unexported, so it never
	// reaches JSON: it says how many credentials existed, never what
	// they were.
	blankedPasskeyCount int
}

// blankCredentials clears every credential and credential verifier on
// u, which must be a copy on its way out of the Store, never the stored
// account. Every Store method that hands an account back for a caller to
// list, log or audit (List, IssueResetCode, DeleteUser, TransferAdmin)
// goes through here, so a new credential field only has to be added
// once to stay out of all of them.
func (u *User) blankCredentials() {
	// The password hash and the reset-code hash are both verifiers for
	// the account's password -- for as long as a reset is live, the
	// code *is* the password.
	u.PasswordHash = ""
	u.ResetCodeHash = ""
	u.ResetCodeSpentHash = ""
	// TOTPSecret is worse than a verifier hash if it leaked -- it's the
	// actual shared secret, good for minting valid codes indefinitely,
	// not just checking one. RecoveryCodes are hashes only, same
	// category as ResetCodeHash. HasActiveTOTP still answers truly on
	// the copy (see totpSecretBlanked), so a caller showing who has an
	// authenticator app needs no extra Get.
	u.totpSecretBlanked = u.totpSecretBlanked || u.TOTPSecret != ""
	u.TOTPSecret = ""
	u.RecoveryCodes = nil
	// Passkeys carries each credential's PublicKey -- not a secret the
	// way a private key would be, but still credential material nothing
	// outside the Store has business serializing. Blanked wholesale
	// rather than per-field: a caller that needs a count reads
	// PasskeyCount instead of len(this copy's Passkeys), which always
	// reads zero once blanked. HasSecondFactor and PasskeyCount both
	// still answer truly on the copy (see blankedPasskeyCount).
	u.blankedPasskeyCount += len(u.Passkeys)
	u.Passkeys = nil
	// A held enrolment carries a passkey's public key or the pending
	// TOTP enrolment's code hashes: the same material as the fields
	// above, not yet live.
	u.HeldEnrolment = nil
	// A known browser's hash is a verifier for the token that browser
	// carries, so it goes too; when each was remembered stays, which is
	// what an account list would show. A new slice, never the stored
	// one's backing array: List's copies share it with the account
	// itself until here.
	if u.KnownBrowsers != nil {
		blanked := make([]KnownBrowser, len(u.KnownBrowsers))
		for i, b := range u.KnownBrowsers {
			blanked[i] = KnownBrowser{IssuedAt: b.IssuedAt}
		}
		u.KnownBrowsers = blanked
	}
}

// clone deep-copies the account, including the slices a plain struct
// copy would share -- what Store.mutate changes and may throw away.
func (u *User) clone() *User {
	cp := *u
	cp.RecoveryCodes = slices.Clone(u.RecoveryCodes)
	cp.KnownBrowsers = slices.Clone(u.KnownBrowsers)
	cp.SeenCountries = slices.Clone(u.SeenCountries)
	if u.LastPlace != nil {
		place := *u.LastPlace
		cp.LastPlace = &place
	}
	if u.HeldSignIn != nil {
		held := *u.HeldSignIn
		cp.HeldSignIn = &held
	}
	if u.Passkeys != nil {
		cp.Passkeys = make([]Passkey, len(u.Passkeys))
		for i := range u.Passkeys {
			cp.Passkeys[i] = u.Passkeys[i].clone()
		}
	}
	if u.HeldEnrolment != nil {
		cp.HeldEnrolment = u.HeldEnrolment.clone()
	}
	return &cp
}

// SessionCutoff is the moment before which every session for this
// account is dead: the later of SessionsEndedAt and PasswordChangedAt,
// zero when neither is set. A session issued before it must be refused.
//
// PasswordChangedAt is still an input because documents written before
// SessionsEndedAt existed -- by gauntlet v0.2.0 and by mikroview, whose
// SSO link records itself there -- carry the only record of when their
// sessions ended in it.
func (u *User) SessionCutoff() time.Time {
	if u.SessionsEndedAt.After(u.PasswordChangedAt) {
		return u.SessionsEndedAt
	}
	return u.PasswordChangedAt
}

// LoginDisabled reports whether the account's local sign-in is disabled
// at now (#70): LoginDisabledAt is set and LoginDisableDuration has not
// yet passed since. A disable that has run out reads as not disabled,
// though the field still carries its time until the next attempt clears
// it.
func (u *User) LoginDisabled(now time.Time) bool { return loginDisabledAt(u.LoginDisabledAt, now) }

// SignInAllowanceLive reports whether an administrator's one-off allowance
// of this account's next sign-in (#81, SignInAllowedUntil) is still open at
// now. It does not say whether the user may sign in in general.
func (u *User) SignInAllowanceLive(now time.Time) bool {
	return !u.SignInAllowedUntil.IsZero() && now.Before(u.SignInAllowedUntil)
}

// LocalPassword reports whether this account has a real, user-chosen
// password that may be reset.
func (u *User) LocalPassword() bool { return u.HasLocalPassword }

// HasActiveTOTP reports whether u's authenticator-app factor is
// confirmed and therefore active. A secret alone is not enough: a
// generated-but-never-confirmed secret (TOTPSecret set, TOTPConfirmedAt
// zero) is mid-setup, not something that should ever gate a sign-in --
// see TOTPConfirmedAt's doc comment.
//
// It answers the same on a Store.List copy, whose TOTPSecret is blanked,
// as on the account itself -- see totpSecretBlanked.
func (u *User) HasActiveTOTP() bool {
	hasSecret := u.TOTPSecret != "" || u.totpSecretBlanked
	return hasSecret && !u.TOTPConfirmedAt.IsZero()
}

// HasSecondFactor reports whether u has any active second factor at
// all -- authenticator app or at least one passkey.
//
// Every passkey counts here regardless of whether it's stale: staleness
// only affects whether a passkey can complete a *login*, not whether the
// account is considered to have a second factor at all. A factor on
// hold (HeldEnrolment) does not count: it is not live until confirmed.
func (u *User) HasSecondFactor() bool {
	return u.HasActiveTOTP() || u.PasskeyCount() > 0
}

// PasskeyCount reports how many passkeys u holds. It answers truly on a
// Store.List() copy, whose Passkeys field List blanks the same way it
// blanks TOTPSecret (see blankCredentials): len(u.Passkeys) on such a
// copy always reads zero, but this adds back blankedPasskeyCount, so a
// caller already holding a List entry -- an admin-facing accounts list,
// say -- gets the real count without a separate Store.PasskeyCount call
// per account.
func (u *User) PasskeyCount() int {
	return len(u.Passkeys) + u.blankedPasskeyCount
}
