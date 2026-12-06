// Started from mikroview's internal/auth/store.go, with names kept
// (docs/adr/0001-shared-auth-module.md decision 3), and since changed
// well beyond it: writes are replayed on a save conflict (mutate.go),
// the document carries a version (docversion.go), the first admin needs
// a setup code (setupcode.go), and login lockouts are kept on the
// account (lockout.go), among others -- each documented where it lives.
// Two differences in shape, both from docs/design.md §1.3:
//
//   - Options carries the *slog.Logger instead of a package-level
//     persistLog, because a module cannot call an application's own
//     logging constructor. nil means discard.
//   - OpenStore(b, opts) replaces mikroview's Open(path)/OpenWithBackend(b):
//     the application picks the backend (persist.Backend is the seam;
//     see persist/persist.go), so there is only the one entry point.

package gauntlet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tomlawesome/gauntlet/persist"
)

// minPasswordLength is enforced at every path that sets a user-chosen
// password (createAccount, SetPassword) -- self-registration, admin-
// created accounts, and any CLI recovery tooling an application builds
// all funnel through one of those two, so there's exactly one place
// this needs to live.
//
// 8 conforms to NIST SP 800-63B-4 §3.1.1.2, which allows 8 characters
// only for "a password used as part of multi-factor authentication"
// and requires 15 when the password is the only factor: gate's
// second-factor door (gate/protect.go) makes a second factor mandatory
// for every local-password account (#49), so the password is never the
// only factor, and 8 conforms unconditionally.
const minPasswordLength = 8

// passwordTooShort reports whether password is under minPasswordLength
// characters. Characters, not bytes: NIST SP 800-63B-4 counts each
// Unicode code point as one, and ErrPasswordTooShort says
// "characters", so eight letters of a non-Latin script -- two or three
// bytes each in UTF-8 -- count as eight, not as up to twenty-four.
func passwordTooShort(password string) bool {
	return utf8.RuneCountInString(password) < minPasswordLength
}

var (
	// ErrNotPersisted is returned by Register/CreateUser when no backend
	// is configured -- refusing rather than silently creating a user
	// that would vanish on restart.
	ErrNotPersisted = errors.New("gauntlet: no backend is configured, refusing to create a user that would not survive a restart")
	// ErrUsernameTaken is returned by Register/CreateUser for an
	// already-registered username (case-insensitive).
	ErrUsernameTaken = errors.New("gauntlet: username already exists")
	// ErrRegistrationClosed is returned by Register once at least one
	// user already exists -- self-registration is a one-time, first-
	// account-only path (see Store.Count()); every user after that is
	// created by an existing admin via CreateUser.
	ErrRegistrationClosed = errors.New("gauntlet: registration is closed, an account already exists")
	// ErrInvalidCredentials is returned by Authenticate for either an
	// unknown username or a wrong password -- deliberately not
	// distinguished, so a caller can't be tricked into leaking which
	// usernames exist via the error alone (VerifyPassword's constant-
	// time dummy-hash comparison handles the timing side of the same
	// concern).
	ErrInvalidCredentials = errors.New("gauntlet: invalid username or password")
	// ErrUserNotFound is returned by SetPassword/Get for an unknown user
	// ID/username.
	ErrUserNotFound = errors.New("gauntlet: no such user")
	// ErrSingleAdmin is no longer returned: since #67 a deployment may
	// hold several admins and CreateUser accepts RoleAdmin. It stays
	// exported so an application that names it in an errors.Is switch
	// keeps compiling (ADR-0002); what it used to guard is ErrLastAdmin.
	ErrSingleAdmin = errors.New("gauntlet: this deployment has a single admin account -- transfer the role instead of creating another admin")
	// ErrInvalidRole is returned by CreateUser and SetRole for any role
	// other than RoleAdmin, RoleUser or RoleViewer.
	ErrInvalidRole = errors.New(`gauntlet: role must be "admin", "user" or "viewer"`)
	// ErrLastAdmin is returned by SetRole when the change would leave
	// the deployment with no admin, and, through ErrCannotDeleteAdmin,
	// by DeleteUser for the same reason (#67). Add or promote another
	// admin first. Without one nothing could add accounts, manage
	// tokens or reach an admin-gated screen again.
	ErrLastAdmin = errors.New("gauntlet: this is the last admin account -- make another account an admin first")
	// ErrCannotDeleteAdmin is returned by DeleteUser for the last admin
	// account. It is the name callers already compare against with ==,
	// so DeleteUser returns this very value; errors.Is(err,
	// ErrLastAdmin) is also true of it.
	ErrCannotDeleteAdmin error = lastAdminDeleteError{}
	// ErrLastLocalAdmin is returned by SetRole and DeleteUser when the
	// change would leave no admin that can sign in with a local
	// password (ADR-0010; owner decision on #79). Every other admin
	// signs in only through the identity provider, so losing this one
	// would leave the deployment locked out the day the provider is
	// down or misconfigured. Give another admin a local password first
	// -- an SSO-only admin may set one (POST /api/auth/password).
	ErrLastLocalAdmin = errors.New("gauntlet: this is the last admin that can sign in without the identity provider -- give another admin a local password first")
	// ErrRoleUnchanged is returned by SetRole when the account already
	// holds the role asked for, so nothing was written.
	ErrRoleUnchanged = errors.New("gauntlet: that account already has that role")
	// ErrTransferToSelf is returned by TransferAdmin when the target is
	// already the admin.
	ErrTransferToSelf = errors.New("gauntlet: that account is already the admin")
	// ErrSeveralAdmins is returned by TransferAdmin when more than one
	// account holds the role: "the admin" to hand over from is no longer
	// one account, so the caller names each change with SetRole (#67).
	ErrSeveralAdmins = errors.New("gauntlet: this deployment has several admins -- change each account's role instead of transferring")
	// ErrNoAdmin is returned by TransferAdmin when no account holds the
	// role -- nothing to transfer.
	ErrNoAdmin = errors.New("gauntlet: this deployment has no admin account")
	// ErrPlaintextAtRest is returned by OpenStore for a backend that
	// stores the accounts document in the clear -- one that does not
	// implement persist.AtRest, or answers false -- unless
	// Options.AllowPlaintextAtRest says the application accepts that
	// (#50). The document holds every account's TOTP secret, which
	// cannot be hashed (totp.go), so a dump or backup of such a
	// backend carries them all; wrapping the backend in persist.Encrypt
	// is the fix, and the default is to refuse rather than warn because
	// a warning is read once and a backup is copied for years.
	ErrPlaintextAtRest = errors.New("gauntlet: the accounts backend stores the document in the clear, TOTP secrets included -- wrap it in persist.Encrypt, or set Options.AllowPlaintextAtRest to accept that")

	// errNoAdmin is the decode error for an accounts document that holds
	// accounts but none of them is the admin. See checkAdmins.
	errNoAdmin = errors.New("accounts document holds accounts but no admin")
	// errDuplicateUsername is the decode error for an accounts document
	// in which two accounts have the same username, ignoring case. See
	// checkUsernames.
	errDuplicateUsername = errors.New("more than one account has the same username, ignoring case; usernames must be unique")
	// ErrOIDCAlreadyLinked is returned by LinkOIDCIdentity when the
	// account is already connected to a different (issuer, subject).
	ErrOIDCAlreadyLinked = errors.New("gauntlet: account is already connected to an SSO identity")
	// ErrOIDCIdentityTaken is returned by LinkOIDCIdentity when the
	// (issuer, subject) pair is already linked to a *different* user --
	// an OIDC identity can back at most one local account.
	ErrOIDCIdentityTaken = errors.New("gauntlet: this SSO identity is already linked to a different account")
	// ErrPasswordTooShort is returned by createAccount/SetPassword for a
	// password under minPasswordLength. Deliberately not checked inside
	// HashPassword itself: that function also hashes two non-user-chosen
	// values (dummyHash's fixed timing-comparison string, and
	// FindOrCreateOIDCUser's random unmatchable-hash input for SSO-only
	// accounts), neither of which should be subject to a password policy
	// at all.
	ErrPasswordTooShort = fmt.Errorf("gauntlet: password must be at least %d characters", minPasswordLength)
)

// oidcKey is (issuer, subject) as a map key -- a struct rather than a
// delimited string concatenation, so there's no theoretical risk of one
// issuer/subject pair's serialized form colliding with a different
// pair's.
type oidcKey struct {
	issuer  string
	subject string
}

// storeFile is the on-disk shape: an object wrapping the user list,
// with the format version (accountsDocumentVersion) alongside it since
// #29. A v0.1.0 document has no version; it reads as 0, loads as
// version 1, and is written with the version on its next save.
type storeFile struct {
	Version int `json:"version"`
	// Seq is the save counter #59 added (version 6): it goes up by one
	// on every save, inside persist.Encrypt's seal like the rest of the
	// document, so a running store can tell an older, valid copy of the
	// file restored over it from a change it should adopt -- see
	// errStaleDocument. An older document has no field and reads as
	// zero.
	Seq   int64   `json:"seq"`
	Users []*User `json:"users"`
}

// parseAccounts parses a stored accounts document, refusing one newer
// than this build reads (see checkDocumentVersion) before parsing the
// rest of it.
func parseAccounts(data []byte) (storeFile, error) {
	version, err := documentVersion(data)
	if err != nil {
		return storeFile{}, err
	}
	if err := checkDocumentVersion("accounts", version, accountsDocumentVersion); err != nil {
		return storeFile{}, err
	}
	// Deliberately returned unmarshalled below rather than checked here:
	// the caller (decodeAccounts) knows the watermark to check Seq
	// against, which this function -- shared with OpenStore's very
	// first load, which has none yet -- does not.
	var file storeFile
	if err := json.Unmarshal(data, &file); err != nil {
		return storeFile{}, err
	}
	return file, nil
}

// lastAdminDeleteError is the type of ErrCannotDeleteAdmin: a comparable
// value, so an application's `err == ErrCannotDeleteAdmin` keeps
// working, that also answers errors.Is(err, ErrLastAdmin) (#67).
type lastAdminDeleteError struct{}

func (lastAdminDeleteError) Error() string {
	return "gauntlet: the last admin account cannot be deleted -- make another account an admin first"
}

func (lastAdminDeleteError) Is(target error) bool { return target == ErrLastAdmin }

// checkAdmins refuses a document that holds accounts but none of them
// admin; any number of admins from one up is fine (#67). An empty
// document (no users at all) is fine -- that's a deployment before
// Register. But once accounts exist, losing the last admin is a one-way
// door: Register is closed as soon as Count()>0, and CreateUser, SetRole
// and TransferAdmin all need a current admin to act for, so nothing in
// this package could ever create a new one. Loading such a document anyway would mean
// a server that answers 403 on every admin route forever, with a backup
// the only way back -- refusing it at startup says so up front instead.
//
// A `null` entry (see indexUsers) is not an account and is not counted
// as one in the message, but a document made only of them is still
// refused: something wrote a non-empty list there, and reading it as a
// fresh install would reopen registration on the strength of it.
func (f storeFile) checkAdmins() error {
	admins, accounts := 0, 0
	for _, u := range f.Users {
		if u == nil {
			continue
		}
		accounts++
		if u.Role == RoleAdmin {
			admins++
		}
	}
	if admins == 0 && len(f.Users) > 0 {
		if nulls := len(f.Users) - accounts; nulls > 0 {
			return fmt.Errorf("%w (found %d accounts and %d null entries)", errNoAdmin, accounts, nulls)
		}
		return fmt.Errorf("%w (found %d)", errNoAdmin, accounts)
	}
	return nil
}

// checkUsernames refuses a document in which two usernames differ only
// in case. Sign-in looks a username up case-insensitively and
// createAccount refuses such a pair, so only a hand edit or a foreign
// writer makes one -- and loading it would leave one of the two unable
// ever to sign in, with nothing saying why.
func (f storeFile) checkUsernames() error {
	seen := make(map[string]bool, len(f.Users))
	clashes := 0
	for _, u := range f.Users {
		if u == nil {
			continue
		}
		key := usernameKey(u.Username)
		if seen[key] {
			clashes++
		}
		seen[key] = true
	}
	if clashes > 0 {
		return fmt.Errorf("%w (found %d)", errDuplicateUsername, clashes)
	}
	return nil
}

// Options configures OpenStore.
type Options struct {
	// Log receives errors: a bookkeeping change (a LastLogin bump) that
	// could not be saved and exists only in memory -- see
	// mutateBestEffortLocked -- and a document another process wrote
	// that this store refuses to apply -- see reloadIfStale. nil
	// discards both.
	Log *slog.Logger
	// OnSetupCode receives the one-time setup code that creates the
	// first admin (CheckSetupCode), in its display form, whenever a
	// persisted store finds itself with no accounts: once at OpenStore,
	// and again if a reload applies a document with none. When nil the
	// code goes to Log instead, as one Warn line. Set it to print the
	// code the application's own way -- as a link to the first-run
	// screen, say -- or to one that does nothing in a CLI that opens the
	// store for one command and should not announce a code of its own
	// (SetupCodeFunc adapts a plain function). Called outside the
	// store's lock, but before OpenStore returns, so it must not depend
	// on the returned *Store.
	OnSetupCode SetupCodeHandler
	// AllowPlaintextAtRest accepts a backend that stores the accounts
	// document in the clear (see ErrPlaintextAtRest): the application
	// takes on that the TOTP secrets and passkey public keys are only as
	// protected as that backend's own access controls and backups are.
	// Not a key, not a migration switch: persist.Encrypt and its
	// MigratePlaintext option are the way to stop needing this. Memory
	// and the encrypting backends need no permission, and a nil backend
	// stores nothing.
	AllowPlaintextAtRest bool
	// OnUnlockCode receives the one-time unlock code (CheckUnlockCode)
	// that lifts a disabled sign-in on the admin's account when no other
	// admin can (#44), with the admin's username, whenever a persisted
	// store opens to find it so. When nil the code goes to Log instead,
	// as one Warn line. A CLI that opens the store for one command
	// passes one that does nothing, as for OnSetupCode: a code its own
	// process makes is no use to the running server. Called outside the
	// store's lock, before OpenStore returns.
	OnUnlockCode UnlockCodeHandler
	// PasswordBlocklist is the common-password list every new local
	// password is checked against (#43): Register, CreateUser and
	// SetPassword refuse a password on it, as typed or in lower case,
	// with ErrPasswordBlocked. nil means blocklist.Embedded(), the list
	// compiled into this release; pass a *blocklist.Refresher to use the
	// newest published list instead. There is no way to turn the check
	// off. Until the first signed list ships, Embedded is empty and
	// blocks nothing (ADR-0007).
	PasswordBlocklist PasswordList
	// ProductName is the application's name, which no password may be
	// (ASVS 5.0 V6.2.11), any more than the account's own username may:
	// a password that is either, give or take case, punctuation and
	// digits around it (PasswordMatchesContext), is refused with
	// ErrPasswordContext. Empty checks the username alone. gate refuses
	// its own Config.ProductName on its routes whatever this holds; set
	// it to the same name so a CLI that calls SetPassword refuses it as
	// well. A string rather than a list of words, so Options stays
	// comparable (ADR-0002).
	ProductName string
	// BreachCheck, when set, asks it -- in practice a
	// *blocklist.PwnedChecker, HIBP's k-anonymity range API -- about
	// every new local password that passed the local checks, and refuses
	// one found in a breach with ErrPasswordBlocked. nil means no live
	// check: gauntlet makes no outbound call the application did not ask
	// for. Each check is bounded by BreachCheckTimeout.
	//
	// When it cannot answer -- HIBP unreachable, slow, or answering
	// nonsense -- the password is accepted, since the common-password
	// list still applied, the miss is logged, and the account is marked
	// (User.BreachCheckPending). The next sign-in with that password
	// checks it again: a hit then sets MustChangePassword and ends the
	// account's other sessions, a clean answer clears the mark, and no
	// answer leaves it for the sign-in after (owner, 2026-10-02, on #43).
	// SSO accounts have no local password and are never checked.
	BreachCheck BreachChecker
}

// Store persists user accounts through a persist.Backend -- an
// application's file, database table, or persist.Memory for tests.
// Persistence is not optional: a nil backend leaves Store usable (so an
// application still boots fine with auth unconfigured) but
// Register/CreateUser refuse to add a user in that state -- see
// ErrNotPersisted.
type Store struct {
	mu      sync.RWMutex
	backend persist.Backend
	log     *slog.Logger
	// storeState is the accounts document as this process holds it,
	// guarded by mu. Embedded so the fields read as s.byID; a write
	// changes a copy and swaps it in whole -- see mutate.
	storeState
	// version is the backend's token for the document as of the last
	// load, so a running server can pick up a change made by a separate
	// process -- namely a CLI recovery tool, which opens its own
	// independent Store against the same backend. Without this, a
	// password reset would silently have no effect on an already-running
	// server until it restarts, defeating the point of a recovery tool
	// that shouldn't require one.
	//
	// It is also what makes a write conditional: see mutate.
	version int64

	// reloadInFlight is non-nil while one caller is checking the backend
	// for staleness, and is closed when that check finishes. It is
	// deliberately not guarded by mu: a caller waiting on it must not
	// hold a lock the reload itself needs to take. See reloadIfStale.
	reloadMu       sync.Mutex
	reloadInFlight chan struct{}

	// refusedVersion is the last document version reloadIfStale refused
	// to apply (see checkAdmins and checkDocumentVersion), so a refused document is logged once
	// rather than on every request until someone fixes it, and so
	// registrationOpenGuard can keep registration closed while it holds.
	// Only reloadIfStale writes it, and only one of those runs at a time,
	// but registrationOpenGuard now reads it too, so both sides go
	// through mu like byID/byName/version above.
	refusedVersion    int64
	hasRefusedVersion bool

	// removalLogged is set once a write has met ErrDocumentRemoved and
	// logged it, so a removed document is reported once per removal
	// rather than on every write (#39). Cleared whenever this store
	// installs a document again -- a save or a reload -- so a restore
	// followed by a second removal is logged afresh. Guarded by mu.
	removalLogged bool

	// setupCodeHash is the SHA-256 of the one-time code that creates the
	// first admin (setupcode.go), nil when none is outstanding. Issued
	// under mu when the store is found empty -- at open, or on a reload
	// that applies an emptied document -- and retired the moment an
	// account exists, in this process (createAccount) or another
	// (reloadIfStale). Memory only: never part of the document.
	setupCodeHash []byte
	onSetupCode   SetupCodeHandler

	// unlockCodeHash is the SHA-256 of the one-time code that lifts a
	// disabled sign-in on the admin's account when no other admin can
	// (unlockcode.go), nil when none is outstanding; unlockCodeFor is
	// that account's ID. Issued under mu at OpenStore, and retired
	// wherever a state is installed (retireUnlockCodeLocked) once that
	// account is no longer disabled. Memory only, like setupCodeHash.
	unlockCodeHash []byte
	unlockCodeFor  string
	onUnlockCode   UnlockCodeHandler

	// The new-password checks (passwordcheck.go, #43), fixed at
	// OpenStore: Options.PasswordBlocklist or the embedded list, the
	// product name, the optional live breach check, and its
	// bound (BreachCheckTimeout; shorter in tests).
	passwordList  PasswordList
	productName   string
	breachCheck   BreachChecker
	breachTimeout time.Duration
}

// usernameKey is the key a username is indexed and looked up by in
// byName: lower case, so "Bob" and "bob" are one account. Every lookup,
// uniqueness check and index write goes through it, so the fold is
// written once rather than at each of the fourteen places that used to
// spell out strings.ToLower (#90). gate's limiter key for an unknown
// name (unknownNameKey) folds the same way with its own call, since
// gate cannot reach this.
func usernameKey(username string) string {
	return strings.ToLower(username)
}

// storeState is the in-memory index over the accounts document: the
// accounts and the lookups the store answers from. It is what a write
// changes, as a whole -- see Store.mutate -- and what OpenStore and
// reloadIfStale replace on a load.
type storeState struct {
	byID      map[string]*User
	byName    map[string]string  // usernameKey(username) -> ID
	oidcIndex map[oidcKey]string // (issuer, subject) -> ID, see ByOIDCIdentity
	// lastLoginSaved is each account's LastLogin as of the last load or
	// save, by ID -- what Authenticate measures staleness against (see
	// lastLoginGranularity), since the in-memory value may be ahead of
	// it.
	lastLoginSaved map[string]time.Time
	// seq is the document's own save counter as of the last load or
	// save (#59, storeFile.Seq) -- also this process's watermark: a
	// freshly decoded document naming a lower one is refused (see
	// errStaleDocument) rather than replacing this state. accounts()'s
	// bump advances it by one immediately before every save attempt.
	// Lowercase like every other field here, deliberately: storeState
	// is embedded in the exported Store, and a capitalized field would
	// promote into Store's own public API for what is purely internal
	// bookkeeping.
	seq int64
}

// indexUsers builds the state for a decoded document. Every load
// reaches it through decodeAccounts -- OpenStore, reloadIfStale and the
// conflict replay in mutate alike -- so the three can't diverge on what
// loading means.
func indexUsers(file storeFile) storeState {
	st := storeState{
		byID:           make(map[string]*User, len(file.Users)),
		byName:         make(map[string]string, len(file.Users)),
		oidcIndex:      make(map[oidcKey]string, len(file.Users)),
		lastLoginSaved: make(map[string]time.Time, len(file.Users)),
		seq:            file.Seq,
	}
	for _, u := range file.Users {
		// A JSON array containing `null` unmarshals successfully into a
		// nil *User -- valid JSON, so the decode error check doesn't
		// catch it.
		if u == nil {
			continue
		}
		st.byID[u.ID] = u
		st.byName[usernameKey(u.Username)] = u.ID
		st.lastLoginSaved[u.ID] = u.LastLogin
		if u.OIDCIssuer != "" || u.OIDCSubject != "" {
			st.oidcIndex[oidcKey{issuer: u.OIDCIssuer, subject: u.OIDCSubject}] = u.ID
		}
	}
	return st
}

// clone deep-copies the state: every account, and every slice inside
// one, so a change to the copy can be thrown away without having
// touched the original.
func (st *storeState) clone() *storeState {
	cp := &storeState{
		byID:           make(map[string]*User, len(st.byID)),
		byName:         make(map[string]string, len(st.byName)),
		oidcIndex:      make(map[oidcKey]string, len(st.oidcIndex)),
		lastLoginSaved: make(map[string]time.Time, len(st.lastLoginSaved)),
		seq:            st.seq,
	}
	for id, u := range st.byID {
		cp.byID[id] = u.clone()
	}
	maps.Copy(cp.byName, st.byName)
	maps.Copy(cp.oidcIndex, st.oidcIndex)
	maps.Copy(cp.lastLoginSaved, st.lastLoginSaved)
	return cp
}

// users is the accounts in document order: by username, so the saved
// bytes do not depend on map iteration.
func (st *storeState) users() []*User {
	list := make([]*User, 0, len(st.byID))
	for _, u := range st.byID {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	return list
}

// recordSaved notes each account's LastLogin as the value just saved.
func (st *storeState) recordSaved() {
	if st.lastLoginSaved == nil {
		st.lastLoginSaved = make(map[string]time.Time, len(st.byID))
	}
	clear(st.lastLoginSaved)
	for id, u := range st.byID {
		st.lastLoginSaved[id] = u.LastLogin
	}
}

// encodeAccounts is the state as the document is saved.
func encodeAccounts(st *storeState) ([]byte, error) {
	return json.MarshalIndent(storeFile{Version: accountsDocumentVersion, Seq: st.seq, Users: st.users()}, "", "  ")
}

// decodeAccounts is the document as it is opened: parsed and checked
// (parseAccounts, checkDocumentSeq, checkAdmins, checkUsernames) before
// it becomes a state. minSeq is the highest sequence counter this
// process has already loaded or written (storeState.Seq); a document
// naming a lower one is refused (errStaleDocument) before its users are
// even looked at. Every caller that already has a live watermark to
// protect passes it; OpenStore's very first load, with nothing yet to
// protect, passes 0.
func decodeAccounts(data []byte, minSeq int64) (*storeState, error) {
	file, err := parseAccounts(data)
	if err != nil {
		return nil, err
	}
	if err := checkDocumentSeq("accounts", file.Seq, minSeq); err != nil {
		return nil, err
	}
	if err := file.checkAdmins(); err != nil {
		return nil, err
	}
	if err := file.checkUsernames(); err != nil {
		return nil, err
	}
	st := indexUsers(file)
	return &st, nil
}

// accounts is the replay loop's view of this store -- see mutate.go.
func (s *Store) accounts() document[storeState] {
	return document[storeState]{
		backend: s.backend,
		what:    "accounts",
		clone:   (*storeState).clone,
		encode:  encodeAccounts,
		// s.seq is read here, not under a separate lock:
		// every call this closure reaches runs while mutate already
		// holds the store's write lock for the whole of the replay
		// (mutateLocked), so it is this write's own watermark, fixed
		// for every reload a conflict makes it do.
		decode: func(data []byte) (*storeState, error) {
			return decodeAccounts(data, s.seq)
		},
		// The rule that accounts need an admin, checked on the way out
		// as well as on the way in: an op that broke it would otherwise
		// save a document the next OpenStore refuses.
		check: func(st *storeState) error {
			return storeFile{Users: st.users()}.checkAdmins()
		},
		bump: func(st *storeState) { st.seq++ },
	}
}

// mutate applies op to the accounts and saves the result, taking the
// write lock for the whole of it. op runs against a copy of the state;
// if the save is refused because another process wrote first, the
// fresh document is loaded and op runs again against that, up to
// maxSaveAttempts times (see mutate.go). On success the copy replaces
// the state; on any error -- op's own, or a save that could not be
// made -- nothing changes and nothing was written.
//
// op must read only the state it is given, and set the method's results
// through captured variables that its last run overwrites.
func (s *Store) mutate(op func(*storeState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mutateLocked(op)
}

// mutateLocked is mutate for a caller that already holds mu.
//
// Two outcomes install a state: the saved one, and the fresh document
// op refused on a replay (see document.replay) -- the account op was to
// change is gone from what another process wrote, and this store takes
// that document rather than keep answering from memory that still has
// the account. The caller then re-reads the state and finds what the op
// found.
func (s *Store) mutateLocked(op func(*storeState) error) error {
	next, version, err := s.accounts().replay(&s.storeState, s.version, op)
	if next != nil {
		next.recordSaved()
		s.storeState = *next
		s.version = version
		// The document out there is now one this process holds: an
		// earlier refusal no longer describes it (same as applyLoaded).
		s.refusedVersion, s.hasRefusedVersion = 0, false
		s.removalLogged = false
		// A write that unlocked the admin, by any route, ends the
		// unlock code with it.
		s.retireUnlockCodeLocked()
	}
	if errors.Is(err, errNoChange) {
		return nil
	}
	if errors.Is(err, ErrDocumentRemoved) {
		s.logRemovalLocked()
	}
	return err
}

// logRemovalLocked tells the operator, once per removal, that the
// document this store loaded is gone and why every write now fails.
// The store never recreates it (see ErrDocumentRemoved); reads carry on
// from memory.
func (s *Store) logRemovalLocked() {
	if s.removalLogged {
		return
	}
	s.removalLogged = true
	if s.log != nil {
		s.log.Error(fmt.Sprintf("accounts store (%s) has been removed since this process loaded it; writes are refused until it is restored or the process restarts", s.backend.Describe()))
	}
}

// mutateBestEffortLocked is mutateLocked for a write not worth failing
// the caller over -- a LastLogin bump. A change that cannot be saved is
// logged and kept in memory, where every read sees it, so a transient
// backend problem degrades to "will not survive a restart" rather than
// failing an otherwise successful login. An error from op itself is
// dropped: it means the change did not apply, and there is nothing to
// keep.
func (s *Store) mutateBestEffortLocked(op func(*storeState) error) {
	err := s.mutateLocked(op)
	if err == nil {
		return
	}
	// op is replayable: running it on the live state applies the change
	// this process could not save. If op is what failed, it fails here
	// the same way and changes nothing -- including when it refused a
	// freshly loaded document, since mutateLocked installed that
	// document, so the live state is the one op refused.
	if opErr := op(&s.storeState); opErr != nil {
		return
	}
	// A removed document has already been reported, once, by
	// logRemovalLocked; a line per login on top of it is noise.
	if s.log != nil && !errors.Is(err, ErrDocumentRemoved) {
		s.log.Error(fmt.Sprintf("%v -- this change exists only in memory and will be lost on restart", err))
	}
}

// reloadTimeout bounds one staleness check against the backend. Long
// enough that an ordinary slow query is not mistaken for an outage,
// short enough that a stalled backend does not hold a request goroutine
// and a pool connection indefinitely. Exceeding it is not fatal -- the
// store keeps serving what it already has in memory.
//
// A var, not a const, only so tests can shorten it. Nothing outside
// tests assigns to it.
var reloadTimeout = 5 * time.Second

// saveTimeout is the write-side counterpart: it bounds one write as a
// whole -- every save the replay loop makes for it and every reload
// between them (mutate.go, Store and TokenStore alike) -- which runs
// while the store's write lock is held. Without it a backend that stops
// answering mid-save would hold that lock, and with it every login and
// every signed-in request, until the process was restarted; and one
// that merely answers slowly and conflicts every time would hold it for
// five saves and four reloads. A write that overruns fails like any
// other save failure: nothing is changed and the caller gets the error.
//
// That protection only reaches a backend that honours ctx. The shipped
// file backends (persist/file.go's Save, and EncryptedFileBackend on top
// of it) call plain os.ReadFile/CreateTemp/Write/Sync/Rename, and wait on
// the lock file before any of them -- none of which take a context or
// can be interrupted by one -- so on a hung mount the deadline never
// fires. reloadTimeout has the same limit on the read side.
//
// A var, not a const, only so tests can shorten it.
var saveTimeout = 5 * time.Second

// OpenStore returns a Store persisting through b. A nil b gives a usable
// but unpersisted store -- see Store's doc comment.
//
// A backend that exists but cannot be read, or holds a document that
// cannot be parsed, is a hard error: OpenStore returns (nil, err) rather
// than a store whose live backend would overwrite that document on the
// first write. That distinction is load-bearing: treating an unreadable
// accounts store as an absent one turns a corrupted file into a fresh
// install, silently reopening registration to whoever loads the page
// next. See persist.Open.
func OpenStore(b persist.Backend, opts Options) (*Store, error) {
	if b != nil && !opts.AllowPlaintextAtRest && !protectedAtRest(b) {
		return nil, ErrPlaintextAtRest
	}
	s := &Store{
		backend:      b,
		log:          opts.Log,
		onSetupCode:  opts.OnSetupCode,
		onUnlockCode: opts.OnUnlockCode,
		storeState:   indexUsers(storeFile{}),

		passwordList:  passwordListOrEmbedded(opts.PasswordBlocklist),
		productName:   opts.ProductName,
		breachCheck:   opts.BreachCheck,
		breachTimeout: BreachCheckTimeout,
	}

	version, existed, err := persist.Open(context.Background(), b, "the accounts store", func(data []byte) error {
		// s.seq is 0 here: nothing is loaded yet, so there is
		// nothing a lower counter could roll back -- the known limit
		// docs/design.md §4 records, since this process has no memory
		// of the counter across a restart.
		st, err := decodeAccounts(data, s.seq)
		if err != nil {
			return err
		}
		// version isn't in scope yet here -- persist.Open hasn't
		// returned it to this statement's left-hand side. applyLoaded
		// is called with a placeholder and corrected below once
		// persist.Open's real version is available.
		s.applyLoaded(st, 0)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if existed {
		s.version = version
	}
	// No lock contention is possible yet; taken anyway so the issuing
	// rule reads the same way here as on a reload.
	s.mu.Lock()
	code := s.issueSetupCodeLocked()
	admin, unlockCode := s.issueUnlockCodeLocked(unlockCodeNow())
	s.mu.Unlock()
	s.announceSetupCode(code)
	s.announceUnlockCode(admin, unlockCode)
	return s, nil
}

// protectedAtRest reports whether b says, through persist.AtRest, that
// a copy of its storage carries no plaintext. A backend that does not
// say is taken to store plaintext: the fail-closed reading, since the
// question is asked before anything is read and the cost of a wrong
// "yes" is every TOTP secret in a backup.
func protectedAtRest(b persist.Backend) bool {
	ar, ok := b.(persist.AtRest)
	return ok && ar.ProtectedAtRest()
}

// applyLoaded installs the state decodeAccounts made from a loaded
// document. Shared by OpenStore and reloadIfStale, which both decode
// through decodeAccounts as the replay loop does, so the three can't
// diverge on what loading means.
func (s *Store) applyLoaded(st *storeState, version int64) {
	s.storeState = *st
	s.version = version
	// A refusal only holds while the refused document is still the one
	// on disk: this document was just accepted, so any earlier refusal
	// no longer describes what's out there.
	s.refusedVersion, s.hasRefusedVersion = 0, false
	s.removalLogged = false
	// The admin unlocked by another process ends the unlock code here.
	s.retireUnlockCodeLocked()
}

// reloadIfStale re-reads the document if the backend has moved on since
// this Store last loaded it.
//
// This is what lets a running server pick up a change made by a separate
// process -- a CLI recovery command opening its own Store against the
// same backend. Without it, a password reset would silently have no
// effect on a live server until restart.
//
// Every failure here is deliberately silent and non-fatal: it keeps
// serving whatever is already in memory. A transient backend problem
// must not take authentication down on a server that is running fine.
//
// Three things bound what a sick backend can cost, because this runs on
// every authenticated request and on every login and registration
// attempt, including unauthenticated ones:
//
//   - The read has a deadline (reloadTimeout), so a backend that stops
//     answering cannot block a caller forever.
//   - Only one check is ever in flight. Concurrent callers join the
//     running one instead of opening their own, so a stall costs one
//     pooled connection rather than one per request.
//   - The staleness question is asked with Version when the backend can
//     answer it cheaply. Backends without that capability fall back to
//     Load exactly as before.
func (s *Store) reloadIfStale() {
	if s.backend == nil {
		return
	}

	// Join a check already in flight rather than starting a second one.
	s.reloadMu.Lock()
	if inFlight := s.reloadInFlight; inFlight != nil {
		s.reloadMu.Unlock()
		<-inFlight
		return
	}
	done := make(chan struct{})
	s.reloadInFlight = done
	s.reloadMu.Unlock()
	defer func() {
		s.reloadMu.Lock()
		s.reloadInFlight = nil
		s.reloadMu.Unlock()
		close(done)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
	defer cancel()

	if vr, ok := s.backend.(persist.VersionReader); ok {
		version, exists, err := vr.Version(ctx)
		if err != nil || !exists {
			return
		}
		s.mu.RLock()
		stale := version != s.version
		refused := s.hasRefusedVersion && version == s.refusedVersion
		s.mu.RUnlock()
		if !stale || refused {
			return
		}
	}

	// Captured before the unlocked read below, and compared against
	// again once the write lock is held: the only safe way to detect a
	// concurrent in-process write (mutate) that landed while this call
	// was reading without the lock. A version that moved at all between
	// here and the write-lock check below means some other caller's
	// write is now the authoritative state, and applying a snapshot read
	// before it would silently revert that write.
	s.mu.RLock()
	beforeLoad := s.version
	s.mu.RUnlock()

	snap, err := s.backend.Load(ctx)
	if err != nil || !snap.Exists {
		return
	}
	s.mu.RLock()
	alreadyRefused := s.hasRefusedVersion && snap.Version == s.refusedVersion
	minSeq := s.seq
	s.mu.RUnlock()
	if snap.Version == beforeLoad || alreadyRefused {
		return
	}

	// A document that does not parse is skipped silently, as a read
	// failure is. One that parses but is refused -- newer than this
	// build reads, older than this process has already seen (#59), the
	// literal null, or breaking the admin or unique-username rule -- is
	// different.
	st, err := decodeAccounts(snap.Payload, minSeq)
	if err != nil && !errors.Is(err, errNewerDocument) &&
		!errors.Is(err, errStaleDocument) &&
		!errors.Is(err, errNullDocument) &&
		!errors.Is(err, errNoAdmin) &&
		!errors.Is(err, errDuplicateUsername) {
		return
	}
	// Unlike a transient read failure, a refused document is one someone
	// wrote: keep serving what is in memory, and say why once. Every
	// write fails while it stands -- mutate meets the same refusal when
	// its save conflicts and reloads, rather than writing over it -- and
	// a store that opened on an empty backend also keeps registration
	// closed (registrationOpenGuard) instead of treating Count() == 0 as
	// a fresh install.
	if err != nil {
		s.mu.Lock()
		s.refusedVersion, s.hasRefusedVersion = snap.Version, true
		s.mu.Unlock()
		if s.log != nil {
			s.log.Error(fmt.Sprintf("accounts store (%s) was changed by another process and is not being applied: %v", s.backend.Describe(), err))
		}
		return
	}

	s.mu.Lock()
	if s.version != beforeLoad {
		s.mu.Unlock()
		return
	}
	s.applyLoaded(st, snap.Version)
	// The document just applied decides whether a setup code should be
	// outstanding: accounts retire it, none issues one (announced after
	// the lock is released, so Options.OnSetupCode never runs under it).
	code := s.issueSetupCodeLocked()
	s.mu.Unlock()
	s.announceSetupCode(code)
}

// Persisted reports whether a backend is configured.
func (s *Store) Persisted() bool {
	return s.backend != nil
}

// Count returns the number of user accounts. 0 is what gates both
// whether auth is active at all, and whether Register is still open.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byID)
}

// Register creates the very first account, always as RoleAdmin,
// regardless of what a future caller might pass -- there is no role
// parameter because there's no meaningful choice: the first person to
// register is the super-admin by definition. Fails with
// ErrRegistrationClosed once any account exists.
//
// This is the host-side primitive. A caller acting for someone who
// reached the server over the network -- gate's register handler --
// first checks the one-time setup code with CheckSetupCode (issue #37,
// ADR-0003), so taking admin needs the server's log, not just its
// address. Register itself does not take the code: the CLI and tests
// that hold a *Store already have host access.
//
// The "is registration still open" test is passed down as a guard and
// evaluated inside createAccount's critical section rather than checked
// here, because checking it here would be a TOCTOU: Count() takes and
// releases the lock on its own, so two concurrent Register calls could
// both observe an empty store and both go on to insert. That window is
// not theoretical or narrow -- HashPassword below runs before the lock
// is taken and deliberately costs ~100ms (Argon2id), holding it open for
// the entire hash. Left unguarded, N concurrent registrations during the
// first-run window all succeed and every one of them gets RoleAdmin.
func (s *Store) Register(username, password string, now time.Time) (*User, error) {
	if !s.Persisted() {
		return nil, ErrNotPersisted
	}
	// Reload first so a decision made by another process is visible
	// before we take the lock -- the guard below re-reads the same
	// fields under it, so this is an optimization for the cross-process
	// case, not the correctness boundary.
	s.reloadIfStale()

	// Cheap rejection BEFORE hashing. HashPassword is Argon2id at 64
	// MiB, and registration is typically unauthenticated and
	// rate-limit-free -- so without this, a small POST that is going to
	// be refused anyway still costs 64 MiB and ~100ms, and a handful of
	// concurrent ones OOM-kill the container.
	//
	// This is a fast path, NOT the correctness boundary: it reads the
	// guard's fields without holding the write lock, so it can race.
	// registrationOpenGuard runs again inside createAccount's write,
	// against the document being saved, and that remains what actually
	// guarantees exactly one account can be self-registered.
	if err := func() error {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return registrationOpenGuard(s, &s.storeState)
	}(); err != nil {
		return nil, err
	}

	return s.createAccount(username, password, RoleAdmin, now, registrationOpenGuard)
}

// registrationOpenGuard is Register's precondition: no account may
// exist yet. createAccount runs it inside the write's op, against st --
// the document being saved, which on a replay is the one another
// process just wrote -- and that is what makes "exactly one account can
// ever be self-registered" hold, across processes as well as within
// one.
//
// hasRefusedVersion also closes it: a document with accounts exists on
// disk even though this process refused to apply it (see reloadIfStale),
// so a store that opened on an empty backend must not read its own
// empty Count() as a fresh install and create a second admin on top of
// the one the operator already has.
func registrationOpenGuard(s *Store, st *storeState) error {
	if len(st.byID) > 0 || s.hasRefusedVersion {
		return ErrRegistrationClosed
	}
	return nil
}

// CreateUser adds an additional account with the given role -- for use
// by an already-authenticated admin (the caller enforces who may call
// this; Store itself has no notion of "who is calling"), or by CLI
// recovery tooling. No guard: unlike Register, this is deliberately
// callable at any time.
//
// role must be RoleAdmin, RoleUser or RoleViewer; any other value is
// refused as ErrInvalidRole rather than coerced to a lesser role, since
// that would create an account under the name the caller chose with a
// privilege they did not ask for. A deployment may hold several admins
// (#67). Store does not know who is asking: an HTTP caller creating an
// admin must have re-entered their password and a second factor first,
// which gate's handler checks before it gets here.
func (s *Store) CreateUser(username, password string, role Role, now time.Time) (*User, error) {
	if !s.Persisted() {
		return nil, ErrNotPersisted
	}
	if role != RoleAdmin && role != RoleUser && role != RoleViewer {
		return nil, ErrInvalidRole
	}
	// Same as Register: picking up another process's writes first
	// avoids most save conflicts, though correctness no longer depends
	// on it -- see mutate.
	s.reloadIfStale()
	return s.createAccount(username, password, role, now, nil)
}

// DeleteUser removes an account by ID and returns it, so the caller can
// clean up what belonged to it (sessions, API tokens). The returned copy
// has its credentials blanked, as List's are.
//
// It refuses to delete the last admin (ErrCannotDeleteAdmin, which is
// also ErrLastAdmin): a deployment with none has no way to add accounts,
// manage tokens, or reach any admin-gated screen. Nor the last admin
// with a local password (ErrLastLocalAdmin): the others would all
// depend on the identity provider. Any other admin may be deleted. The count is taken inside the write, against the document
// being saved, so two admins deleted at once cannot both succeed.
// Enforced here rather than only at a caller's own API layer so every
// caller inherits it.
func (s *Store) DeleteUser(id string) (*User, error) {
	if !s.Persisted() {
		return nil, ErrNotPersisted
	}
	s.reloadIfStale()

	// A deletion that only exists in memory must not be reported as
	// done: the caller would revoke the account's sessions and tokens
	// and tell its operator the account is gone, and a restart before
	// the next good write would bring it straight back -- with none of
	// those revocations remembered. mutate installs the change only
	// once it is saved, and may run this op again against a freshly
	// loaded document if another process wrote first, so the op decides
	// from the state it is given and sets its result last.
	var deleted User
	err := s.mutate(func(st *storeState) error {
		u, ok := st.byID[id]
		if !ok {
			return ErrUserNotFound
		}
		if u.Role == RoleAdmin && st.adminCount() <= 1 {
			return ErrCannotDeleteAdmin
		}
		if st.isLastLocalAdmin(u) {
			return ErrLastLocalAdmin
		}
		delete(st.byID, id)
		delete(st.byName, usernameKey(u.Username))
		if u.OIDCIssuer != "" {
			delete(st.oidcIndex, oidcKey{issuer: u.OIDCIssuer, subject: u.OIDCSubject})
		}
		deleted = *u
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Returned for the caller to log and clean up after; a log line is
	// no place for the account's credentials. Blanking also stops the
	// copy sharing slices with the record just removed.
	deleted.blankCredentials()
	return &deleted, nil
}

// TransferAdmin moves the admin role to toUsername, atomically, and
// returns both accounts with their credentials blanked, as List's are.
//
// It is the console's handover from the one admin: with several admins
// there is no single account to hand over from, and picking one would
// demote an admin nobody named, so it refuses with ErrSeveralAdmins and
// the caller uses SetRole, the general change of one account's role.
// The old admin becomes a user and its sessions end (SessionsEndedAt),
// as for any downgrade.
//
// The whole operation runs under one write lock with the invariant
// re-checked inside it; doing it as two calls, or checking the current
// admin beforehand, is the check-then-act race behind the Appsmith
// duplicate-admin and open-webui zero-admin bugs.
func (s *Store) TransferAdmin(toUsername string, now time.Time) (from, to *User, err error) {
	// Like every other write here: picking up another process's writes
	// first avoids most save conflicts -- see mutate.
	s.reloadIfStale()

	// Who the admin is, and whether the target exists and is someone
	// else, are decided inside the op against the document being saved:
	// on a replay that is the one another process just wrote, which may
	// already have moved the role. An admin transfer that only exists in
	// memory is a deployment that silently regains its old admin -- or
	// loses the only one -- on the next restart, so mutate installs it
	// only once it is saved.
	var fromCopy, toCopy User
	err = s.mutate(func(st *storeState) error {
		if st.adminCount() > 1 {
			return ErrSeveralAdmins
		}
		current := st.firstAdmin()
		if current == nil {
			return ErrNoAdmin
		}
		targetID, ok := st.byName[usernameKey(toUsername)]
		if !ok {
			return ErrUserNotFound
		}
		target := st.byID[targetID]
		if target.ID == current.ID {
			return ErrTransferToSelf
		}
		// Handing the role to an account with no local password would
		// leave the deployment with no admin that can sign in while the
		// identity provider is down (ADR-0010): the same rule SetRole
		// and DeleteUser apply through isLastLocalAdmin.
		//
		// ErrLastLocalAdmin's own advice, give another admin a local
		// password first, cannot be followed here: there is no other
		// admin. So the error says how instead, wrapped so errors.Is
		// still matches it.
		if st.isLastLocalAdmin(current) && !target.LocalPassword() {
			return fmt.Errorf("%w: make the account an admin with the role route, let it set a local password, then change your own role", ErrLastLocalAdmin)
		}
		current.Role = RoleUser
		current.RoleChangedAt = now
		current.SessionsEndedAt = now
		target.Role = RoleAdmin
		target.RoleChangedAt = now
		fromCopy, toCopy = *current, *target
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	// Both copies are for the caller's audit trail, not for credentials
	// -- and unblanked they would share slices with the live accounts.
	fromCopy.blankCredentials()
	toCopy.blankCredentials()
	return &fromCopy, &toCopy, nil
}

// adminCount is how many accounts hold RoleAdmin in st.
func (st *storeState) adminCount() int {
	n := 0
	for _, u := range st.byID {
		if u.Role == RoleAdmin {
			n++
		}
	}
	return n
}

// isLastLocalAdmin reports whether u is an admin with a local password
// and no other admin in st has one: demoting or deleting it would leave
// every remaining admin dependent on the identity provider
// (ErrLastLocalAdmin). Taken inside the write, like adminCount, so two
// such changes at once cannot both succeed.
func (st *storeState) isLastLocalAdmin(u *User) bool {
	if u.Role != RoleAdmin || !u.LocalPassword() {
		return false
	}
	for _, other := range st.byID {
		if other.ID != u.ID && other.Role == RoleAdmin && other.LocalPassword() {
			return false
		}
	}
	return true
}

// firstAdmin is the admin with the lowest username, or nil: "the" admin
// for the callers that want one, the same every time (map order is not).
func (st *storeState) firstAdmin() *User {
	var out *User
	for _, u := range st.byID {
		if u.Role == RoleAdmin && (out == nil || u.Username < out.Username) {
			out = u
		}
	}
	return out
}

// Admin returns an admin account -- the first by username when there
// are several (#67) -- or nil if there isn't one yet. Use Admins for all
// of them.
func (s *Store) Admin() *User {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if a := s.firstAdmin(); a != nil {
		cp := *a
		return &cp
	}
	return nil
}

// Admins returns every admin account, sorted by username, with every
// credential and credential-adjacent field blanked as List's are.
func (s *Store) Admins() []User {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []User{}
	for _, u := range s.byID {
		if u.Role == RoleAdmin {
			cp := *u
			cp.blankCredentials()
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// SetRole changes one account's role to role -- any of RoleAdmin,
// RoleUser or RoleViewer, in either direction -- and returns the account
// with its credentials blanked, as List's are, with the role it held
// before, for the caller's audit trail (#67, #75). It records
// RoleChangedAt, and for a downgrade (a lower tier than before) also
// SessionsEndedAt, which ends every session the account had: a session
// issued under the higher privilege should not outlive it (OWASP session
// management: renew the session after a privilege change).
//
// The last admin cannot be demoted: ErrLastAdmin; nor can the last
// admin with a local password, while other admins remain:
// ErrLastLocalAdmin. The count is taken
// inside the write, against the document being saved, so two admins
// demoting each other at once cannot both succeed and leave none --
// the check-then-act race TransferAdmin's comment names. An account
// that already holds role is ErrRoleUnchanged and nothing is written.
//
// Store does not know who is asking. Granting RoleAdmin over HTTP needs
// the caller's password and a second factor re-entered first; gate's
// handler does that before calling this.
func (s *Store) SetRole(id string, role Role, now time.Time) (*User, Role, error) {
	if role != RoleAdmin && role != RoleUser && role != RoleViewer {
		return nil, "", ErrInvalidRole
	}
	s.reloadIfStale()

	// Decided inside the op against the document being saved, and the
	// results set last, as DeleteUser does: on a replay that document is
	// the one another process just wrote.
	var changed User
	var from Role
	err := s.mutate(func(st *storeState) error {
		u, ok := st.byID[id]
		if !ok {
			return ErrUserNotFound
		}
		if u.Role == role {
			return ErrRoleUnchanged
		}
		if u.Role == RoleAdmin && st.adminCount() <= 1 {
			return ErrLastAdmin
		}
		if st.isLastLocalAdmin(u) {
			return ErrLastLocalAdmin
		}
		from = u.Role
		u.Role = role
		u.RoleChangedAt = now
		if role.rank() < from.rank() {
			u.SessionsEndedAt = now
		}
		changed = *u
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	changed.blankCredentials()
	return &changed, from, nil
}

// HasLocalAdmin reports whether the deployment still has a way in that
// does not depend on an identity provider: an admin account that can
// sign in with a local password.
//
// With several admins (#67) it is true when any one of them has a
// local password. An account that is already an admin when it is
// linked to SSO keeps its password (LinkOIDCIdentity), but one
// provisioned by SSO and promoted later has none until it sets one, so
// not every admin need have one. SetRole and DeleteUser refuse to
// remove the last admin that does (ErrLastLocalAdmin).
//
// It reuses User.LocalPassword() rather than re-deriving "has a
// password" from the stored hash: an unmatchable hash is deliberately
// indistinguishable from a real one (see FindOrCreateOIDCUser), so
// HasLocalPassword is the only honest source.
func (s *Store) HasLocalAdmin() bool {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.byID {
		if u.Role == RoleAdmin && u.LocalPassword() {
			return true
		}
	}
	return false
}

// createAccount inserts a new account. guard, when non-nil, is evaluated
// inside the write, against the state being saved (see mutate), and
// aborts the insert if it returns an error -- that's the hook callers
// use to make a precondition ("registration is still open") atomic with
// the insert itself rather than checking it beforehand and racing. The
// caller must not hold mu: the write (mutate) takes it.
//
// HashPassword deliberately runs before the lock is acquired: Argon2id
// costs 64 MiB and ~100ms by design, and holding the store's write lock
// for that long would serialize every reader behind each in-flight
// registration -- an easy self-inflicted DoS. The cost of hashing before the guard runs is
// one wasted hash on the losing side of a race, which is the right
// trade.
func (s *Store) createAccount(username, password string, role Role, now time.Time, guard func(*Store, *storeState) error) (*User, error) {
	// Validated here rather than in Register/CreateUser separately: this
	// is the single funnel every locally-created account passes through,
	// so nothing can be added later that skips it.
	if err := ValidateLocalUsername(username); err != nil {
		return nil, err
	}
	if passwordTooShort(password) {
		return nil, ErrPasswordTooShort
	}
	breachPending, err := s.checkNewPassword(username, password)
	if err != nil {
		return nil, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}

	// An account that only exists in memory must not be reported as
	// created: Register/CreateUser's callers hand the operator a session
	// or a success response for it, and a restart before the next good
	// write would erase the account under them. mutate installs it only
	// once it is saved.
	//
	// The guard and the username check run inside the op, against the
	// document being saved: on a replay that is the one another process
	// just wrote, which may already hold an admin or this username.
	id := newID()
	key := usernameKey(username)
	var created User
	err = s.mutate(func(st *storeState) error {
		if guard != nil {
			if err := guard(s, st); err != nil {
				return err
			}
		}
		if _, exists := st.byName[key]; exists {
			return ErrUsernameTaken
		}
		u := &User{
			ID:           id,
			Username:     username,
			PasswordHash: hash,
			Role:         role,
			CreatedAt:    now,
			// A real password the user chose, so it may later be reset.
			HasLocalPassword:   true,
			BreachCheckPending: breachPending,
		}
		st.byID[u.ID] = u
		st.byName[key] = u.ID
		created = *u
		return nil
	})
	if err != nil {
		return nil, err
	}
	// An account now exists, so the setup code has done its job (or was
	// bypassed by CreateUser on the host). Retired here, in this
	// process, as reloadIfStale retires it for a write from another:
	// a lingering hash would otherwise come back to life if a later
	// reload applied an emptied document and found one already "issued".
	s.mu.Lock()
	s.setupCodeHash = nil
	s.mu.Unlock()
	return &created, nil
}

// ValidateNewAccount runs the checks CreateUser makes of username and
// password before it writes anything -- ValidateLocalUsername, the
// minimum length, whether the username is taken, and the password
// policy (checkNewPassword: context, the common-password list, the
// breach check) -- and returns the first error, as CreateUser would. It
// writes nothing.
//
// It is for a caller that must do something costly or irreversible
// between taking the request and creating the account -- gate spends a
// recovery code on the step-up for creating an admin -- so a typo is
// refused before that, not after. CreateUser still makes every check
// itself, inside the write where it matters: the username may be taken
// in between.
func (s *Store) ValidateNewAccount(username, password string) error {
	if err := ValidateLocalUsername(username); err != nil {
		return err
	}
	if passwordTooShort(password) {
		return ErrPasswordTooShort
	}
	s.reloadIfStale()
	s.mu.RLock()
	_, taken := s.byName[usernameKey(username)]
	s.mu.RUnlock()
	if taken {
		return ErrUsernameTaken
	}
	_, err := s.checkNewPassword(username, password)
	return err
}

// ByOIDCIdentity looks up the user linked to the given (issuer,
// subject) pair, if any.
func (s *Store) ByOIDCIdentity(issuer, subject string) (*User, bool) {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byID[s.oidcIndex[oidcKey{issuer: issuer, subject: subject}]]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

// FindOrCreateOIDCUser looks up the user for (issuer, subject), or
// just-in-time provisions one if this identity has never signed in
// before -- the reported bool is true exactly when a new account was
// created. Unlike Register, this is never gated by Count() > 0:
// Register's one-time-only rule exists to close the *self-service local
// registration form* after the first account, but has no bearing on
// admin-driven creation (CreateUser) or, here, an identity provider
// vouching for someone -- every never-before-seen (issuer, subject) pair
// is provisioned regardless of how many accounts already exist.
//
// usernameHint (typically the ID token's preferred_username or email
// claim) is used as the new account's Username only if it's non-empty
// and not already taken by a *different* user -- it is a display
// convenience only, never part of the identity key, and this method
// never attaches a login to an existing account merely because it
// shares that hint: an IdP-side email/username reassignment must never
// silently inherit a pre-existing account. On any collision (or an
// empty hint) a deterministic synthetic username is used instead,
// derived from (issuer, subject) so a retried provisioning attempt lands
// on the same account rather than racing itself.
//
// Never the first account: while the store is empty this refuses with
// ErrSetupRequired and provisions nothing, because the first admin is a
// local account created with the setup code (issue #37, ADR-0003), not
// an identity an outside provider vouches for. Every account this
// method creates is RoleUser. Both facts are decided inside the write
// against the document being saved, not by a separate Count() check.
func (s *Store) FindOrCreateOIDCUser(issuer, subject, usernameHint string, now time.Time) (user *User, created bool, err error) {
	in, err := s.FindOrCreateOIDCUserWithRole(issuer, subject, usernameHint, "", now)
	if err != nil {
		return nil, false, err
	}
	return in.User, in.Created, nil
}

// OIDCSignIn is what FindOrCreateOIDCUserWithRole resolved.
type OIDCSignIn struct {
	// User is the account, with the role it holds after this call.
	User *User
	// Created is true when this call provisioned the account.
	Created bool
	// RoleBefore is the role the account held before this call; for a
	// created account, the role it was created with.
	RoleBefore Role
	// SessionsEnded is true when the role went down a tier, which set
	// SessionsEndedAt and so ended every session issued before now. The
	// caller drops the live ones it holds in memory (as SetRole's
	// callers do).
	SessionsEnded bool
}

// FindOrCreateOIDCUserWithRole is FindOrCreateOIDCUser for a deployment
// that takes roles from the identity provider (oidc.Policy.RoleFromGroups,
// ADR-0013). role, when not "", is the role the identity provider says
// the account should hold: a new account is created with it, and an
// existing one is moved to it in the same write that records the
// sign-in, so there is no window between the two. role must be
// RoleUser or RoleViewer or the call is ErrInvalidRole: an identity
// provider never gives admin. An account that already holds RoleAdmin is
// never changed. A role change records RoleChangedAt, and a downgrade
// also SessionsEndedAt, as SetRole does; an account already holding role
// causes no write of its own. role "" leaves the role alone, which is
// what FindOrCreateOIDCUser does.
func (s *Store) FindOrCreateOIDCUserWithRole(issuer, subject, usernameHint string, role Role, now time.Time) (OIDCSignIn, error) {
	if role != "" && role != RoleUser && role != RoleViewer {
		return OIDCSignIn{}, ErrInvalidRole
	}
	if !s.Persisted() {
		return OIDCSignIn{}, ErrNotPersisted
	}
	s.reloadIfStale()

	key := oidcKey{issuer: issuer, subject: subject}

	// The unmatchable hash is ~100ms of Argon2id, so it is made before
	// the write lock, as createAccount and LinkOIDCIdentity make theirs --
	// but only when this identity looks new. Most calls are a returning
	// sign-in that would throw it away, and a wasted hash on every SSO
	// login is a different cost from LinkOIDCIdentity's one on a rare
	// operation.
	s.mu.RLock()
	_, known := s.byID[s.oidcIndex[key]]
	empty := len(s.byID) == 0
	s.mu.RUnlock()
	// The first account is never an SSO one (ErrSetupRequired,
	// setupcode.go). Refused here, before the hash, as the cheap path;
	// the op below refuses again against the document being saved,
	// which is the correctness boundary.
	if empty {
		return OIDCSignIn{}, ErrSetupRequired
	}
	var unmatchable string
	if !known {
		var err error
		if unmatchable, err = unmatchablePasswordHash(); err != nil {
			return OIDCSignIn{}, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if id, ok := s.oidcIndex[key]; ok {
		// A role the identity provider wants changed is a strict write
		// (below), not a bookkeeping one: the account must not go on
		// signing in at the old role, so it falls through to the op.
		if u, ok := s.byID[id]; ok && !changesRoleOnSignIn(u, role) {
			// LastLogin only -- a missed update here costs nothing
			// worth failing an otherwise-successful SSO login over, so
			// this is a best-effort write, and like Authenticate's
			// ordinary-login path it saves only once the saved value is
			// more than lastLoginGranularity old: otherwise every
			// returning SSO sign-in would rewrite every account.
			if now.Sub(s.lastLoginSaved[id]) < lastLoginGranularity {
				u.LastLogin = now
				cp := *u
				return OIDCSignIn{User: &cp, RoleBefore: cp.Role}, nil
			}
			s.mutateBestEffortLocked(func(st *storeState) error {
				u, ok := st.byID[id]
				if !ok {
					return ErrUserNotFound
				}
				u.LastLogin = now
				return nil
			})
			if u, ok := s.byID[id]; ok {
				cp := *u
				return OIDCSignIn{User: &cp, RoleBefore: cp.Role}, nil
			}
		}
	}

	// A JIT-provisioned account that only exists in memory must not be
	// reported as created: the caller is about to sign this person in as
	// though the account durably exists, and a restart before the next
	// good write would erase it while sessions referencing its ID are
	// still live. mutate installs it only once it is saved.
	//
	// Everything the op decides -- whether the identity already has an
	// account, whether this is the first account and so the admin, and
	// which username is free -- is read from the document being saved:
	// on a replay that is the one another process just wrote, which may
	// have provisioned this identity, registered the admin, or taken the
	// hinted name since this process looked.
	id := newID()
	var result User
	var created, ended bool
	var before Role
	err := s.mutateLocked(func(st *storeState) error {
		if existingID, ok := st.oidcIndex[key]; ok {
			if u, ok := st.byID[existingID]; ok {
				// Another process provisioned this identity first:
				// sign in to that account rather than make a second.
				u.LastLogin = now
				before, ended = applyOIDCRole(u, role, now)
				result, created = *u, false
				return nil
			}
		}

		// Never the first account, and so never the admin: the first
		// admin is created locally with the setup code (issue #37).
		if len(st.byID) == 0 {
			return ErrSetupRequired
		}
		if unmatchable == "" {
			// The identity looked known above, but its account is gone
			// from the document being saved: deleted since, here or by
			// another process. Rare enough that hashing under the lock
			// is cheaper than every returning sign-in paying for a hash
			// -- and a role change, which also reaches this op, must
			// not pay for one it throws away (#80). Kept across a
			// replay, which runs this op again.
			var err error
			if unmatchable, err = unmatchablePasswordHash(); err != nil {
				return err
			}
		}
		newRole := RoleUser
		if role != "" {
			newRole = role
		}
		u := &User{
			ID:           id,
			Username:     st.uniqueUsername(usernameHint, issuer, subject),
			PasswordHash: unmatchable,
			Role:         newRole,
			CreatedAt:    now,
			LastLogin:    now,
			OIDCIssuer:   issuer,
			OIDCSubject:  subject,
			// Explicitly false: the hash above is random and unmatchable,
			// so there is no password here to reset. Recorded rather than
			// inferred, because the hash itself is indistinguishable from
			// a real one.
			HasLocalPassword: false,
		}
		st.byID[u.ID] = u
		st.byName[usernameKey(u.Username)] = u.ID
		st.oidcIndex[key] = u.ID
		result, created, before, ended = *u, true, newRole, false
		return nil
	})
	if err != nil {
		return OIDCSignIn{}, err
	}
	return OIDCSignIn{User: &result, Created: created, RoleBefore: before, SessionsEnded: ended}, nil
}

// changesRoleOnSignIn reports whether an identity-provider role of role
// would change u: never when role is "", and never for an admin, whose
// role only the admin route moves (ADR-0013).
func changesRoleOnSignIn(u *User, role Role) bool {
	return role != "" && u.Role != RoleAdmin && u.Role != role
}

// applyOIDCRole moves u to role when changesRoleOnSignIn says to, as
// SetRole would: RoleChangedAt, and SessionsEndedAt for a downgrade. It
// returns the role u held before and whether the sessions were ended.
func applyOIDCRole(u *User, role Role, now time.Time) (before Role, ended bool) {
	before = u.Role
	if !changesRoleOnSignIn(u, role) {
		return before, false
	}
	u.Role = role
	u.RoleChangedAt = now
	if role.rank() < before.rank() {
		u.SessionsEndedAt = now
		ended = true
	}
	return before, ended
}

// uniqueUsername picks hint if it's non-empty and not already taken in
// st, otherwise a deterministic synthetic username derived from
// (issuer, subject) -- see FindOrCreateOIDCUser's doc comment. It reads
// the state it is called on, so a replayed write checks the document it
// is about to save.
func (st *storeState) uniqueUsername(hint, issuer, subject string) string {
	// The hint is whatever the identity provider put in
	// preferred_username or email -- text this package does not
	// control. An unusable one is dropped, not rejected, so the person
	// still gets a stable account under the generated name below.
	hint = sanitiseUsernameHint(hint)
	if hint != "" {
		if _, taken := st.byName[usernameKey(hint)]; !taken {
			return hint
		}
	}
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	full := hex.EncodeToString(sum[:])
	// Grows the slice of the hash used until a free username is found --
	// deterministic and idempotent for the same (issuer, subject) across
	// retries, since it always starts from the same hash. A collision at
	// the shortest length is exceptionally unlikely on its own; growing
	// further makes it vanishingly so without ever depending on
	// randomness for reproducibility.
	//
	// Nothing validates the name after this returns, so every candidate
	// has to fit maxUsernameLength itself: "oidc-" plus all 64 hex digits
	// would not, so the slice stops at 56. Both forms are ASCII, so bytes
	// and runes count the same.
	const prefix = "oidc-"
	for n := 8; n <= len(full) && len(prefix)+n <= maxUsernameLength; n += 8 {
		candidate := prefix + full[:n]
		if _, taken := st.byName[usernameKey(candidate)]; !taken {
			return candidate
		}
	}
	return prefix + newID() // practically unreachable; 37 characters
}

// unmatchablePasswordHash produces a real, freshly generated Argon2id
// hash of a random value -- the credential given to an account that has
// no local password.
//
// Not "": a local-login attempt against such an account has to take the
// same time as a genuine wrong-password attempt. VerifyPassword's
// malformed-hash guard returns false *before* running Argon2id for an
// empty or malformed hash, so storing "" would let an attacker tell
// "this username is SSO-only" from response time alone -- and knowing
// which accounts can't be attacked locally tells them which ones can.
//
// Shared by FindOrCreateOIDCUser (provisioned SSO-only from the start)
// and LinkOIDCIdentity (converted to SSO-only), so the two can't drift.
func unmatchablePasswordHash() (string, error) {
	return HashPassword(newID())
}

// LinkOIDCIdentity attaches (issuer, subject) to an existing account,
// converting it to SSO-only in the same operation -- unless the account
// is the admin, which keeps its password and its second factor.
//
// **For every role but admin, linking is destructive and one-way.** The
// account's local password is replaced with a fresh unmatchable hash and
// HasLocalPassword is set to false, exactly as if the account had been
// OIDC-provisioned from the start. There is deliberately no state where
// a local password and a linked identity both work: keeping the old
// password alive would preserve the weaker local-password attack
// surface on an account that has supposedly moved past it, which
// defeats the point of linking.
//
// The same call also clears every local second factor -- TOTPSecret,
// TOTPConfirmedAt, TOTPLastCounter, RecoveryCodes, Passkeys and any
// enrolment on hold, for the non-admin case -- unconditionally, not the factor-remaining check a
// caller removing one factor at a time would make: linking removes both
// local credentials at once, so there is nothing left standing for
// either to guard.
//
// **Every admin keeps its local password and its local second factor,
// permanently** (mikroview #1252: "the admin must always be able to sign
// in, even with the identity provider down"; #67 extends "the admin" to
// each of several). This package never authenticates to the provider on
// its own behalf, so a provider that cannot answer means nobody gets in
// at all -- the accounts that can end that outage are worth the attack
// surface the paragraph above refuses everybody else.
//
// A role change afterwards does not re-run this: an admin demoted to
// user keeps the password and factor it had, and TransferAdmin's own
// rules decide what the new admin holds. Linking is the event this
// method describes, not a standing property of the role.
//
// Idempotent for the same user. Fails with ErrOIDCIdentityTaken if that
// identity is already linked to a *different* account -- which is what
// stops someone attaching their own IdP identity to a colleague's
// account, and, on the admin account, stops it being quietly taken over.
func (s *Store) LinkOIDCIdentity(userID, issuer, subject string, now time.Time) error {
	if !s.Persisted() {
		return ErrNotPersisted
	}
	// Generated before the lock: HashPassword is ~100ms by design, and
	// holding the write lock across it would serialize every reader --
	// the same reasoning createAccount documents. Which means it is
	// generated for an admin's link too and then not used; the role is
	// not knowable until the lock is held, and one wasted hash on a rare
	// operation is cheaper than holding the lock across one.
	unmatchable, err := unmatchablePasswordHash()
	if err != nil {
		return err
	}

	s.reloadIfStale()

	// A link that only exists in memory must not be reported as done:
	// for everyone but the admin this also destroys the local password,
	// so the caller would tell its operator SSO is now the only way in
	// when a restart could revert to a password nobody remembers is
	// still live -- or, worse, leave the account's SSO index entry
	// pointing nowhere durable. mutate installs it only once it is
	// saved, and the "identity already taken" and "already linked"
	// checks run against the document being saved.
	key := oidcKey{issuer: issuer, subject: subject}
	return s.mutate(func(st *storeState) error {
		u, ok := st.byID[userID]
		if !ok {
			return ErrUserNotFound
		}
		if existingID, ok := st.oidcIndex[key]; ok && existingID != userID {
			return ErrOIDCIdentityTaken
		}
		// Already connected to something else. Idempotent for the same
		// identity (above and below), refused for a different one: the
		// old (issuer, subject) would stay in the index and go on
		// signing in as this account, so "re-link" would quietly mean
		// "two ways in".
		if u.OIDCSubject != "" && (u.OIDCIssuer != issuer || u.OIDCSubject != subject) {
			return ErrOIDCAlreadyLinked
		}

		u.OIDCIssuer = issuer
		u.OIDCSubject = subject
		if u.Role != RoleAdmin {
			u.PasswordHash = unmatchable
			u.HasLocalPassword = false
			// See the doc comment above: every non-admin loses both
			// local credentials on linking, not just the password.
			clearTOTPFields(u)
			u.RecoveryCodes = nil
			u.Passkeys = nil
			u.HeldEnrolment = nil
			// An outstanding admin reset dies with the password it was
			// a stand-in for: Authenticate treats a live code as the
			// password, so left here it would keep a local way in open
			// for up to 24 hours after the account became SSO-only, and
			// the forced-change flag would then door an account with
			// nothing to change.
			u.ResetCodeHash = ""
			u.ResetCodeExpiresAt = time.Time{}
			u.ResetCodeSpentHash = ""
			u.MustChangePassword = false
			// No local password left to recheck against HIBP (#43).
			u.BreachCheckPending = false
		}
		// Invalidates every session issued before this point, including
		// in another process -- the account's credentials just changed
		// fundamentally, so anything holding a session from before that
		// should have to come back through the IdP. True for the admin
		// too, whose password survives: a second way into the account
		// was just attached, and a session issued before that should be
		// re-made through one of them.
		//
		// Recorded in SessionsEndedAt, never PasswordChangedAt, for
		// every role (#28): the login limiter reads PasswordChangedAt as
		// the moment guesses at the old password stop counting, and a
		// link changes no password the guesses were aimed at. For the
		// same reason LoginLockedUntil is left as it is: the admin's
		// password still works, so a lockout earned by guessing at it
		// stands -- including one whose save failed and that only the
		// limiter still holds.
		u.SessionsEndedAt = now
		st.oidcIndex[key] = userID
		return nil
	})
}

// lastLoginGranularity is how stale an account's saved LastLogin may
// become before a login is worth a whole-document save -- the rule
// lastUsedGranularity (token.go) applies to a token's LastUsedAt, for
// the same reason: an hour is far finer than the question the field
// answers ("is this account still in use?"), and without it every
// login rewrites every account.
const lastLoginGranularity = time.Hour

// Authenticate verifies username/password and, on success, records
// LastLogin and returns a copy of the user. Always runs a password
// comparison (against dummyHash if the username doesn't exist) so a
// failed login takes the same time either way. The CPU-heavy Argon2id
// comparison deliberately happens with the lock released -- only the
// map/field reads and writes around it are synchronized.
//
// While an admin-issued reset code is live the code is what this
// verifies, in place of the password -- that is what lets somebody
// locked out type it into the password box and get in. Only one
// Argon2id comparison ever runs, whichever credential is in play, so a
// pending reset is not something an attacker can spot from how long a
// failed attempt took. Nothing is lost by not also trying the password:
// issuing a code replaces the stored password hash with an unmatchable
// one, so the old password is already dead.
//
// A code is spent on the login that uses it (single use): losing the
// session before completing the forced change does not lock the account
// out, since another code can be issued -- a code left live until the
// password is actually set is replayable for its full life by anyone who
// saw it, and whoever finishes first takes the account.
//
// MustChangePassword is *not* cleared here -- only setting a new
// password does that -- so the session this login goes on to create is
// still the restricted one.
//
// An account owed a breach check (BreachCheckPending, #43) is checked
// again here, once the password has verified: see recheckBreach. A hit
// returns the account with MustChangePassword set.
//
// A password hash made at another cost than the current one is replaced
// with one at the current cost once the password has verified (#153, see
// passwordSignInOnce); the returned User carries it.
func (s *Store) Authenticate(username, password string, now time.Time) (*User, error) {
	u, err := s.authenticate(username, password, now)
	if err != nil || !u.BreachCheckPending || u.MustChangePassword || s.breachCheck == nil {
		return u, err
	}
	return s.recheckBreach(u, password, now), nil
}

// testHookAuthenticateVerified, when a test sets it, runs in
// authenticate after the unlocked password check and before the write
// lock: the window a concurrent password change can land in.
var testHookAuthenticateVerified func()

// authenticate is Authenticate without the breach recheck.
func (s *Store) authenticate(username, password string, now time.Time) (*User, error) {
	s.reloadIfStale()

	s.mu.RLock()
	id, known := s.byName[usernameKey(username)]
	hash := currentDummyHash()
	viaResetCode := false
	if known {
		u := s.byID[id]
		if u.resetCodeLive(now) {
			hash, viaResetCode = u.ResetCodeHash, true
		} else {
			hash = u.PasswordHash
		}
	}
	s.mu.RUnlock()

	secret := password
	if viaResetCode {
		secret = NormaliseResetCode(password)
	}
	valid := VerifyPassword(secret, hash)
	if !known || !valid {
		return nil, ErrInvalidCredentials
	}
	if h := testHookAuthenticateVerified; h != nil {
		h()
	}
	// The password path finishes in finishPasswordSignIn, which may need
	// to hash or check again with the lock released (#153); a reset code
	// is spent below, under the lock.
	if !viaResetCode {
		return s.finishPasswordSignIn(id, hash, password, now)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Re-fetch by id rather than trusting a pointer captured above -- a
	// concurrent reloadIfStale (triggered by another in-flight request)
	// could have swapped s.byID/s.byName for entirely new maps in the
	// window since the RUnlock, which would otherwise leave this write
	// landing on an orphaned copy nothing else references.
	if _, ok := s.byID[id]; !ok {
		return nil, ErrInvalidCredentials
	}
	// Spending the code is the write that matters here: a spend that
	// only lands in memory is undone by a restart, and the code is live
	// again for whoever saw it. Refuse the login rather than honour a
	// spend nothing recorded. A missed LastLogin on an ordinary password
	// login costs nothing, so that path (passwordSignInOnce) keeps a
	// best-effort write. Nothing here is upgraded to the current hash
	// cost (#153): the code is spent, so its hash is never checked again.
	//
	// Whether the code is still live is decided inside the op, against
	// the document being saved, rather than trusted from the read above:
	// a second reset in the window between them issues a new code and
	// must kill this one, a spend that landed first must not be honoured
	// twice, and on a replay either may have come from another process.
	var spent User
	err := s.mutateLocked(func(st *storeState) error {
		u, ok := st.byID[id]
		if !ok || !u.resetCodeLive(now) || u.ResetCodeHash != hash {
			return ErrInvalidCredentials
		}
		// Kept, not dropped, until the forced change is made, so the
		// code cannot become the new password (ResetCodeSpentHash).
		u.ResetCodeSpentHash = u.ResetCodeHash
		u.ResetCodeHash = ""
		u.ResetCodeExpiresAt = time.Time{}
		u.LastLogin = now
		spent = *u
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &spent, nil
}

// errPasswordHashMoved is what passwordSignInOnce returns when the
// account's stored password hash is no longer the one the password was
// checked against. finishPasswordSignIn handles it; it never reaches a
// caller.
var errPasswordHashMoved = errors.New("gauntlet: the password hash changed while it was being checked")

// finishPasswordSignIn completes a password sign-in whose password has
// just been checked, unlocked, against hash -- the account's stored
// password hash when the check began.
//
// The password checked must still be the account's: a change or an
// admin reset that landed while it was being checked ends every session
// issued before it, and a session issued now from the old password
// would outlive that (#80). But since #153 a stored hash also moves
// when a twin sign-in, in this process or another, upgrades it to the
// current cost: the same password under a fresh salt, which must not
// refuse the twins. So a moved hash gets one more check of the password
// against the hash now stored -- a changed password still fails, an
// upgraded one passes. Once only, never a loop: a hash that moves again
// during the second check is refused, as every move was before #153,
// and the user signs in again.
func (s *Store) finishPasswordSignIn(id, hash, password string, now time.Time) (*User, error) {
	u, stored, err := s.passwordSignInOnce(id, hash, password, now)
	if !errors.Is(err, errPasswordHashMoved) {
		return u, err
	}
	// Unlocked, as the first check was: Argon2id under the write lock
	// would hold up every read and sign-in for its duration.
	if !VerifyPassword(password, stored) {
		return nil, ErrInvalidCredentials
	}
	u, _, err = s.passwordSignInOnce(id, stored, password, now)
	if errors.Is(err, errPasswordHashMoved) {
		return nil, ErrInvalidCredentials
	}
	return u, err
}

// passwordSignInOnce is one attempt at finishing a password sign-in
// checked against hash: it records LastLogin and returns a copy of the
// account. When the stored hash is no longer hash it changes nothing
// and returns errPasswordHashMoved with the hash now stored.
//
// A hash made at a cost other than the current one is replaced here
// with a fresh hash of the same password at the current cost (#153; the
// upgrade-at-next-sign-in pattern of OWASP's Password Storage Cheat
// Sheet, PHP's password_needs_rehash): the only moment the plain
// password is at hand, so the only way an old account ever reaches a
// raised cost. The hashing runs before the lock is taken -- it is slow,
// and takes one of the process-wide hash slots. The upgrade is not a
// password change: no session ends, PasswordChangedAt and the
// breach-check state stay, and no event is recorded. One that cannot
// be made -- HashPassword fails, or the save does -- leaves the old
// hash in place, in memory as well as saved, and the sign-in goes ahead
// on it; the next sign-in tries again. A right password is never
// refused over the upgrade.
//
// Accepted timing gap: after the cost is raised, a wrong password for
// an account not yet upgraded is refused a little faster than one for
// an unknown username, which is checked against dummyHash at the
// current cost. It closes as accounts sign in; equalising it would cost
// every sign-in a second hash.
func (s *Store) passwordSignInOnce(id, hash, password string, now time.Time) (*User, string, error) {
	upgraded := ""
	if hashNeedsUpgrade(hash) {
		h, err := HashPassword(password)
		if err == nil {
			upgraded = h
		} else if s.log != nil {
			s.log.Warn(fmt.Sprintf("upgrading a password hash to the current cost failed, signing in on the old one: %v", err))
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Re-fetch by id, for the same reason as the reset-code path in
	// authenticate: a reload may have swapped the maps since the check.
	u, ok := s.byID[id]
	if !ok {
		return nil, "", ErrInvalidCredentials
	}
	if u.PasswordHash != hash {
		return nil, u.PasswordHash, errPasswordHashMoved
	}
	if upgraded != "" {
		// Saved whatever lastLoginGranularity says, and not best-effort:
		// an upgrade kept only in memory would look done, so no later
		// sign-in would try it again, and a restart would lose it. On
		// any failure memory keeps the old hash, matching what is saved.
		err := s.mutateLocked(func(st *storeState) error {
			u, ok := st.byID[id]
			if !ok || u.PasswordHash != hash {
				return ErrInvalidCredentials
			}
			u.PasswordHash = upgraded
			u.LastLogin = now
			return nil
		})
		if err == nil {
			cp := *s.byID[id]
			return &cp, "", nil
		}
		if s.log != nil && !errors.Is(err, ErrInvalidCredentials) && !errors.Is(err, ErrDocumentRemoved) {
			s.log.Warn(fmt.Sprintf("upgrading a password hash to the current cost was not saved, signing in on the old one: %v", err))
		}
		// Read again: an op refused against another process's document
		// installed that document (mutateLocked), which may carry its
		// password change or its own upgrade.
		if u, ok = s.byID[id]; !ok {
			return nil, "", ErrInvalidCredentials
		}
		if u.PasswordHash != hash {
			return nil, u.PasswordHash, errPasswordHashMoved
		}
	}
	// Saved only once the saved value is more than lastLoginGranularity
	// old; otherwise held in memory, where Get and List see it, until
	// the next save of any kind carries it. Compared against the saved
	// value rather than u.LastLogin, which every login moves: against
	// that, logins less than an hour apart would never save again.
	if now.Sub(s.lastLoginSaved[id]) < lastLoginGranularity {
		u.LastLogin = now
		cp := *u
		return &cp, "", nil
	}
	s.mutateBestEffortLocked(func(st *storeState) error {
		u, ok := st.byID[id]
		if !ok || u.PasswordHash != hash {
			return ErrInvalidCredentials
		}
		u.LastLogin = now
		return nil
	})
	// Read again: a save that conflicted reloaded another process's
	// document, which may carry its password change.
	if u, ok = s.byID[id]; !ok {
		return nil, "", ErrInvalidCredentials
	}
	if u.PasswordHash != hash {
		return nil, u.PasswordHash, errPasswordHashMoved
	}
	cp := *u
	return &cp, "", nil
}

// Get returns a copy of the user with the given ID -- used to resolve a
// session's UserID back to a user on every authenticated request.
func (s *Store) Get(id string) (*User, bool) {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

// ByUsername looks up a user by username (case-insensitive) -- used by
// CLI recovery tooling to confirm an account exists before prompting for
// a new password.
func (s *Store) ByUsername(username string) (*User, bool) {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byID[s.byName[usernameKey(username)]]
	if !ok {
		return nil, false
	}
	cp := *u
	return &cp, true
}

// SetPassword replaces username's password hash -- a CLI recovery path
// needs no current password since container/host access is the trust
// anchor for that tool. Also records PasswordChangedAt (the password
// changed) and SessionsEndedAt, which is what actually invalidates any
// session issued before this reset (see User.SessionCutoff) -- a CLI
// tool runs in a different process from the live server, so it has no
// way to reach into that server's in-memory SessionStore directly.
//
// An admin reset (IssueResetCode) issued while the new password is
// being checked and hashed wins: SetPassword then saves nothing and
// returns ErrResetDuringChange.
func (s *Store) SetPassword(username, newPassword string, now time.Time) error {
	if passwordTooShort(newPassword) {
		return ErrPasswordTooShort
	}
	// The account's reset state as this change starts. The breach
	// check and the hash below take from a tenth of a second to
	// seconds, unlocked, and an admin reset issued in that time must
	// win (#80): see ErrResetDuringChange.
	s.reloadIfStale()
	s.mu.RLock()
	var resetHash, spentHash string
	if u, ok := s.byID[s.byName[usernameKey(username)]]; ok {
		resetHash, spentHash = u.ResetCodeHash, u.ResetCodeSpentHash
	}
	s.mu.RUnlock()

	breachPending, err := s.checkNewPassword(username, newPassword)
	if err != nil {
		return err
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	// After the hash, before the write, like every other write here:
	// picking up another process's writes first avoids most save
	// conflicts -- see mutate.
	s.reloadIfStale()

	// A password change that only exists in memory must not be reported
	// as done: the caller would tell its operator the old credential is
	// dead, and a restart before the next good write would prove that
	// wrong. mutate installs it only once it is saved.
	return s.mutate(func(st *storeState) error {
		u, ok := st.byID[st.byName[usernameKey(username)]]
		if !ok {
			return ErrUserNotFound
		}
		// A code issued since the read above -- live, or already spent
		// by a sign-in -- is an admin reset this change must not undo.
		// A change made from the code's own sign-in read that code as
		// spent, so it still matches.
		if u.ResetCodeHash != resetHash || u.ResetCodeSpentHash != spentHash {
			return ErrResetDuringChange
		}
		u.PasswordHash = hash
		u.PasswordChangedAt = now
		u.SessionsEndedAt = now
		// An account that has a password has a local password, by
		// definition. Stated explicitly rather than left to be derived
		// from OIDCIssuer, so a linked account (OIDC *and* a local
		// password) isn't misread as SSO-only by recovery tooling.
		u.HasLocalPassword = true
		// Setting a password ends any outstanding admin reset: the
		// account now has a credential only its owner knows, so the
		// code stops working and the forced-change gate lifts. Done
		// here, inside the store, so every path that sets a password
		// clears it rather than each caller having to remember.
		u.ResetCodeHash = ""
		u.ResetCodeExpiresAt = time.Time{}
		u.ResetCodeSpentHash = ""
		u.MustChangePassword = false
		// The breach check this password got decides the mark: a new
		// password owes a recheck only if HIBP could not answer for it.
		u.BreachCheckPending = breachPending
		// And it ends any login lockout and the count of lockouts before
		// it (#44): the guesses that caused them were at the old
		// password, and whoever set the new one should be able to use it
		// at once. The limiter drops its own count of those guesses by
		// PasswordChangedAt (see lockoutRecorder). A disabled sign-in
		// (LoginDisabledAt) stays disabled: only UnlockLogin lifts it.
		u.LoginLockedUntil = time.Time{}
		u.LoginLockoutCount = 0
		return nil
	})
}

// PasswordMatches reports whether password is the current password of
// the account with ID id. It only compares against stored hashes
// (VerifyPassword, which takes a hash slot like any other check): no
// lockout is counted, no breach check is made, nothing is recorded or
// written. It is for refusing a forced password change that sets the
// same password again, where no current password is asked for and so
// none is there to compare with. An unknown id is false.
//
// While MustChangePassword is set it is also true for the reset code
// that sign-in spent (ResetCodeSpentHash), typed with or without its
// dashes: the code was a password someone else saw, and the forced
// change exists to retire it. After an admin reset the stored password
// hash is unmatchable, so without this the code itself would pass.
func (s *Store) PasswordMatches(id, password string) bool {
	s.reloadIfStale()
	s.mu.RLock()
	u, ok := s.byID[id]
	var hash, spent string
	if ok {
		hash = u.PasswordHash
		if u.MustChangePassword {
			spent = u.ResetCodeSpentHash
		}
	}
	s.mu.RUnlock()
	if !ok {
		return false
	}
	if spent != "" && VerifyPassword(NormaliseResetCode(password), spent) {
		return true
	}
	return VerifyPassword(password, hash)
}

// List returns every account, sorted by username, with every credential
// and credential-adjacent field blanked.
func (s *Store) List() []User {
	s.reloadIfStale()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.byID))
	for _, u := range s.byID {
		// This list leaves the package on its way to an admin-facing
		// API -- see User.blankCredentials.
		cp := *u
		cp.blankCredentials()
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}
