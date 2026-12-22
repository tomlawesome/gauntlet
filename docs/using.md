# Using gauntlet in an application

This page is for the developer wiring gauntlet into an application. It
walks the steps in the order an application takes them: open the
stores, build the HTTP layer, then turn on the optional parts. Each
snippet compiles against the current API.

[README.md](../README.md) has what ships and the three things that
stay with the application (storage, logging, the clock).
[design.md](design.md) has the reasoning behind each piece.

## Open the stores

The HTTP layer needs four stores. Each one is opened by the
application, which keeps the key and the backends.

```go
key := readKeyFile() // at least persist.MinKeyBytes (32) bytes

accounts, err := persist.Encrypt(myBackendFor("accounts"), key, persist.EncryptOptions{Label: "accounts"})
store, err := gauntlet.OpenStore(accounts, gauntlet.Options{Log: logger, ProductName: "myapp"})

tokenDoc, err := persist.Encrypt(myBackendFor("tokens"), key, persist.EncryptOptions{Label: "tokens"})
tokens, err := gauntlet.OpenTokenStore(tokenDoc, gauntlet.TokenOptions{Log: logger})

sessions := gauntlet.NewSessionStore(gauntlet.MaxSessionIdle, gauntlet.MaxSessionLifetime)
limiter, err := gauntlet.NewLoginLimiter(5, time.Minute) // failed sign-ins per address before a 429
```

- **Accounts** (`OpenStore`) and **tokens** (`OpenTokenStore`) are each
  one *document*: all the data kept as a single piece of JSON, saved
  again in full after every change, through a `persist.Backend` the application implements over
  its own storage. Wrap the backend in `persist.Encrypt` so the document
  is *sealed* (encrypted) before the backend sees it. `OpenStore`,
  `OpenTokenStore` and `OpenSignInHistory` refuse a backend that would
  store the document in the clear. There is no way past that (#168).
  An unencrypted document under `persist.Encrypt` is refused too, as a
  tampered one is.
- The `Label` is not secret. It is not stored; it is checked every time
  the document is opened, so a document copied from one store into
  another will not open there instead of being read as something else.
  Use the same label every time the same store is opened.
- Two backends ship ready-made: `persist.NewEncryptedFileBackend(path,
  key)`, one sealed file, and `persist.NewMemory()` for tests.
- **Sessions** live in memory only (`NewSessionStore`): a restart signs
  everyone out. The two arguments are how long a session may sit unused
  and the longest a session may last in total. `gate.New` refuses a
  store with an idle time over `gauntlet.MaxSessionIdle` (one hour) or a
  total lifetime over `gauntlet.MaxSessionLifetime` (a day).
- **The login limiter** (`NewLoginLimiter`) allows 5 failed attempts per
  minute (the numbers passed in) for each client address and for each
  account, then refuses more. It also guards the setup code, so repeated
  guesses are turned away and a guess costs the server nothing but a
  comparison.

An empty accounts store announces a one-time setup code: it logs it, or
hands it to `Options.OnSetupCode`. Whoever creates the first account
must type it in; the HTTP layer checks it before `Register`, and the
first account is always the admin.

### Changing the key

Open the stores with a `persist.Keyring` instead of one key. The first
key is the *current* key: every save is sealed under it. Any other keys
are *read-only*: they only open what they sealed before.

```go
keys, err := persist.NewKeyring(newKey, oldKey) // current first, then read-only
accounts, err := persist.EncryptWithKeys(myBackendFor("accounts"), keys, persist.EncryptOptions{Label: "accounts"})
// or, for a file: persist.NewEncryptedFileBackendWithKeys(path, keys)
```

Every save re-seals the whole document under the current key. To
change the key:

1. Make the new key: at least 32 bytes from a secure random source.
   Give it to every running copy of the application as a read-only
   key, next to the old one, which stays current.
2. Once every copy has it, make the new key current and the old one
   read-only.
3. Call `Reseal` on each store (accounts, tokens, and the sign-in
   history if you keep one). It re-seals a document still under the
   old key and returns true; it writes nothing and returns false once
   the document is under the current key. When every store returns
   false, live data no longer needs the old key.
4. Drop the old key. Keep a copy while any backup sealed under it may
   still be needed: a backup only opens with the key that sealed it.

Step 1 matters when several copies run at once. A copy that does not
have the new key cannot open what another copy sealed with it.

A document sealed under a key the application no longer has cannot be
opened, so every account and token in it is lost. The error says which
key it needs: `persist.ErrUnknownKey`, with the key id that
`persist.KeyID` gives for each key file. `persist.Encrypt(backend, key,
opts)` is still there; it is a keyring of one key.

From this release, the first save of each store writes a new envelope
(version 2) that older gauntlet releases, and mikroview, refuse to open.
Going back to an older release means restoring a copy taken before the
upgrade.

### Refuse old copies of a document

Anyone who can write the storage, without the key, can put back an
older sealed copy of a document. A running store refuses it. After a
restart it is accepted, unless one of these two steps shuts it out
(ADR-0022).

**The seal-version floor.** A copy written before the move to envelope
version 2 can be refused for good. Do it in two releases:

1. In one release, call `Reseal` on every store at start. Every store
   is then version 2 from that start.
2. In a later release, build the keyring with a floor:

   ```go
   keys, err := persist.NewKeyring(key)
   // handle err
   keys, err = keys.RequireSealVersion(2)
   ```

   A version 1 document is then refused with `persist.ErrSealTooOld`,
   through `persist.Open` inside a `*persist.StartupError`. Nothing is
   written. `Reseal` through this keyring is refused the same way, so
   to re-seal a version 1 document the floor comes off first.

Never do both in the first release. A version 1 copy put back before
that restart would be re-sealed and accepted. Pass the literal `2`:
gauntlet does not export the version it writes, so a later gauntlet
does not raise your floor on its own. The floor is off unless you set
it. A later release will drop version 1 reading and the option
together (#170).

**Changing the key as a cut-off.** A version 2 copy sealed under a key
you still hold opens after a restart. After a change that must not be
undone, such as an admin removed for cause or a token revoked after a
leak, change the key (the steps above) and drop the old one. Every
copy made before that, backups included, is then refused. Keep the old
key offline for a restore you mean.

**Restoring a backup.** Stop the service first.

- A copy sealed under a key you have dropped: add that key back as
  read-only.
- A copy from before version 2, with the floor set: `Reseal` through
  the floored keyring is refused, so start once without the floor, call
  `Reseal`, then set the floor again. If you want this
  without a rebuild, make the floor a setting of your own.

These steps are for a copy you put back yourself. One you did not put
back is refused for a reason: restore the newer copy, and check who can
write the storage.

### Password checks

Every new local password is checked before it is set, and refused if it
is:

- too short, or the username or product name (`Options.ProductName`)
  with different capitals, punctuation anywhere, or digits added at the
  start or end
- on the common-password list (`Options.PasswordBlocklist`; by default
  the one built into the release, `blocklist.Embedded()`)
- in Have I Been Pwned (HIBP)'s list of passwords from data breaches,
  when the application opts in -- it is an outbound call, so gauntlet never makes it unasked:

```go
hibp, err := blocklist.NewPwnedChecker(blocklist.PwnedConfig{}) // only a 5-character hash prefix leaves the process
store, err := gauntlet.OpenStore(accounts, gauntlet.Options{
	Log: logger, ProductName: "myapp", BreachCheck: hibp,
})
```

If HIBP cannot be reached, the password is accepted, since it already
passed the common-password list, and is checked with HIBP again at the
account's next sign-in; if it is found there, the person must choose a
new password. See [design.md](design.md) §1.3 and
[ADR-0007](adr/0007-common-password-list.md) for how the list is kept
fresh.

## Build the HTTP layer

`gauntlet/gate` (the gate package) is the HTTP layer. `gate.New` builds
it from a `Config` and the stores above (`Deps`):

```go
g, err := gate.New(gate.Config{
	CookieName:      "myapp_session",
	SecureCookie:    tlsOn, // the app knows whether TLS terminates in front of it
	CSRFHeaderValue: "myapp",
	ProductName:     "myapp",
	ClientIP:        func(r *http.Request) string { return r.RemoteAddr },
	AdminPasskey:    gate.AdminPasskeyOptional, // or gate.AdminPasskeyRequired; there is no default
	Log:             logger,
}, gate.Deps{Users: store, Sessions: sessions, Tokens: tokens, Limiter: limiter})

mux := http.NewServeMux()
mux.Handle("/api/auth/", g.Routes())
mux.Handle("/api/tokens", g.Routes())
mux.Handle("/api/tokens/", g.Routes())
mux.Handle("/", myApp)
handler := g.Protect(mux) // serve this
```

- `Protect` is the `net/http` middleware. It checks the cross-site
  request forgery (CSRF) header on every request that changes data (any
  method except GET and HEAD, such as POST, PUT, PATCH or DELETE), then
  the session cookie, before a request reaches the application. A
  request with a bearer token skips the CSRF and cookie checks and goes
  to the handler for its token kind (see `g.Handle` below). Mount `Routes` behind the same `Protect` that
  guards the rest of the application: `Routes` does not call it itself.
- `Routes` serves the `/api/auth/*` and `/api/tokens` routes.
  [api/auth.yaml](api/auth.yaml) describes every one and
  [api/errors.md](api/errors.md) every error body.
- `CSRFHeaderValue` is required: the frontend sends it as
  `X-Requested-With` on every request that changes data, and an empty value would
  let a missing header pass.
- `ProductName` is required: it names the deployment in the URI an
  authenticator app scans, and no password may be it.
- `ClientIP` is required: it works the client address out from the
  request, because only the application knows which proxies to trust.
  The login limiter and every audit record use it.
- `SecureCookie` false logs one warning at start-up and sends the
  session cookie over plain HTTP; set it true wherever TLS terminates.
- `AdminPasskey` is required, and has no default: say whether every
  admin account must hold a passkey (see "Every admin holds a passkey"
  below). `New` refuses to start while it is unset.
- `New` returns an error if a store or the CSRF value is missing,
  instead of building a gate that crashes on its first request.
- API tokens reach the application only through handlers registered
  with `g.Handle(kind, handler)`; a bearer token of an unregistered kind
  is refused. `g.Exempt(paths...)` adds paths reachable without a
  session.

### Long-lived responses

`Protect` checks a request once, when it arrives. A response held open
for a long time -- a server-sent event stream, a websocket -- would
otherwise never hear that its session ended: a sign-out, "sign out
everywhere", a password change, a deleted account. Re-check it on the
stream's own keepalive tick with `g.StillSignedIn(r)`, and end the
stream when it refuses:

```go
func events(w http.ResponseWriter, r *http.Request) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if err := g.StillSignedIn(r); err != nil {
				var refused *gate.Refusal
				if errors.As(err, &refused) {
					// The same reason the next ordinary request gets:
					// 401 sign-in-required, 403 must-enrol-factor, ...
					fmt.Fprintf(w, "event: ended\ndata: %d %s\n\n", refused.Status, refused.Class)
				}
				return
			}
			// write the keepalive or the next event
		}
	}
}
```

- `StillSignedIn` is `Protect`'s own decision -- the same cookie or
  bearer token, the same rules, the same doors, against the request's
  own path -- so it refuses exactly what `Protect` would refuse now.
  Pass it the request as `Protect` saw it: middleware that rewrites the
  path in between (`http.StripPrefix`) changes which `Exempt` paths and
  doors it matches.
- The check never keeps a session awake. It does not slide the
  session's expiry or move a token's last-used time, revokes nothing
  and logs none of `Protect`'s refusals, so a tab left open on a stream
  signs out at the idle limit you gave `NewSessionStore` (at most an
  hour), like any other, not at its maximum lifetime (the second
  argument, at most a day).
- `gate` runs no timer: the call is the application's to make, from
  the tick it already has.
- An `Exempt` path is admitted whatever its cookie says, as `Protect`
  admits it, so a stream that must be re-checked must not be exempt.

For an ordinary request the application makes on its own, such as a
dashboard polling every 30 seconds, wrap the route in
`g.ProtectBackground(handler)` instead of `g.Protect(handler)`. It
refuses exactly what `Protect` refuses and serves the rest, but it does
not slide the session's expiry or move a token's last-used time, so an
untouched tab still signs out at the idle limit (#126, ADR-0018). The
application decides which routes are background; gate does not guess.

### Audit and logs

- gate sends each completed sign-in, each failed one, and each one the
  unusual-sign-in rules refuse to `Config.Audit` as one record: who acted, what happened (`user.login`,
  `user.login_failed`, `user.login_refused`, `account.locked` and so
  on), which account it concerned, and a detail line that includes the
  client address. nil means no audit.
- An attempt the login limiter turns away (too many attempts, or the
  account is locked or disabled) is not an audit record. It is a warning
  line on `Config.Log`, and it appears in the sign-in history if you
  keep one (see "Keep a sign-in history" below).
- A request gate refuses -- rate-limited, missing its CSRF header,
  lacking the role -- is a warning line on `Config.Log`, at most one a
  minute for each kind of refusal and client address. nil discards it.

### Single sign-on and passkeys

Both are optional, and both answer 404 on their routes until wired:

- **OIDC (OpenID Connect, sign-in through an outside service such as
  Google).** Set `Deps.OIDC` (from `oidc.New`) and `Deps.OIDCState`
  (from `oidc.NewStateCodec`); `New` refuses `OIDC` without
  `OIDCState`. `Deps.OIDCPolicy`
  can map the provider's groups to roles
  ([ADR-0013](adr/0013-sso-group-roles.md)).
- **Passkeys.** Set `Deps.Passkeys` to a `passkey.RelyingParty`, built
  by `passkey.New` from the application's public URL
  ([ADR-0004](adr/0004-passkey-ceremony.md)). Write the public URL
  as people type it: the host's case, a `:443` on https and any path
  do not matter, since the origin and relying-party ID are taken in the
  form a browser sends (lower-case host, default port left out). A
  public URL passkeys cannot work on is not a startup error: `Status`
  reports `unset` (none set), `ip` (an IP address), `insecure` (plain
  http anywhere but `localhost`) or `host-refused` (a one-word host
  such as `nas`, a name ending in a dot, or an internationalised name
  not written in its `xn--` form), and `StatusReason` says why in a
  sentence for the log. `Config.PasskeySignIn`
  then also offers signing in with a passkey alone
  ([ADR-0012](adr/0012-passkey-alone-sign-in.md)). An application that
  never imports `gauntlet/passkey` does not pull in the WebAuthn
  (browser passkey standard) library.

### Tell the browser to forget a removed passkey

With passkey sign-in on, a browser keeps offering a passkey its owner
has removed, and every try is refused. gauntlet can tell you when this
has happened, so the frontend can tell the browser to stop.

- **When it happens.** Someone signs in with a passkey that names one of
  this application's accounts, but that account holds no passkey with
  that ID (usually because its owner removed it).
- **What gauntlet does.** The `401` from `POST /api/auth/login/passkey`
  carries an `unknownCredential` field (#92,
  [errors.md](api/errors.md#invalid-credentials)). The same happens at
  `POST /api/auth/reauthenticate`, when the refused passkey names the
  timed-out session's own account and that account holds no passkey
  with that ID, so the resume prompt can drop it too.
- **What you do.** Pass the value of that field, unchanged, to
  `PublicKeyCredential.signalUnknownCredential()`, and the browser or
  password manager drops the passkey from its list.

- Check the call exists first, with
  `if (PublicKeyCredential.signalUnknownCredential)`: as of 2026-10,
  Chrome and Edge 132 and later have it, Safari has announced it, and
  Firefox does not.
- Where it is missing, show the refusal as usual and suggest removing
  the passkey by hand in the browser's or password manager's settings,
  then signing in another way.
- The browser deletes the passkey for good. So gauntlet reports a
  passkey as unknown only when the account holds no passkey with that
  ID, never when it still holds it, even if that passkey cannot sign in
  here today.

Passkeys are scoped to the hostname, not the port or path. Two
applications on one hostname, on two ports or two paths, or anything on
`localhost`, each see the other's passkeys in the browser's chooser.

- A passkey from a sibling application is refused but not reported as
  unknown, so the browser keeps it. gauntlet reports only a passkey
  presented with one of its own account IDs.
- If you copy one application's user store into another on the same
  hostname, the IDs match, and each application will tell the browser
  to delete the other's passkeys. Never do this. One hostname per
  application is simplest.
- A deleted account's passkeys are never reported either, since its ID
  names no account any more. Tell that person to remove them from their
  password manager.

### The browser side of the passkey routes

gauntlet ships the browser half of its passkey routes as one file,
`browser/passkey.ts` ([ADR-0023](adr/0023-browser-half-of-the-passkey-routes.md),
#179). It has no imports, no framework, no `fetch`, no storage and no
wording, so it fits any frontend built with TypeScript.

**Copy it, and never edit the copy.** Commit it into your frontend's
source (for example `frontend/src/lib/passkey.ts`) and bundle it as your
own code. The gauntlet version in your `go.mod` is its only version: a
fix lands in gauntlet and reaches you as a re-copy when you bump that
version. Make your pipeline fail when the copy differs, from the
directory holding your `go.mod`:

```sh
cmp "$(go list -m -f '{{.Dir}}' github.com/tomlawesome/gauntlet)/browser/passkey.ts" frontend/src/lib/passkey.ts
```

Re-copy it with `install`, which also makes the copy writable (the
module cache's own is read-only):

```sh
install -m 644 "$(go list -m -f '{{.Dir}}' github.com/tomlawesome/gauntlet)/browser/passkey.ts" frontend/src/lib/passkey.ts
```

Changes to the file are listed in
`CHANGELOG.md` under "Browser"; its exports are only ever added within
a major version (`browser/exports.txt`).

**What each export does.** Every layer can be used alone, so an
application with its own flow takes only what it needs.

- `creationOptionsFromJSON(body)` and `requestOptionsFromJSON(body)`:
  turn the body of `passkeys/register/begin` or `login/passkey/begin`
  into the options `navigator.credentials.create()` or `get()` takes.
  They use the browser's own `PublicKeyCredential.parse...FromJSON`
  where it exists and do the same base64url conversion by hand where it
  does not (older Safari and Firefox). The body is not modified.
- `credentialToJSON(credential)`: the credential the browser returned,
  as the W3C JSON the finish routes take; the browser's `toJSON()` where
  it exists, the same shape by hand where not. A missing `userHandle` is
  left out, not sent as null.
- `createCredential(body, { signal })` and
  `getCredential(body, { signal, autofill })`: convert, ask the browser,
  and answer a tagged result (below). `autofill: true` asks for
  conditional mediation, so the passkey is offered in the username
  field's autofill list; start it when the page loads and abort it with
  `signal` before starting a modal request.
- `hasBuiltInAuthenticator()` and `hasAutofill()`: whether the device
  has a built-in authenticator that verifies the user (Face ID, Touch
  ID, Windows Hello, a phone's screen lock), and whether the browser
  can offer passkeys in autofill. A missing method, a rejection or no
  answer within 3 seconds is `false`, so nothing waits on a browser
  that never answers.
- `signalUnknownCredential(unknownCredential)`: pass the
  `unknownCredential` member of a `401` unchanged (see "Tell the
  browser to forget a removed passkey" above). It does nothing where the
  browser lacks the call, and never throws.
- `isRememberedCredential(remembered, reported)`: true only when the id
  you remembered is exactly the reported one; empty or missing is never
  a match. Forget your remembered id only then: a looser test loses a
  user's working passkey. Store `credential.id` exactly as the browser
  gives it (base64url, no padding); any other form never matches.
- `platformKind()`: `iphone`, `ipad`, `mac` or `other`, for your own
  wording. An iPad asking for desktop sites reports "Macintosh"; its
  touch points tell it apart.
- `signInWithPasskey(send, { signal, autofill })`,
  `reauthenticateWithPasskey(send, { signal, autofill })` and
  `registerPasskey(send, { password, name, signal })`: the whole flow.
  Sign-in and re-authentication call `login/passkey/begin`, ask the
  browser, then send `{ assertion }` to `login/passkey` or
  `reauthenticate`. Registration sends `{ password }` (left out when not
  given) to `passkeys/register/begin`, asks the browser, then sends
  `{ credential, name }` (`name` left out when not given) to
  `register/finish`. `send(method, path, body)` is your own request
  function: it sends the body as JSON with your CSRF header and cookies,
  resolves with the parsed answer and rejects with your own error. An
  error `send` throws passes through untouched, a `401` carrying
  `unknownCredential` included; nothing is sent to a finish route
  unless the browser produced a credential.

**The tagged results.** `createCredential` and `registerPasskey` answer
one of `{ status: 'done', ... }`, `{ status: 'cancelled' }`,
`{ status: 'already-set-up' }` or `{ status: 'failed', error }`;
`getCredential` and the two sign-in flows have no `already-set-up`.

- `done`: `credential` (the JSON) from `createCredential` and
  `getCredential`; `response` (what `send` resolved with for the finish
  route) from the flows.
- `cancelled`: the browser's `NotAllowedError` or `AbortError` -- the
  sheet was dismissed or timed out, or your signal fired. Not an error:
  show nothing, or offer the password.
- `already-set-up`: `InvalidStateError` on create -- the authenticator
  already holds a passkey for this account, which the options excluded.
- `failed`: anything else, with the browser's own `error`.

**What the application still owns.** Every screen and all wording,
including whether to say "Face ID", "Touch ID" or "passkey"; transport,
CSRF, offline handling and error display, all inside `send`; where the
remembered passkey id is kept, and when to forget it; the name a new
passkey is given. Not yet in the file: step-up, and the passkey list,
rename and delete calls. gauntlet tests the file with Node's test runner
and fakes for the browser; a real browser is not run here, so your own
browser tests (for example Playwright with Chromium's virtual
authenticator) still cover it in your application.

### Every admin holds a passkey

`Config.AdminPasskey` says whether every admin account must hold a
passkey ([ADR-0015](adr/0015-every-admin-holds-a-passkey.md), #82).
There is no default: you choose, so the rule is never on or off by
accident.

- `gate.AdminPasskeyRequired`: an admin who holds no passkey that works
  at this site's address is blocked from nearly everything (`403`,
  `X-Auth-Gate: must-enrol-passkey`) until they register one. The block
  still lets them do that, or they could never get past it. An
  authenticator app alone does not lift it. Use this
  wherever the application is served over https on a domain name and
  sets `Deps.Passkeys`. `New` refuses to start with it if
  `Deps.Passkeys` is nil, or if the public URL is missing, is an IP
  address, uses plain http on any host except `localhost`, or has a host
  name passkeys refuse (`host-refused`) -- browsers
  cannot make a passkey for any of those, so the block could never
  lift. Plain http on
  `localhost` is accepted, as browsers accept it, for development.
- `gate.AdminPasskeyOptional`: admins may hold any second factor, as
  every other account may. Use this for an application reached over
  plain http (anywhere but `localhost`) or by IP address, or one that
  wires no passkeys.

`New` logs the choice at start-up ("gate: admin passkey rule:
required"). Users and viewers are never affected.

**Upgrading to v0.3.0 or later from an earlier version.** Add the
`AdminPasskey` setting to your `gate.Config` before you upgrade; without
it the application will not start. If you choose `AdminPasskeyRequired`,
have each admin register a passkey before upgrading: an admin without
one is blocked at their next request after the upgrade and has to
register one there. A browser that cannot make a passkey cannot get past
the block; use another. The one-time setup code and the other emergency
codes (unlock and escape) that the server writes to its log still work
as before.

### Step-up on your own routes

An application's own sensitive action can demand what granting the
admin role demands: the caller's password and a current second factor
on the request itself (#133,
[ADR-0017](adr/0017-application-step-up.md)). Embed `gate.StepUpProof`
in the route's body and call `Gate.StepUp`:

```go
type certRequest struct {
    gate.StepUpProof // password, plus exactly one of code or assertion
    // the route's own fields, if any
}

func (s *server) mintCertificate(w http.ResponseWriter, r *http.Request) {
    var req certRequest
    if err := decodeStrict(r, &req); err != nil { /* 400 */ return }
    // validate the route's own fields first
    if !s.gate.StepUp(w, r, req.StepUpProof) {
        return // refusal already written
    }
    // act, and audit naming gate.UserFromContext(r).Username
}

mux.Handle("POST /api/admin/crowdsec/certificate",
    gate.RequireRole(gauntlet.RoleAdmin, http.HandlerFunc(s.mintCertificate)))
```

- The proof is this request: there is no stored proof and no window to
  set. Each TOTP code is accepted once, a recovery code is burnt, and a
  passkey ceremony is single-use.
- The caller needs an enrolled second factor: an authenticator app,
  recovery codes or a passkey. With a password and none of those, every
  try is a 401 `invalid-credentials` that uses up the re-check budget, so
  send such a caller to enrol a factor before offering the action.
- Step up last. Validate your own fields before `StepUp`, so a recovery
  code is never spent on a request you then refuse.
- For a passkey, the frontend calls `POST
  /api/auth/step-up/passkey/begin`, passes the options to
  `navigator.credentials.get()`, and puts the credential JSON in
  `assertion`. The ceremony cookie `gate_passkey_stepup` is sent on
  every path, so your route receives it.
- Refusals use the existing classes ([errors](api/errors.md)): 401
  `sign-in-required` with no session (a bearer-token or `Exempt`
  request), 409 `conflict` for an account with no local password, 400
  `invalid-request` for an incomplete proof, 401 `invalid-credentials`
  for a wrong answer, 401 `step-expired` for a dead passkey ceremony
  (begin again), and 429 `rate-limited` once the account's re-check
  budget, shared with gauntlet's own routes, is spent.
- Gauntlet audits the failures; the action that follows is yours to
  audit. The body carries the password, so never log request bodies or
  headers on these routes.

## Recovery codes

Each account with a second factor holds ten single-use recovery codes.
The first set is shown when the person first adds a second factor
(authenticator app or passkey), and goes live
only when the person confirms they have saved it
(`POST /api/auth/recovery-codes/confirm`).

A person can ask for a new set at any time
(`POST /api/auth/recovery-codes`; the person must enter their password,
and an account with no local password is refused with `409`).
Regenerating
replaces the old set at once, as GitHub, Google, Microsoft, 1Password
and Dropbox do:

- The new codes are in the reply and nowhere else. Show them on that
  page, and give the person a way to save them.
- The old set stops working the moment that reply is produced.
- A person who missed the new codes (a dropped connection, a closed
  page) regenerates again. There is no way to show the same codes twice.
- Tell the person "your previous recovery codes no longer work", on the
  page that shows the new ones and, if you send mail, in the message for
  `gate.NoticeRecoveryCodesRegenerated` (see the next section).

## Tell the account's owner

gauntlet sends no mail itself. To tell an account's owner that
something happened to their account -- a password reset, a second
factor added or removed, a lockout, an admin signing them out
everywhere (`POST /api/auth/users/{id}/logout-all`), an unusual
sign-in, an admin allowing their next sign-in from a new browser or
place (`POST /api/auth/users/{id}/allow-sign-in`), a role change, an
API token about to expire -- set
`Config.Notices`. It is called with one `AccountNotice` per event: the
event's `Kind`, the account, and a detail for that kind.

```go
type mailNotifier struct{ mail *myapp.Mailer; users *myapp.Directory }

func (m mailNotifier) AccountEvent(ctx context.Context, n gate.AccountNotice) error {
	to, ok := m.users.EmailFor(n.Username) // the app maps the account to an address
	if !ok {
		return nil // nobody to tell
	}
	switch n.Kind {
	case gate.NoticeSessionsEnded:
		return m.mail.Send(ctx, to, "You were signed out",
			fmt.Sprintf("An administrator (%s) signed you out of %d sessions. Reason: %s", n.By, n.SessionsEnded.Ended, n.SessionsEnded.Reason))
	}
	return nil // the other kinds: see gate.NoticeKind
}

g, err := gate.New(gate.Config{ /* ... */ Notices: mailNotifier{mail, users}}, deps)
```

- It is called after the response that caused it, in its own goroutine,
  with a context that ends after 10 seconds.
- API-token expiry notices are the exception: they are sent only when
  the application calls `g.SweepTokens(ctx, time.Now())` once a day,
  and that call waits for each notice (up to 10 seconds) rather than
  sending it in the background.
- An error or panic is logged and never changes that response.
- `Reason` may be empty: the message should still say an administrator
  signed them out.
- The older `Config.Notify`, which heard about sign-outs only, still
  works but is deprecated; `New` refuses a `Config` with both set.

## Keep a sign-in history

To give admins a sign-in history (`GET /api/auth/sign-ins`), open a
third document beside the accounts and tokens ones, sealed under its
own label, and close it at shutdown so its last rows are saved:

```go
signInDoc, err := persist.Encrypt(myBackendFor("signins"), key, persist.EncryptOptions{Label: "signins"})
signIns, err := gauntlet.OpenSignInHistory(signInDoc, gauntlet.SignInHistoryOptions{Log: logger}) // MaxRows 0: the newest 10,000
defer signIns.Close()
g, err := gate.New(cfg, gate.Deps{ /* ... */ SignIns: signIns})
```

- Leave `Deps.SignIns` nil and the route answers 404; the audit records
  are written either way.
- Rows are saved a few seconds after they arrive, not one by one, so
  `Close` matters: it stops the writer and saves once more.
- [ADR-0006](adr/0006-sign-in-history.md) has what each row holds.

## Record the sign-in country

To record which country each sign-in came from, run a `geoip.Manager`
using the country-data provider and key (an IPinfo access token, or a
MaxMind account ID and licence key) that whoever runs your app has
chosen, and pass its `Country`:

```go
countries, err := geoip.New(geoip.Config{Source: geoip.SourceIPinfo, IPinfo: geoip.IPinfoKey{Token: token}, Dir: dataDir + "/geoip", Log: logger})
go countries.Run(ctx) // checks daily; Close it once Run has returned
g, err := gate.New(gate.Config{ /* ... */ Country: countries.Country}, deps)
```

- Lookups happen in a file kept on the server; no address is sent
  anywhere. The only request out is the daily check for a new file.
- The application credits the provider wherever it shows the country:
  both providers require it, and gauntlet has no page of its own.
- Leave `Dir` out of backups: it is the provider's public data,
  downloaded again on demand.
- [geoip.md](geoip.md) has the provider accounts, the credit wording
  each asks for, and the city-level file needed to spot sign-ins from
  places too far apart to have been reached in the time between them.

## Faster tests

A real password hash costs 64 MiB and three passes, which adds up once
every test account has a password. Make your tests' hashes cheap from
`TestMain`:

```go
func TestMain(m *testing.M) {
	gauntlettest.UseCheapPasswordHashes(m)
	os.Exit(m.Run())
}
```

It lasts for the whole test process and has no off switch. It panics
outside a test binary, and a real server refuses any hash below 64 MiB
and three passes, so a cheap hash cannot reach production (ADR-0020).

## Runnable examples

Checked examples for `OpenStore`, `NewSessionStore`, `OpenTokenStore`,
`NewLoginLimiter`, `persist.NewMemory` and `persist.Encrypt` are in
[example_test.go](../example_test.go) and
[persist/example_test.go](../persist/example_test.go). Read them with
`go doc github.com/tomlawesome/gauntlet` or on
[pkg.go.dev](https://pkg.go.dev/github.com/tomlawesome/gauntlet) once
this module is published there.
