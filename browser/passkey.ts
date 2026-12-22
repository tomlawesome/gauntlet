// passkey.ts -- the browser half of gauntlet's passkey routes (ADR-0023).
//
// What it is: one dependency-free TypeScript file holding the WebAuthn
// mechanics an app needs against gauntlet's routes (docs/api/auth.yaml):
// options JSON to browser options and credentials back to JSON, with
// fallbacks for browsers without the W3C JSON helpers; navigator.credentials
// create() and get() returning a tagged result; detection of a built-in
// authenticator and of passkey autofill, each limited to 3 seconds; the
// unknown-credential signal and the id-match rule for forgetting a
// remembered passkey; the platform kind; and the sign-in, re-authenticate
// and two-step registration flows through an injected `send`. No imports,
// no framework, no fetch, no storage and no wording: screens, words,
// transport, CSRF, error display and where a remembered id is kept belong
// to the app (docs/using.md, "The browser side of the passkey routes").
//
// Apps copy this file into their own source and must not edit their copy:
// each app's pipeline compares it byte for byte with browser/passkey.ts at
// the gauntlet version in its go.mod (ADR-0023 point 4). Fix it here, in
// gauntlet, and re-copy. Exports are only ever added within a major version
// (browser/exports.txt, ADR-0002); changes are listed in CHANGELOG.md under
// "Browser".
//
// Origin: github.com/tomlawesome/gauntlet, browser/passkey.ts.
// SPDX-License-Identifier: Apache-2.0 -- gauntlet's licence (its LICENSE
// file has the full text).

// ---- types ----------------------------------------------------------------

/** A credential descriptor as the server sends it: the id in base64url. */
export interface CredentialDescriptorJSON {
  type: string;
  id: string;
  transports?: string[];
  [key: string]: unknown;
}

/** The body of `passkeys/register/begin`: W3C `CredentialCreationOptions` JSON. */
export interface CreationOptionsJSON {
  publicKey: {
    challenge: string;
    user: { id: string; name: string; displayName: string; [key: string]: unknown };
    excludeCredentials?: CredentialDescriptorJSON[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/** The body of `login/passkey/begin`: W3C `CredentialRequestOptions` JSON. */
export interface RequestOptionsJSON {
  publicKey: {
    challenge: string;
    allowCredentials?: CredentialDescriptorJSON[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/** W3C `PublicKeyCredential` JSON, the shape gauntlet's finish routes take. */
export interface CredentialJSON {
  id: string;
  rawId: string;
  type: string;
  authenticatorAttachment?: string;
  response: Record<string, unknown>;
  clientExtensionResults: Record<string, unknown>;
}

/** createCredential's answer. `already-set-up`: the authenticator already
 * holds a passkey the options excluded (InvalidStateError). */
export type CreateResult =
  | { status: 'done'; credential: CredentialJSON }
  | { status: 'cancelled' }
  | { status: 'already-set-up' }
  | { status: 'failed'; error: unknown };

/** getCredential's answer. */
export type GetResult =
  | { status: 'done'; credential: CredentialJSON }
  | { status: 'cancelled' }
  | { status: 'failed'; error: unknown };

export interface CreateOptions {
  signal?: AbortSignal;
}

export interface GetOptions {
  signal?: AbortSignal;
  /** Ask for conditional mediation: the passkey is offered in the
   * browser's autofill list instead of a sheet. */
  autofill?: boolean;
}

export interface RegisterOptions {
  /** Sent to `register/begin`; left out when not given. */
  password?: string;
  /** Sent to `register/finish` as the passkey's label; left out when not given. */
  name?: string;
  signal?: AbortSignal;
}

/** The app's own request function: sends `body` as JSON (none when
 * undefined) to `path`, and resolves with the parsed answer or rejects with
 * the app's own error. CSRF, credentials, offline handling and error
 * mapping are the app's. */
export type Send = (method: 'POST', path: string, body?: unknown) => Promise<unknown>;

/** A flow's answer: `response` is what `send` resolved with for the finish route. */
export type SignInResult<T = unknown> =
  | { status: 'done'; response: T }
  | { status: 'cancelled' }
  | { status: 'failed'; error: unknown };

export type RegisterResult<T = unknown> =
  | { status: 'done'; response: T }
  | { status: 'cancelled' }
  | { status: 'already-set-up' }
  | { status: 'failed'; error: unknown };

/** The `unknownCredential` member of gauntlet's 401 answer. */
export interface UnknownCredential {
  rpId: string;
  credentialId: string;
}

export type PlatformKind = 'iphone' | 'ipad' | 'mac' | 'other';

// ---- browser access ---------------------------------------------------------

interface PKCStatics {
  parseCreationOptionsFromJSON?(json: unknown): PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?(json: unknown): PublicKeyCredentialRequestOptions;
  isUserVerifyingPlatformAuthenticatorAvailable?(): Promise<boolean>;
  isConditionalMediationAvailable?(): Promise<boolean>;
  signalUnknownCredential?(options: UnknownCredential): Promise<void>;
}

// Read each time, never cached: a page may load before the browser exposes
// it, and the tests swap it.
const pkc = (): PKCStatics | undefined =>
  (globalThis as unknown as { PublicKeyCredential?: PKCStatics }).PublicKeyCredential;
const nav = (): Navigator | undefined => (globalThis as unknown as { navigator?: Navigator }).navigator;

// ---- base64url --------------------------------------------------------------

function fromBase64url(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function toBase64url(data: ArrayBuffer | ArrayBufferView): string {
  // ArrayBuffer.isView first, and the buffer recognised by its tag rather
  // than instanceof, so bytes from another realm (an iframe, some web
  // views) are read rather than turned silently into nothing.
  const bytes = ArrayBuffer.isView(data)
    ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    : new Uint8Array(data);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const isBytes = (v: unknown): v is ArrayBuffer | ArrayBufferView =>
  ArrayBuffer.isView(v) || Object.prototype.toString.call(v) === "[object ArrayBuffer]";

// Extension results can hold bytes (prf, largeBlob); JSON carries them as base64url.
function bytesToJSON(v: unknown): unknown {
  if (isBytes(v)) return toBase64url(v);
  if (Array.isArray(v)) return v.map(bytesToJSON);
  if (v !== null && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = bytesToJSON(x);
    return out;
  }
  return v;
}

const descriptors = (list: CredentialDescriptorJSON[]) => list.map((c) => ({ ...c, id: fromBase64url(c.id) }));

// ---- conversion -------------------------------------------------------------

/** `register/begin`'s body to the options `navigator.credentials.create()`
 * takes (its `publicKey`). Uses the browser's own
 * `PublicKeyCredential.parseCreationOptionsFromJSON` where there is one,
 * the same conversion by hand where not. Does not modify `body`. */
export function creationOptionsFromJSON(body: CreationOptionsJSON): PublicKeyCredentialCreationOptions {
  const j = body.publicKey;
  const p = pkc();
  if (p && typeof p.parseCreationOptionsFromJSON === 'function') return p.parseCreationOptionsFromJSON(j);
  const out: Record<string, unknown> = { ...j, challenge: fromBase64url(j.challenge), user: { ...j.user, id: fromBase64url(j.user.id) } };
  if (j.excludeCredentials) out['excludeCredentials'] = descriptors(j.excludeCredentials);
  return out as unknown as PublicKeyCredentialCreationOptions;
}

/** `login/passkey/begin`'s body to the options `navigator.credentials.get()`
 * takes (its `publicKey`). Native where the browser has it, by hand where
 * not. Does not modify `body`. */
export function requestOptionsFromJSON(body: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  const j = body.publicKey;
  const p = pkc();
  if (p && typeof p.parseRequestOptionsFromJSON === 'function') return p.parseRequestOptionsFromJSON(j);
  const out: Record<string, unknown> = { ...j, challenge: fromBase64url(j.challenge) };
  if (j.allowCredentials) out['allowCredentials'] = descriptors(j.allowCredentials);
  return out as unknown as PublicKeyCredentialRequestOptions;
}

/** A credential from `create()` or `get()` as W3C JSON: the browser's own
 * `toJSON()` where there is one, the same shape by hand where not (older
 * Safari and Firefox). A missing `userHandle` or `authenticatorAttachment`
 * is left out, not sent as null. */
export function credentialToJSON(credential: PublicKeyCredential): CredentialJSON {
  const c = credential as PublicKeyCredential & { toJSON?: () => unknown };
  if (typeof c.toJSON === 'function') return c.toJSON() as unknown as CredentialJSON;
  const r = c.response as AuthenticatorResponse & Partial<AuthenticatorAttestationResponse> & Partial<AuthenticatorAssertionResponse>;
  const response: Record<string, unknown> = { clientDataJSON: toBase64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response['attestationObject'] = toBase64url(r.attestationObject);
    response['transports'] = typeof r.getTransports === 'function' ? r.getTransports() : [];
  } else {
    if (r.authenticatorData) response['authenticatorData'] = toBase64url(r.authenticatorData);
    if (r.signature) response['signature'] = toBase64url(r.signature);
    if (r.userHandle) response['userHandle'] = toBase64url(r.userHandle);
  }
  const out: CredentialJSON = {
    id: c.id,
    rawId: toBase64url(c.rawId),
    type: c.type,
    response,
    clientExtensionResults:
      typeof c.getClientExtensionResults === 'function'
        ? (bytesToJSON(c.getClientExtensionResults()) as Record<string, unknown>)
        : {},
  };
  if (typeof c.authenticatorAttachment === 'string') out.authenticatorAttachment = c.authenticatorAttachment;
  return out;
}

// ---- create / get -----------------------------------------------------------

function errorName(e: unknown): string {
  if (e === null || typeof e !== 'object') return '';
  const name = (e as { name?: unknown }).name;
  return typeof name === 'string' ? name : '';
}

// NotAllowedError: the sheet was dismissed, timed out, or the browser
// refused without saying why (Safari, without a user gesture). AbortError:
// the app's signal fired, or a new ceremony replaced this one.
const isCancel = (e: unknown) => {
  const n = errorName(e);
  return n === 'NotAllowedError' || n === 'AbortError';
};

/** Asks the browser for a new passkey for `register/begin`'s body. */
export async function createCredential(body: CreationOptionsJSON, options: CreateOptions = {}): Promise<CreateResult> {
  try {
    const request: CredentialCreationOptions = { publicKey: creationOptionsFromJSON(body) };
    if (options.signal) request.signal = options.signal;
    const c = await navigator.credentials.create(request);
    if (!c) return { status: 'cancelled' };
    return { status: 'done', credential: credentialToJSON(c as PublicKeyCredential) };
  } catch (e) {
    if (isCancel(e)) return { status: 'cancelled' };
    if (errorName(e) === 'InvalidStateError') return { status: 'already-set-up' };
    return { status: 'failed', error: e };
  }
}

/** Asks the browser for an assertion for `login/passkey/begin`'s body. With
 * `autofill`, the passkey is offered in the autofill list (conditional
 * mediation): start it on page load, abort it with `signal` before a
 * modal request. */
export async function getCredential(body: RequestOptionsJSON, options: GetOptions = {}): Promise<GetResult> {
  try {
    const request: CredentialRequestOptions = { publicKey: requestOptionsFromJSON(body) };
    if (options.signal) request.signal = options.signal;
    if (options.autofill) request.mediation = 'conditional';
    const c = await navigator.credentials.get(request);
    if (!c) return { status: 'cancelled' };
    return { status: 'done', credential: credentialToJSON(c as PublicKeyCredential) };
  } catch (e) {
    if (isCancel(e)) return { status: 'cancelled' };
    return { status: 'failed', error: e };
  }
}

// ---- detection --------------------------------------------------------------

const DETECTION_LIMIT_MS = 3000;

// Some browsers never settle these promises (seen in embedded web views), so
// no answer within the limit is "no". A rejection or a missing method is "no".
async function ask(method: 'isUserVerifyingPlatformAuthenticatorAvailable' | 'isConditionalMediationAvailable'): Promise<boolean> {
  const p = pkc();
  if (!p || typeof p[method] !== 'function') return false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), DETECTION_LIMIT_MS);
  });
  const answer = (async () => {
    try {
      return (await p[method]!()) === true;
    } catch {
      return false;
    }
  })();
  try {
    return await Promise.race([answer, late]);
  } finally {
    clearTimeout(timer);
  }
}

/** True when the device has a built-in authenticator that verifies the user
 * (Face ID, Touch ID, Windows Hello, a phone's screen lock). */
export function hasBuiltInAuthenticator(): Promise<boolean> {
  return ask('isUserVerifyingPlatformAuthenticatorAvailable');
}

/** True when the browser can offer passkeys in its autofill list. */
export function hasAutofill(): Promise<boolean> {
  return ask('isConditionalMediationAvailable');
}

// ---- unknown credential -----------------------------------------------------

/** Tells the browser the server no longer holds this passkey, so it can stop
 * offering it. Only a hint: does nothing where the browser has no such
 * method, and never throws. Pass gauntlet's `unknownCredential` member as is. */
export async function signalUnknownCredential(credential: UnknownCredential): Promise<void> {
  try {
    const p = pkc();
    if (p && typeof p.signalUnknownCredential === 'function') await p.signalUnknownCredential(credential);
  } catch {
    // The browser keeps offering it; the server keeps refusing it.
  }
}

/** Whether the passkey id the app remembered is exactly the one the server
 * reported unknown. Only then may the app forget it: forgetting on anything
 * looser loses a user's working passkey. Empty or missing is never a match. */
export function isRememberedCredential(remembered: string | null | undefined, reported: string | null | undefined): boolean {
  return typeof remembered === 'string' && remembered !== '' && remembered === reported;
}

// ---- platform kind ----------------------------------------------------------

/** The device kind, for the app's own wording. iPadOS asking for desktop
 * sites reports "Macintosh"; only its touch points tell it from a Mac. */
export function platformKind(): PlatformKind {
  const n = nav();
  if (!n) return 'other';
  const ua = typeof n.userAgent === 'string' ? n.userAgent : '';
  if (/iPhone|iPod/.test(ua)) return 'iphone';
  if (/iPad/.test(ua)) return 'ipad';
  if (/Macintosh/.test(ua)) return (n.maxTouchPoints ?? 0) > 1 ? 'ipad' : 'mac';
  return 'other';
}

// ---- flows ------------------------------------------------------------------

const SIGN_IN_BEGIN = '/api/auth/login/passkey/begin';
const SIGN_IN = '/api/auth/login/passkey';
const REAUTHENTICATE = '/api/auth/reauthenticate';
const REGISTER_BEGIN = '/api/auth/passkeys/register/begin';
const REGISTER_FINISH = '/api/auth/passkeys/register/finish';

async function assertTo<T>(send: Send, finish: string, options: GetOptions): Promise<SignInResult<T>> {
  const begin = (await send('POST', SIGN_IN_BEGIN)) as RequestOptionsJSON;
  const got = await getCredential(begin, options);
  if (got.status !== 'done') return got;
  const response = (await send('POST', finish, { assertion: got.credential })) as T;
  return { status: 'done', response };
}

/** Signs in with a passkey alone: `login/passkey/begin`, the browser, then
 * `login/passkey`. Errors `send` throws pass through untouched -- including
 * a 401 carrying `unknownCredential`, which the app hands to
 * signalUnknownCredential and isRememberedCredential. */
export function signInWithPasskey<T = unknown>(send: Send, options: GetOptions = {}): Promise<SignInResult<T>> {
  return assertTo<T>(send, SIGN_IN, options);
}

/** Resumes a timed-out session with a passkey: `login/passkey/begin`, the
 * browser, then `reauthenticate`. Errors from `send` pass through untouched. */
export function reauthenticateWithPasskey<T = unknown>(send: Send, options: GetOptions = {}): Promise<SignInResult<T>> {
  return assertTo<T>(send, REAUTHENTICATE, options);
}

/** Adds a passkey to the signed-in account: `passkeys/register/begin` (with
 * the password, when given), the browser, then `register/finish` (with the
 * name, when given). Errors from `send` pass through untouched. */
export async function registerPasskey<T = unknown>(send: Send, options: RegisterOptions = {}): Promise<RegisterResult<T>> {
  const beginBody: { password?: string } = {};
  if (options.password !== undefined) beginBody.password = options.password;
  const begin = (await send('POST', REGISTER_BEGIN, beginBody)) as CreationOptionsJSON;
  const created = await createCredential(begin, options.signal ? { signal: options.signal } : {});
  if (created.status !== 'done') return created;
  const finishBody: { credential: CredentialJSON; name?: string } = { credential: created.credential };
  if (options.name !== undefined) finishBody.name = options.name;
  const response = (await send('POST', REGISTER_FINISH, finishBody)) as T;
  return { status: 'done', response };
}
