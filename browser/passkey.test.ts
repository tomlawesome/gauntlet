// Tests for browser/passkey.ts (ADR-0023). Run: node --test 'browser/*.test.ts'
// Fakes are hand-written and installed on globalThis per test. Timers:
// node:test's mock.timers (setTimeout) stands in for the 3 s detection limit.
// Not testable without a real browser: that a real authenticator's output has
// these shapes (the apps' Playwright runs cover that).
import { test, describe, beforeEach, afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import * as passkey from './passkey.ts';

const here = new URL('.', import.meta.url);
const fixture = (n: string): any => JSON.parse(readFileSync(new URL('testdata/' + n, here), 'utf8'));
const registerBegin = fixture('register-begin-response.json');
const signinBegin = fixture('signin-begin-response.json');
const registerCredential = fixture('register-finish-request.json').credential;
const signinAssertion = fixture('signin-request.json').assertion;

const b64u = (a: Uint8Array | ArrayBuffer): string => Buffer.from(a as any).toString('base64url');
const unb64u = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64url'));
const CHALLENGE = Uint8Array.from([251, 255, 191, 0, 1, 2, 3, 250, 251, 252, 253, 254, 255, 62, 63, 64]);
const USER_ID = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
const EXCLUDE_ID = Uint8Array.from([255, 254, 253, 252, 251, 250, 249, 248]);
const RAW_ID = Uint8Array.from([200, 201, 202, 203, 204, 205, 206, 207, 208, 209]);
const ab = (u: Uint8Array): ArrayBuffer => u.slice().buffer as ArrayBuffer;

// Bytes -> {hex}, recursively, so BufferSource kinds compare equal.
function norm(v: any): any {
  if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
    const u = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    return { hex: Buffer.from(u).toString('hex') };
  }
  if (Array.isArray(v)) return v.map(norm);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, norm(x)]));
  return v;
}
const hex = (u: Uint8Array) => ({ hex: Buffer.from(u).toString('hex') });

// ---- fakes -------------------------------------------------------------
type Fakes = {
  native?: boolean; // parse*FromJSON present
  toJSON?: boolean; // used by makeCredential
  ua?: string;
  touch?: number;
  create?: (o: any) => Promise<any>;
  get?: (o: any) => Promise<any>;
  platform?: () => Promise<boolean>;
  conditional?: () => Promise<boolean>;
  signal?: ((a: any) => Promise<void>) | null; // signalUnknownCredential
  noPKC?: boolean;
};
const saved: Record<string, PropertyDescriptor | undefined> = {};
function install(f: Fakes = {}) {
  const calls = { create: [] as any[], get: [] as any[], signal: [] as any[], parseC: 0, parseR: 0 };
  const dec = (s: string) => unb64u(s);
  const PKC: any = {};
  if (f.native) {
    PKC.parseCreationOptionsFromJSON = (j: any) => {
      calls.parseC++;
      return { ...j, challenge: dec(j.challenge), user: { ...j.user, id: dec(j.user.id) },
        excludeCredentials: (j.excludeCredentials ?? []).map((c: any) => ({ ...c, id: dec(c.id) })) };
    };
    PKC.parseRequestOptionsFromJSON = (j: any) => {
      calls.parseR++;
      const r: any = { ...j, challenge: dec(j.challenge) };
      if (j.allowCredentials) r.allowCredentials = j.allowCredentials.map((c: any) => ({ ...c, id: dec(c.id) }));
      return r;
    };
  }
  if (f.platform) PKC.isUserVerifyingPlatformAuthenticatorAvailable = f.platform;
  if (f.conditional) PKC.isConditionalMediationAvailable = f.conditional;
  if (f.signal) PKC.signalUnknownCredential = async (a: any) => { calls.signal.push(a); return f.signal!(a); };
  const nav = {
    userAgent: f.ua ?? 'Mozilla/5.0 (X11; Linux x86_64) Chrome/130',
    maxTouchPoints: f.touch ?? 0,
    credentials: {
      create: async (o: any) => { calls.create.push(o); return f.create ? f.create(o) : null; },
      get: async (o: any) => { calls.get.push(o); return f.get ? f.get(o) : null; },
    },
  };
  for (const k of ['navigator', 'PublicKeyCredential']) saved[k] = Object.getOwnPropertyDescriptor(globalThis, k);
  Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true, writable: true });
  if (f.noPKC) delete (globalThis as any).PublicKeyCredential;
  else Object.defineProperty(globalThis, 'PublicKeyCredential', { value: PKC, configurable: true, writable: true });
  return calls;
}
function restore() {
  for (const k of ['navigator', 'PublicKeyCredential']) {
    if (saved[k]) Object.defineProperty(globalThis, k, saved[k]!);
    else delete (globalThis as any)[k];
  }
  mock.timers.reset();
}
afterEach(restore);

// A registration credential made of the fixture's fixed bytes. With native
// toJSON it answers the fixture; without, only the raw W3C attributes.
function regCredential(withToJSON: boolean): any {
  const r = registerCredential.response;
  const c: any = {
    id: registerCredential.id, type: 'public-key', rawId: ab(RAW_ID), authenticatorAttachment: 'platform',
    response: { clientDataJSON: ab(unb64u(r.clientDataJSON)), attestationObject: ab(unb64u(r.attestationObject)),
      getTransports: () => r.transports },
    getClientExtensionResults: () => ({ credProps: { rk: true } }),
  };
  if (withToJSON) c.toJSON = () => registerCredential;
  return c;
}
function assertionCredential(withToJSON: boolean, userHandle: Uint8Array | null = USER_ID): any {
  const r = signinAssertion.response;
  const c: any = {
    id: signinAssertion.id, type: 'public-key', rawId: ab(RAW_ID), authenticatorAttachment: 'platform',
    response: { clientDataJSON: ab(unb64u(r.clientDataJSON)), authenticatorData: ab(unb64u(r.authenticatorData)),
      signature: ab(unb64u(r.signature)), userHandle: userHandle ? ab(userHandle) : null },
    getClientExtensionResults: () => ({}),
  };
  if (withToJSON) c.toJSON = () => signinAssertion;
  return c;
}
const domErr = (name: string) => new DOMException('x', name);

// ---- exports -----------------------------------------------------------
describe('exports', () => {
  test('fixture bytes match the literals the tests use', () => {
    assert.equal(registerBegin.publicKey.challenge, b64u(CHALLENGE));
    assert.equal(registerBegin.publicKey.user.id, b64u(USER_ID));
    assert.equal(registerBegin.publicKey.excludeCredentials[0].id, b64u(EXCLUDE_ID));
    assert.equal(registerCredential.rawId, b64u(RAW_ID));
    assert.equal(signinAssertion.response.userHandle, b64u(USER_ID));
  });
  test('module exports match browser/exports.txt exactly (ADR-0023 point 5)', () => {
    const listed = readFileSync(new URL('exports.txt', here), 'utf8').split('\n').filter((l) => l !== '');
    assert.equal(new Set(listed).size, listed.length, 'no duplicates');
    for (const l of listed) assert.match(l, /^[A-Za-z][A-Za-z0-9]*$/);
    assert.deepEqual(Object.keys(passkey).sort(), [...listed].sort());
  });
});

// ---- conversion --------------------------------------------------------
describe('options JSON to browser options', () => {
  const wantCreate = () => ({
    ...registerBegin.publicKey,
    challenge: hex(CHALLENGE),
    user: { ...registerBegin.publicKey.user, id: hex(USER_ID) },
    excludeCredentials: [{ ...registerBegin.publicKey.excludeCredentials[0], id: hex(EXCLUDE_ID) }],
  });
  const wantRequest = () => ({ ...signinBegin.publicKey, challenge: hex(CHALLENGE) });

  for (const native of [true, false]) {
    const path = native ? 'native' : 'base64url fallback';
    test(`creation options, ${path}`, () => {
      const calls = install({ native });
      const got = passkey.creationOptionsFromJSON(structuredClone(registerBegin));
      assert.deepEqual(norm(got), wantCreate());
      if (native) assert.equal(calls.parseC, 1);
    });
    test(`request options, ${path}`, () => {
      const calls = install({ native });
      const got = passkey.requestOptionsFromJSON(structuredClone(signinBegin));
      assert.deepEqual(norm(got), wantRequest());
      if (native) assert.equal(calls.parseR, 1);
    });
    test(`request options with allowCredentials, ${path}`, () => {
      install({ native });
      const body = structuredClone(signinBegin);
      body.publicKey.allowCredentials = [{ type: 'public-key', id: b64u(EXCLUDE_ID) }];
      const got = passkey.requestOptionsFromJSON(body);
      assert.deepEqual(norm(got.allowCredentials), [{ type: 'public-key', id: hex(EXCLUDE_ID) }]);
    });
    test(`creation options without excludeCredentials, ${path}`, () => {
      install({ native });
      const body = structuredClone(registerBegin);
      delete body.publicKey.excludeCredentials;
      const got = passkey.creationOptionsFromJSON(body);
      assert.deepEqual(norm(got.challenge), hex(CHALLENGE));
      assert.ok(!got.excludeCredentials || got.excludeCredentials.length === 0);
    });
  }
  test('native and fallback give the same creation and request options', () => {
    install({ native: true });
    const a = [passkey.creationOptionsFromJSON(structuredClone(registerBegin)), passkey.requestOptionsFromJSON(structuredClone(signinBegin))];
    restore();
    install({ native: false });
    const b = [passkey.creationOptionsFromJSON(structuredClone(registerBegin)), passkey.requestOptionsFromJSON(structuredClone(signinBegin))];
    assert.deepEqual(norm(a), norm(b));
  });
  test('does not modify its input', () => {
    install({ native: false });
    const body = structuredClone(registerBegin);
    passkey.creationOptionsFromJSON(body);
    assert.deepEqual(body, registerBegin);
  });
});

describe('credential to JSON', () => {
  for (const withToJSON of [true, false]) {
    const path = withToJSON ? 'native toJSON' : 'fallback';
    test(`registration credential, ${path}`, () => {
      install({});
      assert.deepEqual(passkey.credentialToJSON(regCredential(withToJSON)), registerCredential);
    });
    test(`assertion credential, ${path}`, () => {
      install({});
      assert.deepEqual(passkey.credentialToJSON(assertionCredential(withToJSON)), signinAssertion);
    });
  }
  test('fallback leaves userHandle out when the authenticator gave none', () => {
    install({});
    const want = structuredClone(signinAssertion);
    delete want.response.userHandle;
    assert.deepEqual(passkey.credentialToJSON(assertionCredential(false, null)), want);
  });
  test('fallback reads byte buffers made in another realm (iframe, web view)', () => {
    install({});
    const foreign = (u8: ArrayBuffer): ArrayBuffer => {
      const b = vm.runInNewContext(`new ArrayBuffer(${u8.byteLength})`) as ArrayBuffer;
      new Uint8Array(b).set(new Uint8Array(u8));
      return b;
    };
    const c = assertionCredential(false);
    c.rawId = foreign(c.rawId);
    for (const k of ['clientDataJSON', 'authenticatorData', 'signature', 'userHandle']) c.response[k] = foreign(c.response[k]);
    assert.deepEqual(passkey.credentialToJSON(c), signinAssertion);
  });
  test('output is plain JSON (survives a JSON round trip)', () => {
    install({});
    const j = passkey.credentialToJSON(regCredential(false));
    assert.deepEqual(JSON.parse(JSON.stringify(j)), j);
  });
});

// ---- create / get ------------------------------------------------------
describe('createCredential', () => {
  test('done: returns the credential as JSON; options reach the browser', async () => {
    const calls = install({ native: true, create: async () => regCredential(true) });
    const r = await passkey.createCredential(structuredClone(registerBegin));
    assert.deepEqual(r, { status: 'done', credential: registerCredential });
    assert.equal(calls.create.length, 1);
    assert.deepEqual(norm(calls.create[0].publicKey.challenge), hex(CHALLENGE));
  });
  test('done on the fallback path gives the same JSON', async () => {
    install({ native: false, create: async () => regCredential(false) });
    const r = await passkey.createCredential(structuredClone(registerBegin));
    assert.deepEqual(r, { status: 'done', credential: registerCredential });
  });
  for (const name of ['NotAllowedError', 'AbortError']) {
    test(`${name} is cancelled`, async () => {
      install({ native: true, create: async () => { throw domErr(name); } });
      assert.deepEqual(await passkey.createCredential(structuredClone(registerBegin)), { status: 'cancelled' });
    });
  }
  test('InvalidStateError is already set up', async () => {
    install({ native: true, create: async () => { throw domErr('InvalidStateError'); } });
    assert.deepEqual(await passkey.createCredential(structuredClone(registerBegin)), { status: 'already-set-up' });
  });
  test('anything else is failed, carrying the error', async () => {
    const e1 = domErr('SecurityError');
    const e2 = new TypeError('boom');
    install({ native: true, create: async () => { throw e1; } });
    let r: any = await passkey.createCredential(structuredClone(registerBegin));
    assert.equal(r.status, 'failed');
    assert.equal(r.error, e1);
    restore();
    install({ native: true, create: async () => { throw e2; } });
    r = await passkey.createCredential(structuredClone(registerBegin));
    assert.equal(r.status, 'failed');
    assert.equal(r.error, e2);
  });
  test('the abort signal is passed through', async () => {
    const calls = install({ native: true, create: async () => regCredential(true) });
    const ac = new AbortController();
    await passkey.createCredential(structuredClone(registerBegin), { signal: ac.signal });
    assert.equal(calls.create[0].signal, ac.signal);
  });
});

describe('getCredential', () => {
  test('done: returns the assertion as JSON', async () => {
    const calls = install({ native: true, get: async () => assertionCredential(true) });
    const r = await passkey.getCredential(structuredClone(signinBegin));
    assert.deepEqual(r, { status: 'done', credential: signinAssertion });
    assert.deepEqual(norm(calls.get[0].publicKey.challenge), hex(CHALLENGE));
  });
  test('done on the fallback path gives the same JSON', async () => {
    install({ native: false, get: async () => assertionCredential(false) });
    const r = await passkey.getCredential(structuredClone(signinBegin));
    assert.deepEqual(r, { status: 'done', credential: signinAssertion });
  });
  for (const name of ['NotAllowedError', 'AbortError']) {
    test(`${name} is cancelled`, async () => {
      install({ native: true, get: async () => { throw domErr(name); } });
      assert.deepEqual(await passkey.getCredential(structuredClone(signinBegin)), { status: 'cancelled' });
    });
  }
  test('InvalidStateError on get is failed, not already set up', async () => {
    const e = domErr('InvalidStateError');
    install({ native: true, get: async () => { throw e; } });
    const r: any = await passkey.getCredential(structuredClone(signinBegin));
    assert.equal(r.status, 'failed');
    assert.equal(r.error, e);
  });
  test('anything else is failed, carrying the error', async () => {
    const e = new Error('boom');
    install({ native: true, get: async () => { throw e; } });
    const r: any = await passkey.getCredential(structuredClone(signinBegin));
    assert.deepEqual(Object.keys(r).sort(), ['error', 'status']);
    assert.equal(r.error, e);
  });
  test('the abort signal is passed through', async () => {
    const calls = install({ native: true, get: async () => assertionCredential(true) });
    const ac = new AbortController();
    await passkey.getCredential(structuredClone(signinBegin), { signal: ac.signal });
    assert.equal(calls.get[0].signal, ac.signal);
  });
  test('autofill asks for conditional mediation', async () => {
    const calls = install({ native: true, get: async () => assertionCredential(true) });
    await passkey.getCredential(structuredClone(signinBegin), { autofill: true });
    assert.equal(calls.get[0].mediation, 'conditional');
  });
  test('without autofill, mediation is not conditional', async () => {
    const calls = install({ native: true, get: async () => assertionCredential(true) });
    await passkey.getCredential(structuredClone(signinBegin));
    assert.notEqual(calls.get[0].mediation, 'conditional');
    await passkey.getCredential(structuredClone(signinBegin), { autofill: false });
    assert.notEqual(calls.get[1].mediation, 'conditional');
  });
});

// ---- detection (fake timers: mock.timers on setTimeout) ------------------
describe('detection', () => {
  const flush = () => new Promise<void>((r) => setImmediate(r));
  const cases: [string, 'platform' | 'conditional', () => Promise<boolean>][] = [
    ['hasBuiltInAuthenticator', 'platform', () => passkey.hasBuiltInAuthenticator()],
    ['hasAutofill', 'conditional', () => passkey.hasAutofill()],
  ];
  for (const [name, key, call] of cases) {
    test(`${name}: true when the browser says true`, async () => {
      install({ [key]: async () => true });
      assert.equal(await call(), true);
    });
    test(`${name}: false when the browser says false`, async () => {
      install({ [key]: async () => false });
      assert.equal(await call(), false);
    });
    test(`${name}: false when the method is missing`, async () => {
      install({});
      assert.equal(await call(), false);
    });
    test(`${name}: false when there is no PublicKeyCredential`, async () => {
      install({ noPKC: true });
      assert.equal(await call(), false);
    });
    test(`${name}: false when the browser rejects`, async () => {
      install({ [key]: async () => { throw new Error('no'); } });
      assert.equal(await call(), false);
    });
    test(`${name}: false after 3 s of no answer, not before`, async () => {
      install({ [key]: () => new Promise<boolean>(() => {}) });
      mock.timers.enable({ apis: ['setTimeout'] });
      let out: boolean | undefined;
      const p = call().then((v) => { out = v; });
      await flush();
      mock.timers.tick(2999);
      await flush();
      assert.equal(out, undefined, 'still waiting at 2999 ms');
      mock.timers.tick(1);
      await p;
      assert.equal(out, false);
    });
    test(`${name}: a late answer after 3 s does not change the result`, async () => {
      let answer!: (v: boolean) => void;
      install({ [key]: () => new Promise<boolean>((r) => { answer = r; }) });
      mock.timers.enable({ apis: ['setTimeout'] });
      const p = call();
      await flush();
      mock.timers.tick(3000);
      assert.equal(await p, false);
      answer(true);
    });
  }
});

// ---- unknown credential ------------------------------------------------
describe('unknown credential', () => {
  const arg = { rpId: 'example.com', credentialId: 'yMnKy8zNzs_Q0Q' };
  test('calls signalUnknownCredential with the argument unchanged', async () => {
    const calls = install({ signal: async () => {} });
    await passkey.signalUnknownCredential(arg);
    assert.deepEqual(calls.signal, [arg]);
  });
  test('does nothing, and does not throw, when the browser has no such method', async () => {
    install({});
    await passkey.signalUnknownCredential(arg);
    restore();
    install({ noPKC: true });
    await passkey.signalUnknownCredential(arg);
  });
  test('a rejection from the browser is swallowed (it is only a hint)', async () => {
    install({ signal: async () => { throw new Error('x'); } });
    await passkey.signalUnknownCredential(arg);
  });
  test('isRememberedCredential is true only for an exact id match', () => {
    const id = 'yMnKy8zNzs_Q0Q';
    assert.equal(passkey.isRememberedCredential(id, id), true);
    assert.equal(passkey.isRememberedCredential(id, 'ymnky8zNzs_Q0Q'), false, 'case differs');
    assert.equal(passkey.isRememberedCredential(id, id + 'A'), false, 'longer');
    assert.equal(passkey.isRememberedCredential(id, id.slice(0, -1)), false, 'prefix');
    assert.equal(passkey.isRememberedCredential(id, ' ' + id), false, 'whitespace');
    assert.equal(passkey.isRememberedCredential(id, ''), false);
    assert.equal(passkey.isRememberedCredential('', ''), false, 'nothing remembered');
    assert.equal(passkey.isRememberedCredential(null, id), false);
    assert.equal(passkey.isRememberedCredential(undefined, id), false);
    assert.equal(passkey.isRememberedCredential(id, null), false);
    assert.equal(passkey.isRememberedCredential(id, undefined), false);
  });
});

// ---- platform kind -----------------------------------------------------
describe('platformKind', () => {
  const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';
  const IPAD_OLD = 'Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1';
  const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15';
  const cases: [string, string, number, string][] = [
    ['iPhone', IPHONE, 5, 'iphone'],
    ['iPad that says iPad', IPAD_OLD, 5, 'ipad'],
    ['iPad that reports Macintosh with touch points', MAC, 5, 'ipad'],
    ['iPad at exactly 2 touch points', MAC, 2, 'ipad'],
    ['Mac with no touch points', MAC, 0, 'mac'],
    ['Mac with 1 touch point', MAC, 1, 'mac'],
    ['Android phone', 'Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/130 Mobile Safari/537.36', 5, 'other'],
    ['Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130 Safari/537.36', 0, 'other'],
    ['Linux', 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0', 0, 'other'],
  ];
  for (const [name, ua, touch, want] of cases) {
    test(`${name} is ${want}`, () => {
      install({ ua, touch });
      assert.equal(passkey.platformKind(), want);
    });
  }
  test('other when there is no navigator', () => {
    install({});
    delete (globalThis as any).navigator;
    assert.equal(passkey.platformKind(), 'other');
  });
});

// ---- flows (injected send) ---------------------------------------------
describe('flows', () => {
  type Call = { method: string; path: string; body: any };
  function makeSend(replies: Record<string, any>) {
    const calls: Call[] = [];
    const send = async (method: string, path: string, body?: any) => {
      calls.push({ method, path, body });
      const r = replies[path];
      if (r instanceof Error || (r && r.__throw)) throw r.__throw ?? r;
      return r;
    };
    return { calls, send };
  }
  const SIGNIN = '/api/auth/login/passkey';
  const REAUTH = '/api/auth/reauthenticate';
  const REG = '/api/auth/passkeys/register';
  const account = { username: 'alice' };

  for (const [name, finish, run] of [
    ['signInWithPasskey', SIGNIN, (s: any, o?: any) => passkey.signInWithPasskey(s, o)],
    ['reauthenticateWithPasskey', REAUTH, (s: any, o?: any) => passkey.reauthenticateWithPasskey(s, o)],
  ] as const) {
    describe(name, () => {
      test('begin, ask, finish; returns done with the app response', async () => {
        const { calls, send } = makeSend({ [SIGNIN + '/begin']: signinBegin, [finish]: account });
        const g = install({ native: true, get: async () => assertionCredential(true) });
        const r = await run(send);
        assert.deepEqual(r, { status: 'done', response: account });
        assert.deepEqual(calls, [
          { method: 'POST', path: SIGNIN + '/begin', body: undefined },
          { method: 'POST', path: finish, body: { assertion: signinAssertion } },
        ]);
        assert.equal(g.get.length, 1);
        assert.deepEqual(norm(g.get[0].publicKey.challenge), hex(CHALLENGE));
      });
      test('passes signal and autofill to the browser', async () => {
        const { send } = makeSend({ [SIGNIN + '/begin']: signinBegin, [finish]: account });
        const g = install({ native: true, get: async () => assertionCredential(true) });
        const ac = new AbortController();
        await run(send, { signal: ac.signal, autofill: true });
        assert.equal(g.get[0].signal, ac.signal);
        assert.equal(g.get[0].mediation, 'conditional');
      });
      test('cancelled: no finish call', async () => {
        const { calls, send } = makeSend({ [SIGNIN + '/begin']: signinBegin });
        install({ native: true, get: async () => { throw domErr('NotAllowedError'); } });
        assert.deepEqual(await run(send), { status: 'cancelled' });
        assert.deepEqual(calls.map((c) => c.path), [SIGNIN + '/begin']);
      });
      test('failed: carries the error, no finish call', async () => {
        const { calls, send } = makeSend({ [SIGNIN + '/begin']: signinBegin });
        const e = new Error('x');
        install({ native: true, get: async () => { throw e; } });
        const r: any = await run(send);
        assert.equal(r.status, 'failed');
        assert.equal(r.error, e);
        assert.equal(calls.length, 1);
      });
      test('an error from begin passes through untouched', async () => {
        const e = { status: 429, type: 'rate-limited' };
        const { send } = makeSend({ [SIGNIN + '/begin']: { __throw: e } });
        install({ native: true });
        await assert.rejects(run(send), (err) => err === e);
      });
      test('an error from finish passes through untouched', async () => {
        const e = { status: 401, unknownCredential: { rpId: 'example.com', credentialId: 'abc' } };
        const { send } = makeSend({ [SIGNIN + '/begin']: signinBegin, [finish]: { __throw: e } });
        install({ native: true, get: async () => assertionCredential(true) });
        await assert.rejects(run(send), (err) => err === e);
      });
    });
  }

  describe('registerPasskey', () => {
    const begin = REG + '/begin';
    const fin = REG + '/finish';
    const stored = { passkey: { id: 'p1' }, recoveryCodes: null, alreadyIssued: true };
    test('begin with the password, ask, finish with the credential and name', async () => {
      const { calls, send } = makeSend({ [begin]: registerBegin, [fin]: stored });
      const g = install({ native: true, create: async () => regCredential(true) });
      const r = await passkey.registerPasskey(send, { password: 'pw', name: 'Phone' });
      assert.deepEqual(r, { status: 'done', response: stored });
      assert.deepEqual(calls, [
        { method: 'POST', path: begin, body: { password: 'pw' } },
        { method: 'POST', path: fin, body: { credential: registerCredential, name: 'Phone' } },
      ]);
      assert.equal(g.create.length, 1);
    });
    test('no password and no name: both left out of the bodies', async () => {
      const { calls, send } = makeSend({ [begin]: registerBegin, [fin]: stored });
      install({ native: true, create: async () => regCredential(true) });
      await passkey.registerPasskey(send);
      assert.deepEqual(calls[0].body, {});
      assert.deepEqual(calls[1].body, { credential: registerCredential });
    });
    test('passes the signal to the browser', async () => {
      const { send } = makeSend({ [begin]: registerBegin, [fin]: stored });
      const g = install({ native: true, create: async () => regCredential(true) });
      const ac = new AbortController();
      await passkey.registerPasskey(send, { signal: ac.signal });
      assert.equal(g.create[0].signal, ac.signal);
    });
    test('cancelled: no finish call', async () => {
      const { calls, send } = makeSend({ [begin]: registerBegin });
      install({ native: true, create: async () => { throw domErr('AbortError'); } });
      assert.deepEqual(await passkey.registerPasskey(send), { status: 'cancelled' });
      assert.equal(calls.length, 1);
    });
    test('already set up: no finish call', async () => {
      const { calls, send } = makeSend({ [begin]: registerBegin });
      install({ native: true, create: async () => { throw domErr('InvalidStateError'); } });
      assert.deepEqual(await passkey.registerPasskey(send), { status: 'already-set-up' });
      assert.equal(calls.length, 1);
    });
    test('failed: carries the error, no finish call', async () => {
      const { calls, send } = makeSend({ [begin]: registerBegin });
      const e = domErr('SecurityError');
      install({ native: true, create: async () => { throw e; } });
      const r: any = await passkey.registerPasskey(send);
      assert.equal(r.status, 'failed');
      assert.equal(r.error, e);
      assert.equal(calls.length, 1);
    });
    test('app errors from begin and finish pass through untouched', async () => {
      const e1 = { status: 401, type: 'password-required' };
      install({ native: true, create: async () => regCredential(true) });
      await assert.rejects(passkey.registerPasskey(makeSend({ [begin]: { __throw: e1 } }).send), (err) => err === e1);
      const e2 = { status: 400, type: 'invalid-request' };
      await assert.rejects(
        passkey.registerPasskey(makeSend({ [begin]: registerBegin, [fin]: { __throw: e2 } }).send),
        (err) => err === e2,
      );
    });
  });
});
