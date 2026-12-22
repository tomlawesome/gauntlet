# ADR-0023: Gauntlet ships the browser half of its passkey routes

**Status:** Accepted (owner answers 41a, 42, 43a on #179, 2026-12-13)
**Date:** 2026-12-13
**Relates to:** #179 (part 3), ADR-0001 (why gauntlet exists),
ADR-0002 (versioning), ADR-0004 (passkeys)

## Context

Gauntlet serves the passkey routes (`login/passkey/begin`,
`login/passkey`, `reauthenticate`, `passkeys/register/begin` and
`/finish`) but no browser code. All three apps carry their own:
birdcage `frontend/src/lib/webauthn.ts`, mikroview
`frontend/src/lib/passkeys.svelte.ts`, syenm `web/src/lib/faceid.ts`.
Each handles the same browser quirks differently. All three build their
frontends with Vite, Svelte and TypeScript on Node 26 in a stage of
their own, with a lockfile and an approved dependency list; none
vendors browser code today.

A first ruling said "not yet": the shared part looked small and the
larger half (autofill, authenticator naming, the unknown-credential
client) had one user. The owner intends all three apps to use it, and
judged that repeated rewrites cost more than one shared copy whose
fixes compound. That removed both grounds.

## Decision

1. **Gauntlet ships the browser half.** A fix to cancel handling, the
   JSON fallback or the forget-a-passkey rule then lands once
   (ADR-0001). The server still verifies every ceremony, so what
   compounds is mostly correctness and usability; the exception is
   forgetting a remembered passkey only when the reported id matches,
   where a mistake loses a user's passkey.
2. **One dependency-free TypeScript file, copied into each app.**
   `browser/passkey.ts` in the root module: no imports, no framework,
   no `fetch`, no storage, no wording. Each app commits a copy and
   bundles it as its own source. Pattern: a vendored single-file source
   with a recorded origin and a drift check.
3. **Not an npm package, not a served script.** A package needs a
   registry (a public one is an irreversible publication; the GitLab
   one is out of reach for anyone building from the public mirror), a
   second version number, and a new dependency in every app. A script
   served by the Go server sits outside each app's type check, bundle
   and offline cache, and adds a route and Go API.
4. **The gauntlet tag is the only version.** Each app's pipeline
   compares its copy byte for byte with
   `$(go list -m -f '{{.Dir}}' github.com/tomlawesome/gauntlet)/browser/passkey.ts`
   at the version in its `go.mod`, and fails on a difference; a
   one-line script re-copies.
5. **Compatibility.** ADR-0002's additive rule covers the file's
   exports: added, never renamed or removed, within a major version. A
   committed list of export names, checked by the unit tests, makes a
   removal visible in review. Changes are listed in `CHANGELOG.md`
   under "Browser".
6. **Every layer usable alone.** Conversion, the `create` and `get`
   calls, detection, and the flows (through an injected
   `send(method, path, body)`) are separate exports, so an app with
   its own flow (birdcage's second step, mikroview's prove routes)
   takes only the layers it needs.
7. **Tests.** Node's built-in runner (`node --test`) on a digest-pinned
   `node:26` job, with hand-written fakes for `navigator.credentials`,
   `PublicKeyCredential`, the user agent and touch points. Shared
   fixtures in `browser/testdata/` are read by the Node tests and
   validated by `gate/contracttest` against `docs/api/auth.yaml`, so a
   route change that breaks the file fails in gauntlet's pipeline. Gauntlet
   has no real-browser stage; the apps' Playwright runs with Chromium's
   virtual authenticator cover that.
8. **First cut.** Conversion both ways with fallbacks; `create` and
   `get` returning a tagged result (done, cancelled, already set up,
   failed) with an abort signal and autofill; detection of a built-in
   authenticator and autofill with a 3-second limit;
   `signalUnknownCredential` and the id-match test; platform kind
   (`iphone`, `ipad`, `mac`, `other`); sign-in (with the
   re-authenticate variant) and two-step registration through `send`.
   Left to apps: screens and all wording, including "Face ID", "Touch
   ID" or "passkey"; transport, CSRF, offline and error display; where
   the remembered id is stored. Later: step-up and the passkey list,
   rename and delete calls.
9. **Documentation.** `docs/using.md` gains "The browser side of the
   passkey routes": what the file does, the quirks it handles, and
   what an app still owns.
10. **Adoption** is each app's own work: syenm first (the code comes
    from it), then birdcage, then mikroview once it is on gauntlet
    (mikroview #1202).

## Consequences

- A bump to a gauntlet tag that changes the file is a version number
  plus a re-copy; other bumps stay a version number only (narrows
  ADR-0002).
- Gauntlet gains a Node test job and a TypeScript file to keep, though
  no frontend.
- Owner items on #179: A, the `node:26` image and an exact
  `typescript` version as CI-only tools; B, a Safari passkey check on a
  real phone before any release that changes the file; C, publishing
  syenm's passkey mechanics under gauntlet's Apache-2.0 licence.
