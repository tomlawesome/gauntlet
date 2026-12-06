# ADR-0019: First-factor enrolment continues the sign-in

**Status:** Accepted (owner, 2026-11-29: mikroview "16a", confirmed as
"18a" after being told it reverses part of ADR-0017)
**Date:** 2026-11-29
**Relates to:** #146 (this change), mikroview #1582 (where it was found),
ADR-0017 (application step-up), mikroview #1418 and #1422 (why
enrolment re-checks the password)

## Context

An account with no second factor signs in with its password and is held
at the forced first-factor enrolment door. The door's session reaches
only the enrolment routes. Starting an authenticator app
(`POST /api/auth/totp/enrol`) or a passkey
(`POST /api/auth/passkeys/register/begin`) re-checks the password, so a
stolen session cannot plant the attacker's own first factor, take the
recovery codes and lock the owner out (mikroview #1418, #1422). Straight
after sign-in, that asks for the password the user typed seconds ago.
The owner found it odd while trying mikroview's demo.

ADR-0017 decided "no stored proof, no freshness window", and its
consequences say a window, if ever wanted, is a new issue and a new ADR.
This is that ADR, for one door only.

## Decision

1. **First-factor enrolment is the tail of the sign-in, not sudo mode.**
   NIST SP 800-63B lets an additional authenticator be bound after the
   subscriber authenticates at the level it will be used. A sign-in
   completed moments ago meets that. Nothing else gains a window:
   - application step-up (ADR-0017);
   - adding a factor from settings;
   - the admin passkey door;
   - every other password re-check.
2. **A dedicated stamp, `Session.PasswordProvenAt`.** It is set only by
   a password verified in the request that issues the session:
   - password login;
   - first-run register;
   - password change.

   The emailed-code and escape paths carry the time their sealed state
   records, which is when the password was checked. Rotation, `Resume`
   and `CreateContinuing` copy it unchanged. A successful re-check never
   sets it, or it would become sudo mode, and SSO never sets it.
   `IssuedAt` is not used, because rotation, SSO and the emailed-code
   paths all give a fresh `IssuedAt` with no password typed just then.
   Zero means no proof, so the check fails closed.
3. **A fixed five minutes** (`FirstFactorPasswordWindow`), with no
   setting, as ADR-0017 keeps one rule for every consumer. It matches the
   pending-login and passkey ceremony cookies. It is checked only at
   enrol and begin; confirm and finish keep their own clocks.
4. **The skip is narrow.** It applies only when all of these hold:
   - no password is sent;
   - the account has no live second factor and nothing on hold;
   - the stamp is under five minutes old.

   A password that is sent is always checked and counted as before.
5. **A new refusal, `password-required`.** It answers a call with no
   password outside the window, is not counted on the re-check budget,
   and is distinct from a wrong password. The session body's
   `passwordFresh` is sent while enrolment is forced, so a client can
   skip its password stage, and falls back to it on `password-required`.

## Consequences

- Residual risk: a session cookie stolen and used within five minutes of
  sign-in, on an account with no factor yet. The cookie is HttpOnly, so
  that mostly means malware on the device, which usually has the
  password as well.
- Additive API: one session field, one body field and one error class.
  Patch release 0.4.8.
- birdcage and syenm get the same behaviour when they upgrade; mikroview
  takes it with #1582.
- ADR-0017 stands for everything else.
- Status note (#149, 2026-11-30): in decision 4, "nothing on hold" counts
  a hold that has expired but not yet been cleared as still on hold, so
  the skip fails closed. The hold is deleted by the next write that
  starts or confirms an enrolment, not when it runs out.
