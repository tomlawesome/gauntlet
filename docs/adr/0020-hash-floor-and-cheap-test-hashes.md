# ADR-0020: A floor on stored password hashes, and cheap hashes for tests

**Status:** Accepted
**Date:** 2026-12-01
**Relates to:** #152 (this change), #153 (hash cost upgrade at sign-in),
#155 (gate's tests and the dummy hash), #156 (`internal/hashcost`
importing `testing`)

## Context

Every Argon2id hash records its own cost, and `VerifyPassword` reads
the cost back out of the stored string. Since #12 it refuses a cost far
above the current one, so a forged hash cannot force a huge allocation,
but it accepted any cost down to 8 KiB per thread and one pass. A hash
weakened by anyone with write access to the store would then verify,
and #153 would even keep it until the next sign-in.

The library's own tests already switch new hashes to a cheap cost
(`internal/hashcost`), but applications cannot reach that, so their
tests pay 64 MiB and three passes per fixture account. A floor that
refuses cheap hashes has to coexist with a way for tests to make them.

## Decision

1. **A floor in `VerifyPassword`.** A stored hash with less than 64 MiB
   of memory or fewer than 3 passes is refused, next to the upper
   bounds and before any hashing. Threads are not floored. Being inside
   `VerifyPassword`, it covers passwords, reset codes and recovery
   codes with no caller changes. Pattern: a minimum work factor checked
   where the cost is read.
2. **The floor is separate from the current cost.** It is the lowest
   cost the library has ever issued, in its own constants
   (`minVerifyMemory`, `minVerifyTime`). Raising the cost later must not
   raise the floor, or every account still on the old cost would be
   locked out; #153's upgrade covers what sits between the floor and the
   current cost. A compile-time guard fails the build if the current
   cost ever falls below the floor.
3. **Refuse, not upgrade.** A below-floor hash never verifies, so #153's
   upgrade, which runs only after a successful check, never fires for
   one.
4. **Form A: a public test-support package, no build tag.** New package
   `gauntlettest` with one function, `UseCheapPasswordHashes(m
   *testing.M)`, called from `TestMain`, in the manner of
   `net/http/httptest` and `testing/fstest`. It switches new hashes to
   64 KiB and one pass and lowers the floor to match. It panics on a nil
   `m` and outside a test binary (`testing.Testing()`), and has no off
   switch; calling it twice is harmless. It does not import the root
   package, whose own `TestMain` calls it, so the root package registers
   a hook with `internal/hashcost` that remakes the dummy hash for
   unknown usernames whenever the setting changes; the dummy hash is
   always at the current cost and never below the floor.
5. **`*testing.M`, not `*testing.T`.** The setting is process-wide and
   one-way, so it belongs to the test binary, not to one test that could
   pretend to undo it at cleanup.

## Why no one is locked out

The cost `HashPassword` issues has not changed since commit 0a00b5c,
and mikroview's earlier copy issued the same 64 MiB and three passes.
Nothing imports foreign hashes. So only a hand-edited store can hold a
hash below the floor, and the way back for such an account is an admin
reset code.

## Why not a build tag

A build tag (cheap hashes only in binaries built with, say,
`-tags gauntlet_cheap`) has one gain: anyone can prove from outside
that a release program lacks the cheap path. With the floor, a cheap
hash is useless on a real server anyway, and the switch already needs a
test binary. Against that, a tag costs every project a flag on every
test command, a second build cache, tools (editors, linters, coverage)
that skip tagged code, and tests that silently run at full cost when
the flag is forgotten.

## Consequences

- Accepted: a refusal for a below-floor hash returns faster than a real
  check, so its timing differs from a wrong password. Only an account
  written into the store by hand can show it.
- Additive API: one new package with one function. Applications add a
  three-line `TestMain` (docs/using.md, "Faster tests").
- gate's tests now also get a cheap dummy hash (#155).
- `internal/hashcost` still imports `testing`; whether it should is
  #156.
