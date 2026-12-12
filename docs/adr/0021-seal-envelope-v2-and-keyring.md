# ADR-0021: Seal envelope version 2, a keyring, and re-seal on write

**Status:** Accepted (owner confirmed #167 and answered the one-or-two
release choice, 24a, on 2026-12-11). 2026-12-11: decision 1's
"its reader stays for the whole major version" is narrowed by ADR-0022
decisions 2 and 6: an application may refuse version 1 early with a
floor, and a later release drops version 1 reading (#170).
**Date:** 2026-12-11
**Relates to:** #167 (this change), ai/agent-infra#232 item 2 (the
cryptography review), [ADR-0002](0002-api-standards-and-compatibility.md)
(additive only), [ADR-0005](0005-encryption-at-rest-on-every-backend.md)
(the wrapper this changes), #18 (mikroview's envelope), #153 (hash
upgrade at sign-in)

## Context

`persist/seal.go` writes mikroview's envelope: magic `MVS1`, a version
byte, a salt, a nonce, AES-256-GCM ciphertext. The reader accepts exactly
version 1, the envelope names no key, and `Encrypt` takes one key. A new
algorithm or a new key is therefore a flag day for every application on
gauntlet: all data must be rewritten while nothing runs.

`VerifyPassword` has the same shape of problem: it accepts the name
`argon2id` by a string comparison in two places.

The pattern is the standard one for crypto agility (NIST CSWP 39; the
same shape as Tink's key-id prefix and Vault's `rewrap`): a versioned
envelope that names its algorithm and key, a reader that dispatches on
what the envelope says, a keyring of one writing key plus read-only
keys, and re-encryption when data is next written.

One correction to the issue's reasoning, which does not change the
work: the 2^32-seals limit of SP 800-38D applies per AES key, and every
seal here already derives its own AES key from a fresh 128-bit salt, so
gauntlet is nowhere near it. Rotation is still needed, to retire a key
that has leaked or aged.

## Decision

### 1. Envelope version 2

All offsets in bytes. The binary envelope:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `MVS1` (unchanged) |
| 4 | 1 | version | `0x02` |
| 5 | 1 | algorithm | `0x01` |
| 6 | 8 | key id | see decision 2 |
| 14 | 16 | salt | random, fresh per seal |
| 30 | 12 | nonce | random, fresh per seal |
| 42 | n+16 | ciphertext and GCM tag | |

Overhead is 58 bytes (version 1: 49).

- **Algorithm `0x01`** is one fixed suite, not separately chosen parts:
  cipher key = HKDF-SHA256(secret = key material, salt = the salt
  field, info = `gauntlet/seal/v2/aes-256-gcm`, 32 bytes); AES-256-GCM,
  12-byte nonce, 16-byte tag. The info string differs from version 1's,
  so the two versions never share a cipher key.
- **Associated data** = envelope bytes 0 to 29 (magic, version,
  algorithm, key id, salt) followed by the store's label (the
  `EncryptOptions.Label`, or the file's path). The header has a fixed
  length, so the join is unambiguous. Every header byte is thereby
  authenticated; the nonce is authenticated by GCM itself.
- Bytes 0 to 13 are the same for every algorithm of version 2. What
  follows the key id belongs to the algorithm, so a later suite may use
  another salt or nonce size without a new version.
- **The magic stays `MVS1`.** A build from before this change, and
  mikroview's reader, then refuse a version 2 document as "unsupported
  sealed-document version 2". With a new magic they would not recognise
  it as sealed at all, and an older gauntlet opened with
  `MigratePlaintext` would seal the ciphertext a second time as if it
  were plaintext.
- **The text form is unchanged**: `{"sealed":"<base64 of the binary
  envelope>"}`. `Encrypt` writes the text form and the file backend the
  binary form, as now.
- **Version 1 is still read**, exactly as today (label alone as
  associated data, info `mikroview/state-store/v1/`). It carries no key
  id, so each key in the keyring is tried, the writing key first.
  Version 1 is never written again. Its reader stays for the whole
  major version; it is the same cipher, so reading it is no downgrade.
- The stored documents' own `version` numbers (ADR-0002 decision 1) do
  not change: the envelope is not part of the document.

### 2. Keyring

A key's id is derived from the key, not assigned: HKDF-SHA256(secret =
key material, no salt, info = `gauntlet/seal/key-id`, 8 bytes), shown as
16 lower-case hex digits. This is a key check value. An assigned id was
rejected because it would be a new required setting for every existing
caller (breaking under ADR-0002) and could be given differently on two
replicas.

New exported API in `persist`, all additive:

- `NewKeyring(current []byte, readOnly ...[]byte) (*Keyring, error)`.
  `current` seals; every key opens. Each key must be at least
  `MinKeyBytes` and is copied. The same key given twice is kept once.
  Two different keys with the same id are refused.
- `EncryptWithKeys(inner Backend, keys *Keyring, opts EncryptOptions)
  (*Encrypted, error)` and `NewEncryptedFileBackendWithKeys(path string,
  keys *Keyring) (*EncryptedFileBackend, error)`.
- `KeyID(key []byte) (string, error)`, so an operator can match a key
  file to the id an error names.
- `Encrypt` and `NewEncryptedFileBackend` keep their signatures and
  become a keyring of one key. Applications that do not rotate change
  nothing.

`EncryptOptions` gets no new field: a slice field would make the struct
non-comparable, which apidiff reports as breaking.

A read-only key need not be an old one. The rotation order is the
standard three steps: give every process the new key as read-only;
then make it `current` with the old one read-only; then drop the old
one once every store is re-sealed (decision 3) and no backup sealed
under it is still wanted.

Errors, both exported sentinels matched with `errors.Is`, also through
`persist.Open`'s `*StartupError`:

- `ErrUnsupportedSeal`: a version or algorithm byte this build does not
  read. The message gives the number.
- `ErrUnknownKey`: a version 2 envelope whose key id is not in the
  keyring. The message gives the id in hex.

A document that names a known key but fails authentication, and a
version 1 document no key opens, keep today's "did not decrypt" error.
The key id is checked before any decryption, so a tampered key id
reports `ErrUnknownKey`.

### 3. Re-seal on write

Every store writes its whole document on each change, so every `Save`
already produces a fresh envelope. `Save` always seals as version 2
under `current`; that is the whole of re-seal on write, and nothing
tracks what was read. `Load` stays read-only (apart from the existing
`MigratePlaintext`, which now seals as version 2).

To tell or force it, one method on `*Encrypted` and
`*EncryptedFileBackend`:

`Reseal(ctx context.Context) (resealed bool, err error)`

It loads and opens the stored document. If the envelope is already
version 2, the writing algorithm and the current key, it writes nothing
and returns false. Otherwise it seals the same plaintext and saves it
under the version it was read at, and returns true. On `ErrConflict` it
starts again once, then returns the conflict, as the plaintext
migration does. A store never written returns false. An application
that wants to retire a key calls it on each store at start; a false
from every store means the old key is no longer needed for live data.

### 4. Registries

Both are unexported tables fixed at compile time, with no registration
function. An algorithm an application could register would be a way to
weaken at-rest encryption from outside the module, and nothing needs
one.

- **Seal.** A reader per envelope version; version 2's reader looks the
  algorithm byte up in a table of suites (header length, info string,
  cipher constructor). Two constants name what is written: version 2,
  algorithm `0x01`. Adding an algorithm is a table entry and a change
  to the writing constant, in a later release than the one that first
  reads it.
- **Password KDF.** A table keyed by the name before the first `$` of a
  stored hash. Each entry verifies a hash (parsing its own parameters
  and enforcing its own floor and ceilings, ADR-0020) and says whether
  one needs an upgrade. One constant names the KDF `HashPassword`
  writes. A hash under a registered KDF that is not the current one
  verifies and reports that it needs an upgrade, so #153's path moves
  it at the next sign-in. An unknown name does not verify, as now. No
  exported API changes.

### 5. Interoperability with mikroview

Gauntlet keeps reading mikroview's version 1 envelope byte for byte;
the checked-in fixture test stays. Gauntlet no longer writes it, so the
"and vice versa" of #18 ends: a file gauntlet has rewritten is not
readable by mikroview's `internal/retention`, which refuses it with a
clear version error. That is the same one-way step ADR-0002 already
sets for document versions: going back means restoring the copy taken
before the upgrade.

Corrected 2026-12-11 (#172): this section first said mikroview does not
import gauntlet. It does, for sign-in. What holds is that mikroview
seals every store, gauntlet's included, with its own code
(`internal/persist`, `internal/retention`), so this change does not
reach its data and it needs no change to take this release. It gets
version 2, key changes and the floor only when its sealing moves onto
gauntlet's (ai/mikroview#1657).

## Consequences

- Additive API: one type, four functions, two methods, two error
  values. A gauntlet bump changes no application code.
- Taking this release is one-way for stored data: the first write after
  it is version 2, which older builds refuse to open. See "Open for the
  owner".
- A process without the key a document names fails closed: at start
  with a `*StartupError`; on a reload it keeps serving what it has in
  memory and its writes fail (unchanged behaviour).
- A backup sealed under a retired key needs that key to be read.
  `docs/using.md` gains the rotation steps.
- Not covered: `KDFParams` and `DeriveKey` (lock documents) stay
  Argon2id only. An algorithm name can be added to `KDFParams` later as
  an additive field.
- A version 1 reader is carried until the next major version. Since
  2026-12-11 it goes sooner: #170 removes it once the applications have
  re-sealed their stores (owner answer 26a, #169, ADR-0022).

## Decided with the owner

**One release, or two: one** (owner answer 24a, 2026-12-11; going back
means restoring the pre-upgrade backup). As decided above, the release that can read
version 2 also starts writing it. During a rolling update of several
replicas of one application, a replica still on the old build cannot
open what a new one wrote until it is updated too; it keeps serving
from memory and its writes fail. The alternative is the two-release
form: the first only reads version 2, the next writes it, at the cost
of one more release and bump in each application. Recommended: one
release. Checked: an old build refuses version 2 cleanly on both
envelope forms and with `MigratePlaintext` on, never overwriting it;
ADR-0002 already makes a rollback across a format change a restore.
