# ADR-0022: Old builds and old copies of a document: what is refused, and what cannot be

**Status:** Accepted, 2026-12-11 (owner answers 26a and 24a; see
"Open for the owner")
**Date:** 2026-12-11
**Relates to:** #169 (this change), #167 and
[ADR-0021](0021-seal-envelope-v2-and-keyring.md) (seal version 2 and
the keyring), #168 (unencrypted data is never accepted), #59 (a running
store refuses an older copy),
[ADR-0002](0002-api-standards-and-compatibility.md) (additive only;
document versions), [ADR-0003](0003-first-admin-setup-code.md) (setup
code), [ADR-0005](0005-encryption-at-rest-on-every-backend.md)

## Context

Owner, 2026-12-11: "ensure that any old images can't be used as a tool
against new versions". Two things can be turned against a new version:
an older build of gauntlet (or of an application that embeds it), and
an older copy of a stored document.

What gauntlet has to work with decides what is possible:

- The storage is the application's (ADR-0001). Gauntlet has no place of
  its own to keep anything.
- The seal proves a document was written by a holder of the key, for
  this store (the label). It does not prove the document is the latest
  one. An older sealed copy is just as authentic as the current one.
- Telling "latest" from "older" needs a record of the latest kept where
  the attacker cannot write it. That is the standard rollback
  protection: TUF clients keep the last trusted metadata version (TUF
  specification, section 5, rollback attacks); Android Verified Boot
  keeps a rollback index in tamper-evident storage. Both depend on that
  second, protected place. Gauntlet has only process memory (used
  since #59), the key, and the application's configuration.

Two actors matter, and the rest of this ADR grades by them:

- **The storage writer**: can write, replace and delete the stored
  documents (a database account, a backup operator, a compromised
  volume) but has no key.
- **The key holder**: has the key. This includes any build of gauntlet,
  old or new, started with the key mounted.

## Decision

### 1. The threats, and what answers each

| # | Threat | Who | Harm | Answer |
|---|---|---|---|---|
| 1 | Put back an older copy while the service runs | storage writer | removed admins, old passwords and revoked tokens come back | Refused since #59: a running store refuses a lower save number. No change |
| 2 | Put back a copy from before the move to seal version 2 (a version 1 envelope), then wait for a restart | storage writer | as 1, with the oldest data there is | Refused once the application sets the seal-version floor (decision 2) |
| 3 | Put back an older version 2 copy, sealed under a key still in the keyring, then wait for a restart | storage writer | as 1 | **Not refused.** Cut off by changing the key (decision 3) |
| 4 | Put back a copy sealed under a key that has been dropped | storage writer | as 1 | Refused already: `ErrUnknownKey` (version 2) or "did not decrypt" (version 1) |
| 5 | Plant an unencrypted document | storage writer | attacker's own admin | Refused by #168, always |
| 6 | Copy another store's document in, or change the envelope's version, algorithm or key id | storage writer | confusion between stores, or a weaker reading | Refused already: the label and the whole header are authenticated (ADR-0005, ADR-0021) |
| 7 | Run an older build against the current data, key mounted | whoever chooses the image | the old build's fixed weaknesses are live again on real accounts | Builds from before #167 refuse seal version 2 and never overwrite it. Later builds: decision 4 |
| 8 | Delete the document, so the next start is a first run | storage writer who can also read the setup code | a new first admin over the application's data | **Not refused.** The setup code is the guard (ADR-0003). See decision 5 |
| 9 | As 8, but started with an old build that has no setup code, or that writes unencrypted | whoever chooses the image and can delete | as 8 | The old build's own behaviour cannot be changed. What it leaves behind is refused: version 1 by the floor, unencrypted by #168 |
| 10 | Write anything at all, sealed properly | key holder | everything | **Cannot be refused.** Holding the key is being the application |

A downgrade of the cipher is not on the list because there is none to
downgrade to: version 1 and version 2 use the same AES-256-GCM, and
neither can be forged without the key. The floor in decision 2 is the
mechanism that will matter on the day an algorithm is retired for
cause; today it only shrinks the set of copies that can be replayed.

### 2. A seal-version floor, set by the application

Pattern: a minimum accepted version, as a TLS endpoint sets a minimum
protocol version (RFC 8996), reached by expand and contract (Fowler,
"ParallelChange"): one release reads both and writes the new; a later
step stops reading the old.

One method and one error in `persist`, both additive:

- `func (k *Keyring) RequireSealVersion(min int) (*Keyring, error)`
  returns a keyring with the same keys that refuses any envelope whose
  version is below `min`. The receiver is not changed. `min` must be
  between 1 and the version this build writes (2); anything else is an
  error, so a mistaken setting fails at start instead of locking the
  application out of what it writes itself. 1 refuses nothing.
- `ErrSealTooOld`: an envelope in a version this build can read, below
  the keyring's floor. The message gives both numbers. It is checked
  on the version byte before any key is tried, after the check for a
  version this build does not know (`ErrUnsupportedSeal` wins there).
  `Load` and `Reseal` both return it and write nothing; through
  `persist.Open` it arrives inside a `*StartupError`.

The floor lives on the keyring because both constructors that take one
already exist (`EncryptWithKeys`, `NewEncryptedFileBackendWithKeys`),
and `NewEncryptedFileBackend` has no options to carry it.

The number is the application's to write as a literal. The version this
build writes is deliberately not exported: an application that passed
it would refuse its own data on the gauntlet bump that next raises it.

The floor is not on by default, because gauntlet cannot tell a store
that has not been re-sealed yet from an old copy put back; only the
application knows its stores are done. The order for an application:

1. One release takes this gauntlet and calls `Reseal` on every store at
   start (ADR-0021 decision 3). Each store is then version 2 from that
   start, not from its next change.
2. A later release sets `RequireSealVersion(2)`. From then on no copy
   from before step 1 opens.

Setting the floor in the same release as step 1 defeats it: a version 1
copy put back before a restart would be re-sealed and accepted.

### 3. An older copy under a current key is not refused; changing the key is the cut-off

A stored high-water mark is not built. It would have to live outside
the storage it protects, and nothing gauntlet is given is such a place:
kept beside the documents, it is rolled back with them. It would also
make every restore from a backup a two-step act, and every replica
would have to share it.

What is offered instead uses what #167 already built. Pattern: retiring
a key on suspected compromise (NIST SP 800-57 Part 1, section 5.3 and
8.2.3). After an event that must not be undone -- an admin removed for
cause, a token revoked after a leak -- the operator changes the key:
new key current, old key read-only, `Reseal` every store, drop the old
key. Every copy made before that moment, backups included, is then
refused (threat 4). The old key, kept offline, is what a deliberate
restore of such a backup needs, and the storage writer does not have
it.

Between key changes, a storage writer who can also cause or wait for a
restart can put back any copy sealed under a key still in the keyring.
That is the same act as an operator's restore, and gauntlet cannot tell
them apart. `docs/design.md` section 4 already says so; it stays said.

### 4. Old builds are shut out by the data, not by the build

Pattern: a rollback index (Android Verified Boot) or security version
number (UEFI SBAT): the data carries a number the reader must know, and
it is raised only when a release must shut older builds out.

- **Now.** Every build from before #167 refuses a version 2 envelope
  and never writes over it (checked in ADR-0021). A store is version 2
  from its first write by the new release, or from start if the
  application calls `Reseal` there. So one release of #167 shuts out
  every older build; no document version is raised for #169.
- **From now on.** The number already exists: each document's
  `version` (ADR-0002 decision 1), which older builds refuse on open,
  reload and write. New rule: a release that fixes a weakness an older
  build would bring back when run against the same data raises the
  accounts and tokens document versions, with no change to the format.
  Not every release: each raise makes going back a restore, and makes
  replicas still on the old build stop writing until they are updated.
- A build is shut out once the new one has written. Between an upgrade
  and the first write to a store, an older build can still open it.
  Stamping at open was considered and left out: the accounts store is
  written at the first sign-in, and `Reseal` at start already closes
  the gap for the seal.
- An older build that gauntlet shuts out stops; it does not damage the
  data. What it does before reaching the data (its own network
  behaviour, its own setup flow on an empty store) is not gauntlet's to
  change. Keeping old images from being started at all belongs to the
  registry and the deployment.

### 5. A deleted store is a first run, as before

A missing document is how an operator resets (design section 4), and
gauntlet has nowhere to remember that a store once existed. The guards
are the existing ones: a running store never recreates a removed
document; at the next start the setup code (ADR-0003) goes to the log
or the application's hook, which the storage writer does not read.
Nothing is added. With the floor set, a store that an old build created
in the gap (version 1) is refused at the next start of the new build
instead of being adopted.

### 6. Version 1 reading: a floor now, an end at v1.0.0

- Within this major version the version 1 reader stays, as ADR-0021
  says, and ADR-0002 decision 2 requires: refusing by default what the
  last release wrote would break an application on a bump. The floor in
  decision 2 is how an application ends it early.
- At v1.0.0 the version 1 reader is deleted, together with the fields
  #168 deprecates. ADR-0002 decision 4 tags v1.0.0 only once mikroview
  runs on gauntlet, so by then mikroview's version 1 files have been
  read and re-sealed by a v0 release. A deployment that still holds
  version 1 data goes through a v0 release from this one on, and
  `Reseal`, first. `ErrSealTooOld` and `RequireSealVersion` stay.

  Superseded the same day (answer 26a, #170): the version 1 reader and
  `RequireSealVersion` are both removed in a v0 release, #170, once
  each application has re-sealed its stores and then set the floor;
  neither waits for v1.0.0. The #168 fields were deleted outright, not
  deprecated.
- The same shape holds for any later envelope version or algorithm:
  read through the major version in which it was last written, cut off
  early by an application's floor. An algorithm retired for cause gets
  its own additive refusal when that day comes; none is built now.

## Consequences

- **Stored state:** none added. No new field in any document, no new
  document, no document version raised.
- **API:** one method, one error value. apidiff reports additions only.
- **Restore from backup:** unchanged for a copy sealed in version 2
  under a key in the keyring: stop the service, restore, start. A copy
  under a dropped key needs that key added back as read-only. A copy
  from before the move to version 2, in an application that has set the
  floor, needs one start without the floor (and `Reseal`); an
  application that wants this without a rebuild makes the floor a
  setting of its own.
- **Rolling updates:** the floor changes nothing while every store is
  already version 2, which is the condition for setting it. A raised
  document version (decision 4) stops writes on replicas still on the
  old build until they are updated, as every raise has since #29.
- **Several replicas:** the floor is configuration, the same in every
  replica of one release; nothing is shared at run time.
- **#167's open question** (write version 2 in the release that first
  reads it, or one later): with one release, older builds are shut out
  from the first write. With two, the first release still writes
  version 1, so older builds keep working against the data until the
  second; that is the point of the two-release form, and raising a
  document version to shut them out sooner would undo it. The floor
  works the same either way; an application sets it after the release
  that writes version 2. This ADR adds weight to one release.
- **Applications:** birdcage and syenm each need two small changes in
  two releases (call `Reseal` at start; then build their backends from
  a keyring with the floor). Those are changes in other projects and
  are reported, not made, here.
- `docs/using.md`, `docs/design.md` section 4 and
  `docs/security-by-design.md` gain the floor, the key change as the
  cut-off, and the list of what is not refused.

## Open for the owner

**1. The floor: set by each application, or on by default in a later
release.** As decided, an application turns the floor on when it knows
its stores are re-sealed; gauntlet's default never refuses what the
last release wrote. The other way is the #168 way: a later minor
release refuses version 1 unless the application asks for it, flagged
as breaking. Recommended: set by each application. Checked: birdcage
opens its stores with `persist.Encrypt` and syenm with
`persist.NewEncryptedFileBackend`, and neither calls `Reseal` today, so
with a default floor any deployment holding a store not written since
the upgrade (a tokens document can sit for months) would fail to start
on the bump. The default flips at v1.0.0 either way.

**2. A remembered high-water mark, for threat 3.** As decided, none is
built: an older version 2 copy put back across a restart is accepted
until the key is changed. The other way is an optional seam the
application implements (get and raise one number per store), which
only helps if the application keeps it somewhere the storage writer
cannot reach, and which turns every restore into a deliberate reset of
that number. Recommended: do not build it. Checked: from their wiring,
birdcage keeps its stores as rows in its one database and syenm as
files in one directory; neither has a second place with a different
set of writers, so the seam would have no honest implementation today.

### Answers

- 2026-12-11, item 1, answer 26a: the floor is set by each
  application, not on by default. Each application re-seals its stores
  at start for one release, then sets the floor.
- 2026-12-11, #167's open question, answer 24a: version 2 is written in
  the same release that first reads it. Older builds are shut out from
  the first write.
- 2026-12-11, item 2: no separate answer is recorded; the
  recommendation stands and no high-water mark is built.
- Later: #170 removes version 1 reading and the floor option, so
  version 2 is always required.
