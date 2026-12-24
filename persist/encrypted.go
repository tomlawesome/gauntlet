package persist

import (
	"context"
	"errors"
	"fmt"
)

// AtRest is an optional Backend capability: saying whether a copy of
// the backend's storage -- a database dump, a backup, a lost drive --
// carries the document in the clear. Encrypted answers true, since
// everything it hands its inner backend is ciphertext; Memory answers
// true because it has no storage for a copy to be taken of. A backend
// that does not implement it is taken to store plaintext, which is the
// fail-closed reading: gauntlet refuses such a backend at open for
// every store it keeps -- accounts, tokens and sign-in history -- with
// no option to accept it (#50, #168). A backend
// that wraps another (a write-behind queue, say) should forward its
// inner backend's answer.
type AtRest interface {
	ProtectedAtRest() bool
}

// EncryptOptions configures Encrypt.
type EncryptOptions struct {
	// Label names the store the ciphertext belongs to -- "accounts",
	// "tokens" -- and is authenticated with every document (the AEAD's
	// additional data), so a document copied from one store into
	// another fails to open there instead of silently decrypting as
	// something else. It must be the same string every time the same
	// store is opened; it is not the key, and not secret. Required: an
	// empty label is refused rather than defaulted from
	// Backend.Describe, which is written for logs and may change
	// wording between releases.
	Label string
}

// Encrypted is a Backend that seals every document under a key before
// handing it to the Backend it wraps, and opens it after: AES-256-GCM,
// with the key derived from the caller's material via HKDF-SHA256, a
// fresh random salt and nonce on every save, and the store's Label as
// additional authenticated data (see seal.go for the envelope). The
// inner backend -- an application's database table, mikroview's
// Postgres blob, a file -- only ever sees ciphertext, so a dump or a
// backup of it carries no TOTP secret and no passkey public key, and
// a document altered there fails to open rather than being read as if
// it were valid (#50; EncryptedFileBackend had this for files alone
// since #18, and is now this type over the plain file backend).
//
// The document the inner backend stores is a small JSON object,
// {"sealed": "<base64>"} (textEnvelope), so a backend that keeps the
// document in a text column or validates it as JSON is unaffected by
// the wrapping; the file backend alone keeps mikroview's binary form.
// Versions and conflicts are the inner backend's: the wrapper changes
// the bytes, not the compare-and-swap around them.
//
// The keys stay the application's (docs/design.md §1.7): reading key
// files and mounting them are its job. Rotation is a Keyring (#167): a
// current key that seals every write, and read-only keys that still
// open what older keys sealed, so every Save re-seals under the current
// key and Reseal does it without a change. One keyring serves every
// store an application has; the Label keeps the stores' documents
// apart. A keyring from Keyring.RequireSealVersion also refuses an
// envelope below its floor (ErrSealTooOld, #169), and nothing is written
// then.
type Encrypted struct {
	inner Backend
	keys  *Keyring
	aad   []byte
	// binary selects the raw envelope over the text one on Save; only
	// EncryptedFileBackend sets it, keeping the binary form mikroview's
	// files use. Load accepts both forms regardless.
	binary bool
}

// Encrypt wraps inner so every read decrypts and every write encrypts
// under key: EncryptWithKeys with a keyring of that one key. It refuses
// a key shorter than MinKeyBytes rather than derive a weaker cipher key
// from it, refuses an empty Label (see EncryptOptions), and copies key
// so the caller may reuse or clear its own slice afterwards.
func Encrypt(inner Backend, key []byte, opts EncryptOptions) (*Encrypted, error) {
	if err := checkEncryptArgs(inner, opts); err != nil {
		return nil, err
	}
	keys, err := NewKeyring(key)
	if err != nil {
		return nil, err
	}
	return newEncrypted(inner, keys, []byte(opts.Label), false)
}

// EncryptWithKeys wraps inner so every read opens under any key in keys
// and every write seals under its current key (#167). It refuses a nil
// inner backend, a nil keyring and an empty Label.
func EncryptWithKeys(inner Backend, keys *Keyring, opts EncryptOptions) (*Encrypted, error) {
	if err := checkEncryptArgs(inner, opts); err != nil {
		return nil, err
	}
	return newEncrypted(inner, keys, []byte(opts.Label), false)
}

func checkEncryptArgs(inner Backend, opts EncryptOptions) error {
	if inner == nil {
		return errors.New("persist: Encrypt needs a backend to wrap")
	}
	if opts.Label == "" {
		return errors.New("persist: Encrypt needs a label naming the store (EncryptOptions.Label)")
	}
	return nil
}

func newEncrypted(inner Backend, keys *Keyring, aad []byte, binary bool) (*Encrypted, error) {
	if !keys.usable() {
		return nil, errNoKeyring
	}
	return &Encrypted{inner: inner, keys: keys, aad: aad, binary: binary}, nil
}

// Describe is the inner backend's: it says where the document lives,
// which the wrapping does not change, and it never includes the key.
func (b *Encrypted) Describe() string { return b.inner.Describe() }

func (b *Encrypted) Close() error { return b.inner.Close() }

// ProtectedAtRest implements AtRest: everything the inner backend
// stores is ciphertext.
func (b *Encrypted) ProtectedAtRest() bool { return true }

// Load reads the inner backend's document and decrypts it. A document
// that fails to decrypt -- the wrong key, a document altered or written
// by something else, or one copied in from a store with a different
// Label -- is a real error, not a missing-document case: treating it as
// absent would silently reopen a first-run setup on top of a store that
// actually holds data. Callers funnelling through Open get the
// fail-closed *StartupError that produces.
//
// A plaintext document is refused the same way: anyone who can write
// the inner backend could otherwise put a document of their own there
// and have it accepted (#168). Load never writes.
func (b *Encrypted) Load(ctx context.Context) (Snapshot, error) {
	snap, _, err := b.open(ctx, false, true)
	return snap, err
}

// Reseal makes the stored document what a Save would write now: a
// version 2 envelope under the keyring's current key (#167, ADR-0021
// decision 3). It loads and opens the document; if it is already that,
// it writes nothing and returns false. Otherwise it seals the same
// plaintext and saves it under the version it was read at, and returns
// true. A store never written returns false. A document Load refuses is
// refused with the same error, and nothing is written. On ErrConflict it
// starts again once, then returns the conflict.
//
// Every Save already re-seals, so Reseal is only needed to finish a key
// rotation without waiting for a change: a false from every store means
// the old key is no longer needed for live data.
func (b *Encrypted) Reseal(ctx context.Context) (resealed bool, err error) {
	_, resealed, err = b.open(ctx, true, true)
	return resealed, err
}

// open is Load and Reseal: load, open, and (reseal only) write back in
// place when the document is not yet current. The write is made against
// the version read, so a write that landed in between is not
// overwritten; on that conflict it starts again once.
func (b *Encrypted) open(ctx context.Context, reseal, retryConflict bool) (Snapshot, bool, error) {
	snap, err := b.inner.Load(ctx)
	if err != nil || !snap.Exists {
		return snap, false, err
	}
	plain, current, err := openSealed(b.keys, b.aad, snap.Payload)
	if err != nil {
		return Snapshot{}, false, fmt.Errorf("persist: %s: %w", b.inner.Describe(), err)
	}
	if !reseal || current {
		snap.Payload = plain
		return snap, false, nil
	}

	sealed, err := b.seal(plain)
	if err != nil {
		return Snapshot{}, false, err
	}
	version, err := b.inner.Save(ctx, sealed, snap.Version)
	if errors.Is(err, ErrConflict) && retryConflict {
		return b.open(ctx, reseal, false)
	}
	if err != nil {
		return Snapshot{}, false, fmt.Errorf("persist: %s: re-sealing the document in place: %w", b.inner.Describe(), err)
	}
	snap.Payload = plain
	snap.Version = version
	return snap, true, nil
}

// Save encrypts payload and writes it through the inner backend, which
// still performs the version check against whatever ciphertext it
// currently holds.
func (b *Encrypted) Save(ctx context.Context, payload []byte, expect int64) (int64, error) {
	sealed, err := b.seal(payload)
	if err != nil {
		return 0, err
	}
	return b.inner.Save(ctx, sealed, expect)
}

func (b *Encrypted) seal(payload []byte) ([]byte, error) {
	var sealed []byte
	var err error
	if b.binary {
		sealed, err = sealDocument(b.keys.keys().current, b.aad, payload)
	} else {
		sealed, err = sealText(b.keys.keys().current, b.aad, payload)
	}
	if err != nil {
		return nil, fmt.Errorf("persist: encrypting %s: %w", b.inner.Describe(), err)
	}
	return sealed, nil
}

// Version implements VersionReader without decrypting anything: the
// inner backend's own Version when it has one, otherwise its Load with
// the payload dropped. The version is the inner backend's token for
// whatever bytes it holds, ciphertext or not, so unlike Load this never
// fails on a document sealed under a different key -- which is what
// lets a running server notice that a document it cannot open has
// changed, and say so, rather than stall.
func (b *Encrypted) Version(ctx context.Context) (version int64, exists bool, err error) {
	if vr, ok := b.inner.(VersionReader); ok {
		return vr.Version(ctx)
	}
	snap, err := b.inner.Load(ctx)
	if err != nil {
		return 0, false, err
	}
	return snap.Version, snap.Exists, nil
}
