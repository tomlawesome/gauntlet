package persist

import "context"

// EncryptedFileBackend is Encrypted over the plain single-file backend:
// every document a file-backed store writes is ciphertext under the key
// the caller provides, with the file's path as the label the envelope
// is bound to. A hand-edited or tampered file, or one opened under the
// wrong key, fails Load outright rather than being read as if it were
// valid -- see Encrypted.Load.
//
// This is gauntlet's only file backend (docs/security-by-design.md):
// there is no unencrypted mode to fall back to, and the plain
// single-file mechanics live in the unexported fileBackend this type
// wraps. It writes the binary envelope, not the text one Encrypt writes
// (see seal.go). It reads a file mikroview's own
// internal/persist.EncryptedFileBackend wrote (version 1, #18), but
// since #167 it writes version 2, which mikroview does not read: a file
// gauntlet has rewritten no longer opens in mikroview. It never
// migrates a plaintext file: gauntlet has never written one.
//
// Ported from mikroview's internal/persist.EncryptedFileBackend (#853
// there, #18 here). This type takes raw key bytes, or a Keyring,
// directly: reading a key file, or deciding a store has no key and
// therefore no persistence, stays the calling application's job
// (docs/design.md §1.7). Since #50 it is a thin shape over Encrypted,
// kept as its own type so existing callers and apidiff see no change.
type EncryptedFileBackend struct {
	enc *Encrypted
}

// NewEncryptedFileBackend wraps the file at path so every read decrypts
// and every write encrypts under key: NewEncryptedFileBackendWithKeys
// with a keyring of that one key. It refuses an empty path, and a key
// shorter than MinKeyBytes rather than derive a weaker cipher key from
// it, and copies key so the caller may reuse or clear its own slice
// afterwards.
func NewEncryptedFileBackend(path string, key []byte) (*EncryptedFileBackend, error) {
	return newEncryptedFileBackendForPath(path, path, key)
}

// NewEncryptedFileBackendWithKeys wraps the file at path so every read
// opens under any key in keys and every write seals under its current
// key (#167). It refuses an empty path and a nil keyring.
func NewEncryptedFileBackendWithKeys(path string, keys *Keyring) (*EncryptedFileBackend, error) {
	return newEncryptedFileBackendWithRing(path, path, keys)
}

// newEncryptedFileBackendForPath is NewEncryptedFileBackend with the
// bytes-on-disk location and the AAD-binding location told apart. Every
// ordinary caller reads a document from exactly where it lives and uses
// NewEncryptedFileBackend; this exists for persist/testdata's
// cross-app fixture (TestEncryptedFileBackendOpensMikroviewFixture),
// which reads ciphertext from wherever this checkout put it while the
// AAD it must match is the logical path mikroview's own code sealed it
// under.
func newEncryptedFileBackendForPath(realPath, logicalPath string, key []byte) (*EncryptedFileBackend, error) {
	// Refused here rather than left for the first Save, so a store with
	// no path configured fails at startup instead of after setup.
	if realPath == "" {
		return nil, errNoPath
	}
	keys, err := NewKeyring(key)
	if err != nil {
		return nil, err
	}
	return newEncryptedFileBackendWithRing(realPath, logicalPath, keys)
}

func newEncryptedFileBackendWithRing(realPath, logicalPath string, keys *Keyring) (*EncryptedFileBackend, error) {
	if realPath == "" {
		return nil, errNoPath
	}
	enc, err := newEncrypted(newFileBackend(realPath), keys, []byte(logicalPath), true)
	if err != nil {
		return nil, err
	}
	return &EncryptedFileBackend{enc: enc}, nil
}

func (b *EncryptedFileBackend) Describe() string { return b.enc.Describe() }

func (b *EncryptedFileBackend) Close() error { return b.enc.Close() }

// ProtectedAtRest implements AtRest: the file holds ciphertext only.
func (b *EncryptedFileBackend) ProtectedAtRest() bool { return true }

// Load reads the file and decrypts it -- see Encrypted.Load for what a
// failure means and why it is never treated as a missing document.
func (b *EncryptedFileBackend) Load(ctx context.Context) (Snapshot, error) {
	return b.enc.Load(ctx)
}

// Save encrypts payload and writes it through the wrapped file backend,
// which still performs the version check against whatever ciphertext is
// currently on disk.
func (b *EncryptedFileBackend) Save(ctx context.Context, payload []byte, expect int64) (int64, error) {
	return b.enc.Save(ctx, payload, expect)
}

// Version implements VersionReader by reading the raw (still
// encrypted) file's version without decrypting it -- see
// Encrypted.Version.
func (b *EncryptedFileBackend) Version(ctx context.Context) (version int64, exists bool, err error) {
	return b.enc.Version(ctx)
}

// Reseal makes the file what a Save would write now, keeping the binary
// form -- see Encrypted.Reseal.
func (b *EncryptedFileBackend) Reseal(ctx context.Context) (resealed bool, err error) {
	return b.enc.Reseal(ctx)
}
