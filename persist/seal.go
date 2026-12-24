package persist

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
)

// The sealing primitives every encrypting backend in this package is
// built on: Encrypted (encrypted.go) and, through it,
// EncryptedFileBackend (encrypted_file.go). They started life inside
// encrypted_file.go (issue #18) and moved here unchanged when #50 put
// the same envelope in front of every backend, so there is exactly one
// place that turns key material into ciphertext and back.

// MinKeyBytes is the shortest key mikroview's own key-file rule accepts
// (internal/retention.MinKeyBytes) and the floor Encrypt and
// NewEncryptedFileBackend enforce here (issue #18): thirty-two bytes
// because that is the size of the AES-256 key every document is
// ultimately sealed with, so nothing weaker than the documented cipher
// strength can stand in for it. Where the key bytes come from -- a file
// the operator mounts, or anything else -- is the calling application's
// job, not this package's; gauntlet only ever sees the raw material.
const MinKeyBytes = 32

// sealMagic, sealVersion, saltBytes and sealHeaderBytes, plus the HKDF
// info string sealInfo below, are mikroview's version 1 envelope
// (internal/retention/seal.go, internal/retention/key.go), copied
// unchanged so a document mikroview wrote still loads here
// byte-for-byte (issue #18). Since #167 they are read only: nothing
// writes version 1 any more (see the version 2 group below). Changing
// any of them would silently stop reading mikroview's existing files.
// The AES-GCM nonce (12 bytes) and tag (16 bytes) that follow the
// header come straight from the cipher (aead.NonceSize(),
// aead.Overhead()).
const (
	sealMagic       = "MVS1"
	sealVersion     = 1
	saltBytes       = 16
	sealHeaderBytes = len(sealMagic) + 1 + saltBytes

	// sealInfo is the HKDF domain-separation string mikroview's
	// internal/retention used for its file-backed stores
	// (StateStoreKeyInfo, "the state store" meaning any one-document-
	// per-file store, accounts included) -- not a gauntlet-specific
	// name, kept exactly so the derived key matches.
	sealInfo = "mikroview/state-store/v1/"
)

// Version 2 (#167, ADR-0021 decision 1). Bytes 0 to 13 are the same for
// every algorithm: magic, version, algorithm, key id. What follows
// belongs to the algorithm (sealSuites). The magic stays MVS1, so an
// older build refuses a version 2 document as an unsupported version
// rather than taking it for plaintext.
//
// sealWriteVersion and sealWriteAlgorithm name what is written. A new
// algorithm is a sealSuites entry, read by one release and written
// (by changing sealWriteAlgorithm) by a later one.
const (
	sealWriteVersion   = 2
	sealWriteAlgorithm = 0x01
	// sealV2FixedBytes is magic, version, algorithm and key id.
	sealV2FixedBytes = len(sealMagic) + 1 + 1 + keyIDBytes
)

// ErrUnsupportedSeal is a sealed document in a version or algorithm
// this build does not read. The message gives the number.
var ErrUnsupportedSeal = errors.New("persist: sealed document is in a version or algorithm this build does not read")

// ErrSealTooOld is a sealed document in a version this build reads,
// below the keyring's floor (Keyring.RequireSealVersion, #169). The
// message gives the document's version and the floor. Nothing is
// written when it is returned.
var ErrSealTooOld = errors.New("persist: sealed document is older than this application accepts")

// ErrUnknownKey is a version 2 sealed document whose key id is not in
// the keyring. The message gives the id as 16 hex digits, the form
// KeyID returns.
var ErrUnknownKey = errors.New("persist: sealed document names a key that is not in the keyring")

// textEnvelope is the sealed envelope in the form Encrypted stores
// through an arbitrary backend (#50): a JSON object whose one member is
// the binary envelope sealDocument makes, in standard base64. A backend
// that keeps "the JSON document" in a text column -- mikroview's
// store_blob and birdcage's planned auth_store are both `payload text`
// -- cannot hold the binary form (Postgres refuses bytes that are not
// UTF-8 in a text column), and a backend that validates JSON would
// refuse it too. The member name is the one thing that tells a sealed
// document from a plaintext accounts or tokens document, whose
// top-level members are "version" and "users" or "tokens" -- see
// decodeEnvelope. The file backend writes the binary form
// (EncryptedFileBackend), the form mikroview's files are in; both forms
// open everywhere.
type textEnvelope struct {
	Sealed []byte `json:"sealed"`
}

// errNotSealed is the open-side error for bytes that are neither form of
// envelope -- a plaintext document, or something else entirely. Encrypted
// matches it to tell "this is the plaintext an upgrade should seal" from
// "this is ciphertext that failed to open", which are different answers
// (see Encrypted.Load).
var errNotSealed = errors.New("persist: not a sealed document")

// aeadFor builds the AES-256-GCM cipher for one call: a key derived from
// material and salt under info, wrapped in GCM. One function for every
// version and suite, so there is exactly one place that turns derived
// key material into a cipher.AEAD.
func aeadFor(material, salt []byte, info string) (cipher.AEAD, error) {
	derived, err := hkdf.Key(sha256.New, material, salt, info, 32)
	if err != nil {
		return nil, fmt.Errorf("persist: deriving key: %w", err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, fmt.Errorf("persist: cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("persist: gcm: %w", err)
	}
	return aead, nil
}

// sealSuite is one version 2 algorithm: everything after the key id.
// The suite is fixed as a whole, not assembled from parts.
type sealSuite struct {
	saltBytes int
	aead      func(material, salt []byte) (cipher.AEAD, error)
}

// sealSuites is the version 2 algorithm table, fixed at compile time.
// There is no way to register one from outside: an algorithm an
// application could add would be a way to weaken at-rest encryption.
var sealSuites = map[byte]sealSuite{
	// 0x01: HKDF-SHA256 per seal (salt 16 bytes), AES-256-GCM, 12-byte
	// nonce, 16-byte tag. Its info string differs from version 1's, so
	// the two versions never share a cipher key.
	0x01: {saltBytes: 16, aead: func(material, salt []byte) (cipher.AEAD, error) {
		return aeadFor(material, salt, "gauntlet/seal/v2/aes-256-gcm")
	}},
}

// sealDocument encrypts plaintext under material into a version 2
// envelope, with a fresh random salt and nonce on every call, so two
// seals of the same bytes never produce the same ciphertext.
//
// Envelope: magic (4) | version 2 (1) | algorithm (1) | key id (8) |
// salt (16) | nonce (12) | ciphertext with GCM tag. The associated data
// is everything before the nonce followed by aad (the store's label), so
// every header byte is authenticated; GCM authenticates the nonce.
func sealDocument(material, aad, plaintext []byte) ([]byte, error) {
	suite := sealSuites[sealWriteAlgorithm]
	id, err := deriveKeyID(material)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, suite.saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("persist: generating salt: %w", err)
	}
	aead, err := suite.aead(material, salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("persist: generating nonce: %w", err)
	}

	header := sealV2FixedBytes + len(salt)
	dst := make([]byte, 0, header+len(nonce)+len(plaintext)+aead.Overhead())
	dst = append(dst, sealMagic...)
	dst = append(dst, sealWriteVersion, sealWriteAlgorithm)
	dst = append(dst, id...)
	dst = append(dst, salt...)
	ad := append(append(make([]byte, 0, header+len(aad)), dst...), aad...)
	dst = append(dst, nonce...)
	return aead.Seal(dst, nonce, plaintext, ad), nil
}

// sealText is sealDocument in the textEnvelope form.
func sealText(material, aad, plaintext []byte) ([]byte, error) {
	sealed, err := sealDocument(material, aad, plaintext)
	if err != nil {
		return nil, err
	}
	// encoding/json writes a []byte member as standard base64 itself;
	// a marshal of this shape cannot fail.
	return json.Marshal(textEnvelope{Sealed: sealed})
}

// decodeEnvelope recognises either envelope form and returns the binary
// envelope inside it. Bytes that are neither -- a plaintext document,
// or anything else -- are errNotSealed; a text envelope whose base64
// does not decode is reported as its own error, since it is a sealed
// document that has been damaged rather than one that was never
// sealed.
//
// The text form is recognised by shape, not by a byte prefix, because a
// text column may legitimately hand back the JSON with different
// whitespace than it was given: it must be a JSON object with the one
// member textEnvelope has. A plaintext accounts or tokens document is a
// JSON object too, but without that member, so it is reported as
// errNotSealed, never mistaken for ciphertext.
func decodeEnvelope(payload []byte) ([]byte, error) {
	if bytes.HasPrefix(payload, []byte(sealMagic)) {
		return payload, nil
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errNotSealed
	}
	var head struct {
		Sealed json.RawMessage `json:"sealed"`
	}
	if err := json.Unmarshal(trimmed, &head); err != nil || head.Sealed == nil {
		return nil, errNotSealed
	}
	var env textEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("persist: sealed document is damaged: %w", err)
	}
	return env.Sealed, nil
}

// sealReaders is one reader per envelope version, fixed at compile
// time. A reader returns the plaintext and whether the envelope is
// already what a write would produce now (the writing version and
// algorithm, under the current key), which is all Reseal needs.
var sealReaders = map[byte]func(keys *Keyring, aad, envelope []byte) ([]byte, bool, error){
	1: openV1,
	2: openV2,
}

// openSealed opens either envelope form under keys. A failure to open
// -- wrong key, wrong aad, or a document that has been altered -- is
// one class of error, "did not decrypt": an operator can only respond
// to all of them the same way. The exceptions are bytes that are not an
// envelope at all (errNotSealed, which names a plaintext document
// rather than damaged ciphertext), and, for version 2, a version or
// algorithm this build does not read (ErrUnsupportedSeal) or a key not
// in the keyring (ErrUnknownKey), which name what is missing, and a
// version below the keyring's floor (ErrSealTooOld).
func openSealed(keys *Keyring, aad, payload []byte) (plain []byte, current bool, err error) {
	envelope, err := decodeEnvelope(payload)
	if err != nil {
		return nil, false, err
	}
	// From here on the bytes claimed to be an envelope (the magic
	// prefix, or the text form's member), so what fails is damaged
	// ciphertext, never a plaintext document: none of these is
	// errNotSealed.
	if len(envelope) < len(sealMagic)+1 {
		return nil, false, errors.New("persist: sealed document is truncated (too short)")
	}
	if string(envelope[:len(sealMagic)]) != sealMagic {
		return nil, false, errors.New("persist: sealed document is damaged (no magic)")
	}
	version := envelope[len(sealMagic)]
	reader, ok := sealReaders[version]
	if !ok {
		return nil, false, fmt.Errorf("persist: unsupported sealed-document version %d: %w", version, ErrUnsupportedSeal)
	}
	// The floor is judged on the version byte alone, before any key is
	// tried (ADR-0022 decision 2).
	if keys.usable() && int(version) < keys.sealFloor() {
		return nil, false, fmt.Errorf("persist: sealed document is version %d, and this application accepts version %d or later -- an older copy has been put back, or the store was not re-sealed before the floor was set; Reseal under this keyring is refused too. Restore the newer copy, unless you put this one here yourself or this install never ran a release that calls Reseal: only then open the store once without the floor, call Reseal, then set the floor again: %w", version, keys.sealFloor(), ErrSealTooOld)
	}
	return reader(keys, aad, envelope)
}

// openV1 reads mikroview's version 1 envelope, exactly as before #167:
// the label alone as associated data. It names no key, so each key is
// tried, the current one first. It is never current: a write always
// produces version 2.
func openV1(keys *Keyring, aad, envelope []byte) ([]byte, bool, error) {
	if len(envelope) < sealHeaderBytes {
		return nil, false, errors.New("persist: sealed document is truncated (too short)")
	}
	salt := envelope[len(sealMagic)+1 : sealHeaderBytes]
	rest := envelope[sealHeaderBytes:]
	var lastErr error
	for _, key := range keys.keys().all {
		aead, err := aeadFor(key, salt, sealInfo)
		if err != nil {
			return nil, false, err
		}
		if len(rest) < aead.NonceSize() {
			return nil, false, errors.New("persist: not a sealed document (truncated)")
		}
		plain, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], aad)
		if err == nil {
			return plain, false, nil
		}
		lastErr = err
	}
	return nil, false, didNotDecrypt(lastErr)
}

// openV2 reads a version 2 envelope. The checks run in a fixed order,
// all before any decryption: algorithm, then key id, then length. So a
// tampered key id reports ErrUnknownKey, not "did not decrypt".
func openV2(keys *Keyring, aad, envelope []byte) ([]byte, bool, error) {
	if len(envelope) < sealV2FixedBytes {
		return nil, false, errors.New("persist: sealed document is truncated (too short)")
	}
	alg := envelope[len(sealMagic)+1]
	suite, ok := sealSuites[alg]
	if !ok {
		return nil, false, fmt.Errorf("persist: unsupported sealed-document algorithm %d: %w", alg, ErrUnsupportedSeal)
	}
	// Key ids are public, so a plain comparison (the map lookup) is fine.
	id := envelope[len(sealMagic)+2 : sealV2FixedBytes]
	key, ok := keys.keys().byID[string(id)]
	if !ok {
		return nil, false, fmt.Errorf("persist: sealed document names key id %x: %w", id, ErrUnknownKey)
	}
	header := sealV2FixedBytes + suite.saltBytes
	if len(envelope) < header {
		return nil, false, errors.New("persist: sealed document is truncated (too short)")
	}
	aead, err := suite.aead(key, envelope[sealV2FixedBytes:header])
	if err != nil {
		return nil, false, err
	}
	if len(envelope) < header+aead.NonceSize()+aead.Overhead() {
		return nil, false, errors.New("persist: sealed document is truncated (too short)")
	}
	ad := append(append(make([]byte, 0, header+len(aad)), envelope[:header]...), aad...)
	nonce := envelope[header : header+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, envelope[header+aead.NonceSize():], ad)
	if err != nil {
		return nil, false, didNotDecrypt(err)
	}
	current := alg == sealWriteAlgorithm && string(id) == keys.keys().currentID
	return plain, current, nil
}

// didNotDecrypt is the one error for a document that names no missing
// key or version and still fails authentication.
func didNotDecrypt(err error) error {
	// The label (a file's path) is part of what is authenticated, so a
	// document that was moved -- a file mounted at a different path
	// than it was written at, or a document copied into another store's
	// row -- fails exactly like a wrong key, and a backup taken at the
	// old path fails the same way. Said here, because the startup
	// advice that follows ("restore from a backup") cannot help with
	// that case.
	return fmt.Errorf("persist: did not decrypt -- wrong key, the document has been altered, or it was moved from the store it was written for: %w", err)
}
