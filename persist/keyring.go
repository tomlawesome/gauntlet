package persist

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// keyIDInfo is the HKDF info string a key's id is derived under
// (ADR-0021 decision 2). The id is a key check value: derived from the
// key, never assigned, so two replicas given the same key agree on it.
const (
	keyIDInfo  = "gauntlet/seal/key-id"
	keyIDBytes = 8
)

// Keyring is the set of keys an encrypting backend uses (#167,
// ADR-0021): one current key, which seals every write, and any number of
// read-only keys, which only open. A version 2 envelope names the key it
// was sealed under, so opening picks that key; a version 1 envelope
// names none, so each key is tried, the current one first.
//
// A read-only key need not be an old one. Rotation is three steps: give
// every process the new key as read-only; then make it current with the
// old one read-only; then drop the old one once every store has been
// re-sealed (Encrypted.Reseal) and no backup sealed under it is wanted.
type Keyring struct {
	current []byte
	// currentID is current's 8-byte id, as a string.
	currentID string
	// all holds every key, current first, for version 1 envelopes.
	all [][]byte
	// byID maps a key's 8-byte id (as a string) to the key.
	byID map[string][]byte
	// floor is the lowest envelope version opened (#169, ADR-0022
	// decision 2). Zero means 1: nothing this build reads is refused.
	floor int
}

// NewKeyring returns a keyring that seals under current and opens under
// current and every readOnly key. Each key must be at least MinKeyBytes
// and is copied, so the caller may clear its own slices afterwards. The
// same key given twice is kept once; two different keys with the same id
// are refused.
func NewKeyring(current []byte, readOnly ...[]byte) (*Keyring, error) {
	k := &Keyring{byID: make(map[string][]byte, 1+len(readOnly))}
	for _, key := range append([][]byte{current}, readOnly...) {
		if len(key) < MinKeyBytes {
			return nil, fmt.Errorf("persist: key material is %d bytes, want at least %d", len(key), MinKeyBytes)
		}
		id, err := deriveKeyID(key)
		if err != nil {
			return nil, err
		}
		if have, ok := k.byID[string(id)]; ok {
			if subtle.ConstantTimeCompare(have, key) == 1 {
				continue
			}
			return nil, fmt.Errorf("persist: two different keys share the key id %x", id)
		}
		dup := bytes.Clone(key)
		if len(k.all) == 0 {
			k.currentID = string(id)
		}
		k.byID[string(id)] = dup
		k.all = append(k.all, dup)
	}
	k.current = k.all[0]
	return k, nil
}

// KeyID returns the id a version 2 envelope sealed under key carries, as
// 16 lower-case hex digits: the same id ErrUnknownKey's message names,
// so an operator can tell which key file a document needs.
func KeyID(key []byte) (string, error) {
	if len(key) < MinKeyBytes {
		return "", fmt.Errorf("persist: key material is %d bytes, want at least %d", len(key), MinKeyBytes)
	}
	id, err := deriveKeyID(key)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(id), nil
}

func deriveKeyID(key []byte) ([]byte, error) {
	id, err := hkdf.Key(sha256.New, key, nil, keyIDInfo, keyIDBytes)
	if err != nil {
		return nil, fmt.Errorf("persist: deriving key id: %w", err)
	}
	return id, nil
}

// RequireSealVersion returns a keyring with the same keys that refuses
// any sealed document whose envelope version is below min, with
// ErrSealTooOld, before any key is tried (#169, ADR-0022 decision 2).
// The receiver is not changed. min must be between 1 and the version
// this build writes (2); 1 refuses nothing. The argument is the floor,
// not a ratchet: calling it again on the result sets a new floor.
//
// Set it only once every store has been re-sealed (Encrypted.Reseal at
// start in an earlier release): gauntlet cannot tell a store not yet
// re-sealed from an older copy put back. Pass the literal number; the
// version this build writes is not exported, so a later gauntlet that
// writes a newer version does not raise the floor on its own.
func (k *Keyring) RequireSealVersion(min int) (*Keyring, error) {
	if !k.usable() {
		return nil, errNoKeyring
	}
	if min < 1 || min > sealWriteVersion {
		return nil, fmt.Errorf("persist: seal version floor %d is out of range: want 1 to %d", min, sealWriteVersion)
	}
	// A shallow copy: the key slices and map are never changed after
	// NewKeyring, so sharing them is safe.
	floored := *k
	floored.floor = min
	return &floored, nil
}

// sealFloor returns the lowest envelope version k opens.
func (k *Keyring) sealFloor() int {
	if k.floor < 1 {
		return 1
	}
	return k.floor
}

// usable reports whether k was made by NewKeyring: a nil or zero
// Keyring has no key to seal with.
func (k *Keyring) usable() bool { return k != nil && len(k.current) > 0 }

var errNoKeyring = errors.New("persist: no keyring (want one from NewKeyring)")

// String, GoString, Format and MarshalText keep the keys out of every
// printed, logged or marshalled form of a Keyring (#175): each gives
// only the number of keys, e.g. "Keyring(3 keys)", whatever the verb.
// They have value receivers so a Keyring held by value, a struct field
// included, is covered as well as a *Keyring. MarshalText, not
// slog.LogValuer, is what slog's text and JSON handlers use: a value
// LogValue cannot see a nil *Keyring, and slog would log the panic,
// where fmt and slog print it as "<nil>" and encoding/json as null.
func (k Keyring) String() string {
	if len(k.all) == 1 {
		return "Keyring(1 key)"
	}
	return fmt.Sprintf("Keyring(%d keys)", len(k.all))
}

// GoString implements fmt.GoStringer; see String.
func (k Keyring) GoString() string { return k.String() }

// Format implements fmt.Formatter, so no verb (%x, %d, %+v ...) reaches
// the key bytes; see String.
func (k Keyring) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

// MarshalText implements encoding.TextMarshaler, used by slog's
// handlers and encoding/json; see String.
func (k Keyring) MarshalText() ([]byte, error) { return []byte(k.String()), nil }
