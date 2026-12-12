package persist_test

// The seal-version floor (#169, docs/adr/0022-old-builds-and-old-copies.md
// decision 2): Keyring.RequireSealVersion and ErrSealTooOld. Written from
// the specification alone. Envelopes are built by hand with the helpers
// in seal_v2_test.go (handSealV1, handSealV2, handBuildV2), so the
// version byte the floor judges is the one this file wrote.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tomlawesome/gauntlet/persist"
)

// floored returns keys.RequireSealVersion(min), failing the test on error.
func floored(t *testing.T, keys *persist.Keyring, min int) *persist.Keyring {
	t.Helper()
	k, err := keys.RequireSealVersion(min)
	if err != nil {
		t.Fatalf("RequireSealVersion(%d): %v", min, err)
	}
	if k == nil {
		t.Fatalf("RequireSealVersion(%d) returned a nil keyring and no error", min)
	}
	return k
}

// wantTooOld checks err is ErrSealTooOld, names the envelope's version
// (1) and the floor (2), and is not one of the other seal refusals.
func wantTooOld(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, persist.ErrSealTooOld) {
		t.Errorf("%s = %v, want errors.Is ErrSealTooOld", what, err)
		return
	}
	if errors.Is(err, persist.ErrUnsupportedSeal) || errors.Is(err, persist.ErrUnknownKey) {
		t.Errorf("%s = %v, also matches ErrUnsupportedSeal or ErrUnknownKey", what, err)
	}
	if strings.Contains(err.Error(), "did not decrypt") {
		t.Errorf("%s = %q: a key was tried before the version was judged", what, err)
	}
	if msg := err.Error(); !mentionsNumber(msg, 1) || !mentionsNumber(msg, 2) {
		t.Errorf("%s message %q does not name both the envelope's version 1 and the floor 2", what, msg)
	}
}

func sameSnapshot(t *testing.T, what string, before, after persist.Snapshot) {
	t.Helper()
	if !bytes.Equal(before.Payload, after.Payload) || before.Version != after.Version || before.Exists != after.Exists {
		t.Errorf("%s changed the inner backend: (%q, v%d) -> (%q, v%d)", what, before.Payload, before.Version, after.Payload, after.Version)
	}
}

// ---- A1.1: a floor of 1 refuses nothing ----

func TestRequireSealVersion1OpensV1AndV2(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x81)
	ring := floored(t, mustKeyring(t, k), 1)
	for name, env := range map[string][]byte{
		"v1": handSealV1(t, k, "accounts", []byte(docPlain)),
		"v2": handSealV2(t, k, "accounts", []byte(docPlain)),
	} {
		t.Run(name, func(t *testing.T) {
			snap, err := withKeys(t, memHolding(t, textForm(t, env)), ring, "accounts").Load(ctx)
			if err != nil || string(snap.Payload) != docPlain {
				t.Errorf("Load under a floor of 1 = (%q, %v), want the plaintext", snap.Payload, err)
			}
		})
	}
}

// ---- A1.2: a floor of 2 keeps every key and seals as before ----

func TestFlooredKeyringOpensV2UnderCurrentAndReadOnlyKeys(t *testing.T) {
	ctx := context.Background()
	cur, ro := sealKey(0x82), sealKey(0x83)
	ring := floored(t, mustKeyring(t, cur, ro), 2)
	for name, key := range map[string][]byte{"current": cur, "read-only": ro} {
		t.Run(name, func(t *testing.T) {
			env := handSealV2(t, key, "accounts", []byte(docPlain))
			snap, err := withKeys(t, memHolding(t, textForm(t, env)), ring, "accounts").Load(ctx)
			if err != nil || string(snap.Payload) != docPlain {
				t.Errorf("Load of a v2 envelope under the %s key = (%q, %v), want the plaintext", name, snap.Payload, err)
			}
		})
	}
}

func TestFlooredKeyringSavesVersion2UnderTheCurrentKey(t *testing.T) {
	ctx := context.Background()
	cur, ro := sealKey(0x84), sealKey(0x85)
	inner := persist.NewMemory()
	b := withKeys(t, inner, floored(t, mustKeyring(t, cur, ro), 2), "accounts")
	if _, err := b.Save(ctx, []byte(docPlain), 0); err != nil {
		t.Fatalf("Save under a floored keyring: %v", err)
	}
	env := fromTextForm(t, storedRaw(t, inner).Payload)
	// handOpenV2 checks MVS1, version 2, algorithm 1 and the current key's id.
	if got := handOpenV2(t, cur, "accounts", env); string(got) != docPlain {
		t.Errorf("hand-opened plaintext = %q, want %q", got, docPlain)
	}
	want, err := persist.KeyID(cur)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(env[6:14]); !strings.EqualFold(want, got) {
		t.Errorf("stored envelope names key %s, want KeyID(current) = %s", got, want)
	}
}

// ---- A1.3: a v1 envelope under a floor of 2 is refused everywhere,
// and nothing is written ----

func TestFlooredEncryptedLoadRefusesV1(t *testing.T) {
	k := sealKey(0x86)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	before := storedRaw(t, inner)
	_, err := withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts").Load(context.Background())
	wantTooOld(t, "Encrypted.Load of v1", err)
	sameSnapshot(t, "Encrypted.Load of v1", before, storedRaw(t, inner))
}

func TestFlooredEncryptedResealRefusesV1(t *testing.T) {
	k := sealKey(0x87)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	before := storedRaw(t, inner)
	resealed, err := withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts").Reseal(context.Background())
	if resealed {
		t.Error("Reseal of a v1 envelope under a floor of 2 returned true")
	}
	wantTooOld(t, "Encrypted.Reseal of v1", err)
	sameSnapshot(t, "Encrypted.Reseal of v1", before, storedRaw(t, inner))
}

func flooredFileHoldingV1(t *testing.T, key []byte) (string, *persist.EncryptedFileBackend) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, handSealV1(t, key, path, []byte(docPlain)), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := persist.NewEncryptedFileBackendWithKeys(path, floored(t, mustKeyring(t, key), 2))
	if err != nil {
		t.Fatalf("NewEncryptedFileBackendWithKeys: %v", err)
	}
	return path, b
}

func TestFlooredFileBackendLoadRefusesV1(t *testing.T) {
	path, b := flooredFileHoldingV1(t, sealKey(0x88))
	before := readFile(t, path)
	_, err := b.Load(context.Background())
	wantTooOld(t, "EncryptedFileBackend.Load of v1", err)
	if !bytes.Equal(before, readFile(t, path)) {
		t.Error("EncryptedFileBackend.Load of v1 changed the file")
	}
}

func TestFlooredFileBackendResealRefusesV1(t *testing.T) {
	path, b := flooredFileHoldingV1(t, sealKey(0x89))
	before := readFile(t, path)
	resealed, err := b.Reseal(context.Background())
	if resealed {
		t.Error("file Reseal of a v1 envelope under a floor of 2 returned true")
	}
	wantTooOld(t, "EncryptedFileBackend.Reseal of v1", err)
	if !bytes.Equal(before, readFile(t, path)) {
		t.Error("EncryptedFileBackend.Reseal of v1 changed the file")
	}
}

func TestFlooredPersistOpenRefusesV1AsAStartupError(t *testing.T) {
	k := sealKey(0x8A)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	before := storedRaw(t, inner)
	b := withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts")
	decoded := false
	_, _, err := persist.Open(context.Background(), b, "the accounts store", func([]byte) error { decoded = true; return nil })
	var se *persist.StartupError
	if !errors.As(err, &se) {
		t.Fatalf("Open = %v (%T), want a *persist.StartupError", err, err)
	}
	wantTooOld(t, "persist.Open of v1", err)
	if decoded {
		t.Error("decode was called on a document the floor refused")
	}
	sameSnapshot(t, "persist.Open of v1", before, storedRaw(t, inner))
}

// ---- A1.4: the version is judged before any key is tried ----

func TestFloorRefusesV1UnderAnUnknownKeyAsTooOld(t *testing.T) {
	stranger := sealKey(0x8B)
	ring := floored(t, mustKeyring(t, sealKey(0x8C)), 2)
	inner := memHolding(t, textForm(t, handSealV1(t, stranger, "accounts", []byte(docPlain))))
	_, err := withKeys(t, inner, ring, "accounts").Load(context.Background())
	wantTooOld(t, "Load of v1 under a key not in the keyring", err)
}

// ---- A1.5: an unknown version stays ErrUnsupportedSeal ----

func TestFloorLeavesAnUnknownVersionUnsupported(t *testing.T) {
	k := sealKey(0x8D)
	env := handBuildV2(t, k, "accounts", []byte(docPlain), 0x03, 0x01, handKeyID(t, k))
	_, err := withKeys(t, memHolding(t, textForm(t, env)), floored(t, mustKeyring(t, k), 2), "accounts").Load(context.Background())
	if !errors.Is(err, persist.ErrUnsupportedSeal) {
		t.Errorf("Load of version 3 under a floor = %v, want ErrUnsupportedSeal", err)
	}
	if errors.Is(err, persist.ErrSealTooOld) {
		t.Errorf("Load of version 3 under a floor = %v, matches ErrSealTooOld", err)
	}
}

// ---- A1.6: the receiver is not changed ----

func TestRequireSealVersionLeavesTheReceiverAlone(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x8E)
	keys := mustKeyring(t, k)
	ring := floored(t, keys, 2)
	payload := textForm(t, handSealV1(t, k, "accounts", []byte(docPlain)))

	_, err := withKeys(t, memHolding(t, payload), ring, "accounts").Load(ctx)
	wantTooOld(t, "Load under the floored keyring", err)

	snap, err := withKeys(t, memHolding(t, payload), keys, "accounts").Load(ctx)
	if err != nil || string(snap.Payload) != docPlain {
		t.Errorf("Load under the receiver after flooring a copy = (%q, %v), want the plaintext", snap.Payload, err)
	}
}

// ---- A1.7: bad arguments and bad receivers ----

func TestRequireSealVersionRefusesAFloorOutsideOneToTwo(t *testing.T) {
	keys := mustKeyring(t, sealKey(0x8F))
	for _, min := range []int{0, -1, 3} {
		got, err := keys.RequireSealVersion(min)
		if err == nil {
			t.Errorf("RequireSealVersion(%d) returned no error", min)
			continue
		}
		if got != nil {
			t.Errorf("RequireSealVersion(%d) returned a keyring with its error", min)
		}
		if msg := err.Error(); !mentionsNumber(msg, 1) || !mentionsNumber(msg, 2) {
			t.Errorf("RequireSealVersion(%d) error %q does not name the allowed range 1 to 2", min, msg)
		}
	}
}

func TestRequireSealVersionOnANilOrZeroKeyringIsAnError(t *testing.T) {
	for name, k := range map[string]*persist.Keyring{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("RequireSealVersion on a %s keyring panicked: %v", name, r)
				}
			}()
			got, err := k.RequireSealVersion(2)
			if err == nil {
				t.Errorf("RequireSealVersion on a %s keyring returned no error", name)
			}
			if got != nil {
				t.Errorf("RequireSealVersion on a %s keyring returned a keyring", name)
			}
		})
	}
}

// ---- A1.8: the argument is the floor, not a ratchet ----

func TestRequireSealVersionCanBeLoweredAgain(t *testing.T) {
	k := sealKey(0x90)
	ring := floored(t, floored(t, mustKeyring(t, k), 2), 1)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	snap, err := withKeys(t, inner, ring, "accounts").Load(context.Background())
	if err != nil || string(snap.Payload) != docPlain {
		t.Errorf("Load of v1 after RequireSealVersion(2) then (1) = (%q, %v), want the plaintext", snap.Payload, err)
	}
}

// ---- A1.9: MigratePlaintext does not open a door for v1 ----

func TestFloorHoldsWithMigratePlaintext(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x91)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	before := storedRaw(t, inner)
	b, err := persist.EncryptWithKeys(inner, floored(t, mustKeyring(t, k), 2), persist.EncryptOptions{Label: "accounts"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Load(ctx)
	wantTooOld(t, "Load of v1 with MigratePlaintext", err)
	resealed, err := b.Reseal(ctx)
	if resealed {
		t.Error("Reseal of v1 with MigratePlaintext under a floor returned true")
	}
	wantTooOld(t, "Reseal of v1 with MigratePlaintext", err)
	sameSnapshot(t, "MigratePlaintext over v1 under a floor", before, storedRaw(t, inner))
}
