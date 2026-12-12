package gauntlet

// Old builds and old copies of a document, through the real stores
// (#169, docs/adr/0022-old-builds-and-old-copies.md). Written from the
// specification alone. A2: each store over a backend whose keyring has
// the seal-version floor set. A3: one test per threat in ADR-0022
// decision 1 that is not already covered; the covered ones are cited
// here instead of repeated:
//
//   - Threat 1 (older v2 copy put back while running): docversion_test.go,
//     TestReloadIfStaleRefusesARolledBack{Accounts,Tokens}Document and
//     Test{Mutate,TokenStore}RefusesToWriteOverARolledBack*Document.
//   - Threats 2 and 9 (v1 copy, or a v1 store made by an old build, then a
//     restart with the floor set): the A2 tests below.
//   - Threat 4 at the persist level (v2 ErrUnknownKey; v1 "did not
//     decrypt"): persist/seal_v2_test.go; the store-level case is here.
//   - Threat 5 (unencrypted document planted): #168's tests;
//     persist/encrypted_test.go TestEncryptedPlaintextDocumentIsRefusedByDefault.
//   - Threat 6 (another store's document, header byte flipped):
//     persist/encrypted_test.go TestEncryptedDocumentUnderAnotherLabelFailsToOpen
//     and persist/seal_v2_test.go TestSealV2EveryHeaderBitIsAuthenticated.
//   - Threat 7 (what an older build keys on: a fresh save starts MVS1, 02,
//     in both forms): persist/seal_v2_test.go
//     TestSealV2SaveWritesVersion2UnderTheCurrentKeyTextForm and
//     TestSealV2FileBackendWritesBinaryVersion2BoundToThePath.
//   - Threat 8 (document deleted while running): mutate_test.go
//     TestMutateRefusesToWriteWhenTheDocumentHasBeenRemoved and
//     TestTokenStoreRefusesToWriteWhenTheDocumentHasBeenRemoved.

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/tomlawesome/gauntlet/persist"
)

// floor169SealV2Text builds a version 2 envelope by hand, in the text
// form persist.Encrypt stores: "MVS1" | 02 | 01 | key id(8) | salt(16) |
// nonce(12) | ciphertext+tag, AAD = header bytes 0..29 then the label.
func floor169SealV2Text(t *testing.T, key []byte, label string, plaintext []byte) []byte {
	t.Helper()
	id, err := hkdf.Key(sha256.New, key, nil, "gauntlet/seal/key-id", 8)
	if err != nil {
		t.Fatal(err)
	}
	salt, nonce := make([]byte, 16), make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	env := append([]byte("MVS1"), 0x02, 0x01)
	env = append(env, id...)
	env = append(env, salt...)
	env = append(env, nonce...)
	aad := append(append([]byte{}, env[:30]...), label...)
	env = reseal167GCM(t, key, salt, "gauntlet/seal/v2/aes-256-gcm").Seal(env, nonce, plaintext, aad)
	out, err := json.Marshal(map[string]string{"sealed": base64.StdEncoding.EncodeToString(env)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// floor169Backend wraps inner with a keyring of (current, readOnly...)
// floored at min; min 0 means no floor is set.
func floor169Backend(t *testing.T, inner persist.Backend, label string, min int, current []byte, readOnly ...[]byte) *persist.Encrypted {
	t.Helper()
	ring, err := persist.NewKeyring(current, readOnly...)
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	if min > 0 {
		if ring, err = ring.RequireSealVersion(min); err != nil {
			t.Fatalf("RequireSealVersion(%d): %v", min, err)
		}
	}
	b, err := persist.EncryptWithKeys(inner, ring, persist.EncryptOptions{Label: label})
	if err != nil {
		t.Fatalf("EncryptWithKeys: %v", err)
	}
	return b
}

func floor169Raw(t *testing.T, m *persist.Memory) persist.Snapshot {
	t.Helper()
	s, err := m.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func floor169Unchanged(t *testing.T, m *persist.Memory, before persist.Snapshot) {
	t.Helper()
	after := floor169Raw(t, m)
	if !bytes.Equal(before.Payload, after.Payload) || before.Version != after.Version {
		t.Errorf("inner backend changed: (%q, v%d) -> (%q, v%d)", before.Payload, before.Version, after.Payload, after.Version)
	}
}

// floor169WantTooOldAtOpen checks an open refused by the floor.
func floor169WantTooOldAtOpen(t *testing.T, what string, err error) {
	t.Helper()
	var se *persist.StartupError
	if !errors.As(err, &se) {
		t.Fatalf("%s = %v (%T), want a *persist.StartupError", what, err, err)
	}
	if !errors.Is(err, persist.ErrSealTooOld) {
		t.Errorf("%s = %v, want errors.Is persist.ErrSealTooOld", what, err)
	}
}

// floor169TokensDoc and floor169SignInsDoc make a real document of each
// store in the clear, to seal by hand.
func floor169TokensDoc(t *testing.T) []byte {
	t.Helper()
	plain := persist.NewMemory()
	seed, err := OpenTokenStore(plain, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := seed.Create("first", TokenKindAPI, "", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	return floor169Raw(t, plain).Payload
}

func floor169SignInsDoc(t *testing.T) []byte {
	t.Helper()
	plain := persist.NewMemory()
	seed := openTestHistory(t, plain, SignInHistoryOptions{})
	seed.Record(SignInEvent{Username: "kit", Outcome: SignInSuccess, Method: SignInMethodPassword}, signInBase)
	if err := seed.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	return floor169Raw(t, plain).Payload
}

// ---- A2: each store over a floored backend ----

func TestAccountsStoreWithSealFloorRefusesV1AndOpensV2(t *testing.T) {
	k := reseal167Key(0xC1)
	t.Run("v1 refused", func(t *testing.T) {
		inner := persist.NewMemory()
		primeMemory(t, inner, string(reseal167SealV1Text(t, k, "accounts", []byte(accountsFixture))))
		before := floor169Raw(t, inner)
		s, err := OpenStore(floor169Backend(t, inner, "accounts", 2, k), Options{})
		floor169WantTooOldAtOpen(t, "OpenStore over v1 with the floor", err)
		if s != nil {
			t.Error("OpenStore returned a store with its error")
		}
		floor169Unchanged(t, inner, before)
	})
	t.Run("v2 opens", func(t *testing.T) {
		inner := persist.NewMemory()
		primeMemory(t, inner, string(floor169SealV2Text(t, k, "accounts", []byte(accountsFixture))))
		s, err := OpenStore(floor169Backend(t, inner, "accounts", 2, k), Options{})
		if err != nil {
			t.Fatalf("OpenStore over v2 with the floor: %v", err)
		}
		if _, ok := s.Get("admin-id-0001"); !ok {
			t.Error("the v2 document's account did not load")
		}
	})
}

func TestTokenStoreWithSealFloorRefusesV1AndOpensV2(t *testing.T) {
	k := reseal167Key(0xC2)
	doc := floor169TokensDoc(t)
	t.Run("v1 refused", func(t *testing.T) {
		inner := persist.NewMemory()
		primeMemory(t, inner, string(reseal167SealV1Text(t, k, "tokens", doc)))
		before := floor169Raw(t, inner)
		s, err := OpenTokenStore(floor169Backend(t, inner, "tokens", 2, k), TokenOptions{})
		floor169WantTooOldAtOpen(t, "OpenTokenStore over v1 with the floor", err)
		if s != nil {
			t.Error("OpenTokenStore returned a store with its error")
		}
		floor169Unchanged(t, inner, before)
	})
	t.Run("v2 opens", func(t *testing.T) {
		inner := persist.NewMemory()
		primeMemory(t, inner, string(floor169SealV2Text(t, k, "tokens", doc)))
		s, err := OpenTokenStore(floor169Backend(t, inner, "tokens", 2, k), TokenOptions{})
		if err != nil {
			t.Fatalf("OpenTokenStore over v2 with the floor: %v", err)
		}
		if n := len(s.List()); n != 1 {
			t.Errorf("the v2 document's token did not load: %d tokens", n)
		}
	})
}

func TestSignInHistoryWithSealFloorRefusesV1AndOpensV2(t *testing.T) {
	k := reseal167Key(0xC3)
	doc := floor169SignInsDoc(t)
	t.Run("v1 refused", func(t *testing.T) {
		inner := persist.NewMemory()
		primeMemory(t, inner, string(reseal167SealV1Text(t, k, "signins", doc)))
		before := floor169Raw(t, inner)
		h, err := OpenSignInHistory(floor169Backend(t, inner, "signins", 2, k), SignInHistoryOptions{})
		floor169WantTooOldAtOpen(t, "OpenSignInHistory over v1 with the floor", err)
		if h != nil {
			t.Error("OpenSignInHistory returned a history with its error")
		}
		floor169Unchanged(t, inner, before)
	})
	t.Run("v2 opens", func(t *testing.T) {
		inner := persist.NewMemory()
		primeMemory(t, inner, string(floor169SealV2Text(t, k, "signins", doc)))
		h := openTestHistory(t, floor169Backend(t, inner, "signins", 2, k), SignInHistoryOptions{})
		if total, _ := h.Summary(); total != 1 {
			t.Errorf("the v2 document's row did not load: %d rows", total)
		}
	})
}

// ---- A3: the threats of ADR-0022 decision 1 ----

// floor169AccountsWithAliceThenBob runs a store over a (no floor)
// encrypted backend: alice registered, then the older plaintext taken,
// then bob created. It returns the store, the older plaintext and the
// inner backend.
func floor169AccountsWithAliceThenBob(t *testing.T, k []byte) (*Store, []byte, *persist.Memory) {
	t.Helper()
	inner := persist.NewMemory()
	enc := floor169Backend(t, inner, "accounts", 0, k)
	s, err := OpenStore(enc, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("alice", "password-placeholder-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	older, err := enc.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser("bob", "password-placeholder-2", RoleUser, time.Now()); err != nil {
		t.Fatal(err)
	}
	return s, older.Payload, inner
}

// TestThreat1bOlderV1CopyPutBackWhileRunningIsRefused: the copy put back
// is a version 1 envelope of an older state, no floor set. The running
// store refuses it by the save number, as for a v2 copy (threat 1).
func TestThreat1bOlderV1CopyPutBackWhileRunningIsRefused(t *testing.T) {
	k := reseal167Key(0xC4)
	s, older, inner := floor169AccountsWithAliceThenBob(t, k)
	v1Copy := string(reseal167SealV1Text(t, k, "accounts", older))
	overwrite(t, inner, v1Copy)

	for range 3 { // each read runs reloadIfStale
		if _, ok := s.ByUsername("bob"); !ok {
			t.Fatal("the older v1 copy was adopted: bob is gone")
		}
	}
	if _, err := s.CreateUser("carol", "password-placeholder-3", RoleUser, time.Now()); !errors.Is(err, errStaleDocument) {
		t.Errorf("CreateUser over the older v1 copy = %v, want errStaleDocument", err)
	}
	assertPayload(t, inner, v1Copy)
}

// TestThreat2bOldV1CopyAfterRestartWithoutFloorOpens is a
// characterisation test. Without the floor, a v1 copy put back before a
// restart opens: ADR-0022 decision 2 makes the floor the application's
// switch, off by default, because gauntlet cannot tell a store not yet
// re-sealed from an old copy put back. Do not "fix" this here.
func TestThreat2bOldV1CopyAfterRestartWithoutFloorOpens(t *testing.T) {
	k := reseal167Key(0xC5)
	_, older, inner := floor169AccountsWithAliceThenBob(t, k)
	overwrite(t, inner, string(reseal167SealV1Text(t, k, "accounts", older)))

	s, err := OpenStore(floor169Backend(t, inner, "accounts", 0, k), Options{})
	if err != nil {
		t.Fatalf("OpenStore over an older v1 copy with no floor: %v", err)
	}
	if _, ok := s.ByUsername("alice"); !ok {
		t.Error("the older copy's account alice did not load")
	}
	if _, ok := s.ByUsername("bob"); ok {
		t.Error("bob is present: the store did not open the older copy")
	}
}

// TestThreat3OlderV2CopyUnderAKeptKeyOpensAfterRestart is a
// characterisation test. ADR-0022 decision 3: an older v2 copy sealed
// under a key still in the keyring is as authentic as the latest, and
// gauntlet keeps no stored high-water mark; changing the key is the
// cut-off (see TestThreat3RotationCutsOffOlderCopies). Do not "fix"
// this here.
func TestThreat3OlderV2CopyUnderAKeptKeyOpensAfterRestart(t *testing.T) {
	k := reseal167Key(0xC6)
	inner := persist.NewMemory()
	s, err := OpenStore(floor169Backend(t, inner, "accounts", 2, k), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("alice", "password-placeholder-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	copyX := floor169Raw(t, inner).Payload
	if _, err := s.CreateUser("bob", "password-placeholder-2", RoleUser, time.Now()); err != nil {
		t.Fatal(err)
	}
	overwrite(t, inner, string(copyX))

	reopened, err := OpenStore(floor169Backend(t, inner, "accounts", 2, k), Options{})
	if err != nil {
		t.Fatalf("OpenStore over an older v2 copy under a kept key: %v", err)
	}
	if _, ok := reopened.ByUsername("alice"); !ok {
		t.Error("the older copy's account alice did not load")
	}
	if _, ok := reopened.ByUsername("bob"); ok {
		t.Error("bob is present: the store did not open the older copy")
	}
}

// TestThreat4CopyUnderADroppedKeyIsRefusedAtOpen: accounts sealed under
// A; rotate to B with A read-only and Reseal; drop A; the old bytes put
// back are refused at open.
func TestThreat4CopyUnderADroppedKeyIsRefusedAtOpen(t *testing.T) {
	ctx := context.Background()
	keyA, keyB := reseal167Key(0xC7), reseal167Key(0xC8)
	inner := persist.NewMemory()
	s, err := OpenStore(floor169Backend(t, inner, "accounts", 0, keyA), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("alice", "password-placeholder-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	oldBytes := floor169Raw(t, inner).Payload

	if _, err := floor169Backend(t, inner, "accounts", 0, keyB, keyA).Reseal(ctx); err != nil {
		t.Fatalf("Reseal to B: %v", err)
	}
	overwrite(t, inner, string(oldBytes))
	before := floor169Raw(t, inner)

	_, err = OpenStore(floor169Backend(t, inner, "accounts", 0, keyB), Options{})
	reseal167WantUnknownKeyAtOpen(t, err)
	floor169Unchanged(t, inner, before)
}

// TestThreat3RotationCutsOffOlderCopies is ADR-0022 decision 3's
// cut-off end to end: after a key change and Reseal, a copy from before
// it is refused under the new key alone, and opens again only when the
// old key is deliberately supplied (a restore).
func TestThreat3RotationCutsOffOlderCopies(t *testing.T) {
	ctx := context.Background()
	keyA, keyB := reseal167Key(0xC9), reseal167Key(0xCA)
	inner := persist.NewMemory()
	s, err := OpenStore(floor169Backend(t, inner, "accounts", 0, keyA), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("alice", "password-placeholder-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	bob, err := s.CreateUser("bob", "password-placeholder-2", RoleUser, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	copyX := floor169Raw(t, inner).Payload // v2 under A, bob present
	if _, err := s.DeleteUser(bob.ID); err != nil {
		t.Fatalf("DeleteUser(bob): %v", err)
	}

	if _, err := floor169Backend(t, inner, "accounts", 0, keyB, keyA).Reseal(ctx); err != nil {
		t.Fatalf("Reseal to B: %v", err)
	}
	afterRotation, err := OpenStore(floor169Backend(t, inner, "accounts", 0, keyB), Options{})
	if err != nil {
		t.Fatalf("OpenStore with B alone after the rotation: %v", err)
	}
	if _, ok := afterRotation.ByUsername("bob"); ok {
		t.Error("bob is present after the rotation, but was removed before it")
	}

	overwrite(t, inner, string(copyX))
	_, err = OpenStore(floor169Backend(t, inner, "accounts", 0, keyB), Options{})
	reseal167WantUnknownKeyAtOpen(t, err)

	restored, err := OpenStore(floor169Backend(t, inner, "accounts", 0, keyB, keyA), Options{})
	if err != nil {
		t.Fatalf("OpenStore with B current and A read-only over copy X: %v", err)
	}
	if _, ok := restored.ByUsername("bob"); !ok {
		t.Error("the deliberate restore with A supplied did not bring bob back")
	}
}
