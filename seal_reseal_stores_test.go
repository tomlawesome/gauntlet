package gauntlet

// Re-seal on write through the real stores (#167, ADR-0021 decision 3):
// a store opened over a version 1 document sealed under OLD, with a
// (NEW, OLD) keyring, leaves a version 2 envelope under NEW after one
// change; a keyring without NEW then refuses it at open. Written from
// the specification; envelopes are built and read by hand.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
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

func reseal167Key(seed byte) []byte { return bytes.Repeat([]byte{seed}, persist.MinKeyBytes) }

func reseal167GCM(t *testing.T, key, salt []byte, info string) cipher.AEAD {
	t.Helper()
	ck, err := hkdf.Key(sha256.New, key, salt, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(ck)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return gcm
}

// reseal167SealV1Text builds the version 1 envelope by hand, in the
// text form persist.Encrypt stores.
func reseal167SealV1Text(t *testing.T, key []byte, label string, plaintext []byte) []byte {
	t.Helper()
	salt, nonce := make([]byte, 16), make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	env := append([]byte("MVS1"), 0x01)
	env = append(env, salt...)
	env = append(env, nonce...)
	env = reseal167GCM(t, key, salt, "mikroview/state-store/v1/").Seal(env, nonce, plaintext, []byte(label))
	out, err := json.Marshal(map[string]string{"sealed": base64.StdEncoding.EncodeToString(env)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// reseal167AssertV2Under checks the inner backend holds a version 2
// text-form envelope under key that opens by hand.
func reseal167AssertV2Under(t *testing.T, inner *persist.Memory, key []byte, label string) {
	t.Helper()
	snap, err := inner.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]string
	if err := json.Unmarshal(snap.Payload, &obj); err != nil {
		t.Fatalf("stored payload is not the text form: %q", snap.Payload)
	}
	env, err := base64.StdEncoding.DecodeString(obj["sealed"])
	if err != nil || len(env) < 58 {
		t.Fatalf("stored envelope undecodable or short (%d bytes, %v)", len(env), err)
	}
	if string(env[:4]) != "MVS1" || env[4] != 0x02 || env[5] != 0x01 {
		t.Fatalf("stored header = % x, want MVS1 02 01", env[:6])
	}
	id, err := hkdf.Key(sha256.New, key, nil, "gauntlet/seal/key-id", 8)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(env[6:14], id) {
		t.Fatalf("stored key id = %x, want NEW's %x", env[6:14], id)
	}
	aad := append(append([]byte{}, env[:30]...), label...)
	if _, err := reseal167GCM(t, key, env[14:30], "gauntlet/seal/v2/aes-256-gcm").Open(nil, env[30:42], env[42:], aad); err != nil {
		t.Fatalf("stored v2 envelope does not open by hand under NEW: %v", err)
	}
}

func reseal167Backend(t *testing.T, inner persist.Backend, label string, current []byte, readOnly ...[]byte) *persist.Encrypted {
	t.Helper()
	ring, err := persist.NewKeyring(current, readOnly...)
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	b, err := persist.EncryptWithKeys(inner, ring, persist.EncryptOptions{Label: label})
	if err != nil {
		t.Fatalf("EncryptWithKeys: %v", err)
	}
	return b
}

func reseal167WantUnknownKeyAtOpen(t *testing.T, err error) {
	t.Helper()
	var se *persist.StartupError
	if !errors.As(err, &se) {
		t.Fatalf("open without NEW = %v (%T), want a *persist.StartupError", err, err)
	}
	if !errors.Is(err, persist.ErrUnknownKey) {
		t.Errorf("open without NEW = %v, want errors.Is ErrUnknownKey", err)
	}
}

func TestAccountsStoreResealsUnderTheNewKeyOnWrite(t *testing.T) {
	oldK, newK := reseal167Key(0xB1), reseal167Key(0xB2)
	inner := persist.NewMemory()
	primeMemory(t, inner, string(reseal167SealV1Text(t, oldK, "accounts", []byte(accountsFixture))))

	s, err := OpenStore(reseal167Backend(t, inner, "accounts", newK, oldK), Options{})
	if err != nil {
		t.Fatalf("OpenStore over v1 under OLD with (NEW, OLD): %v", err)
	}
	if _, ok := s.Get("admin-id-0001"); !ok {
		t.Fatal("the v1 document's account did not load")
	}
	if _, err := s.CreateUser("carol", "carol-password", RoleUser, time.Now()); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	reseal167AssertV2Under(t, inner, newK, "accounts")

	_, err = OpenStore(reseal167Backend(t, inner, "accounts", oldK), Options{})
	reseal167WantUnknownKeyAtOpen(t, err)
}

func TestTokenStoreResealsUnderTheNewKeyOnWrite(t *testing.T) {
	oldK, newK := reseal167Key(0xB3), reseal167Key(0xB4)

	// A real token document, in the clear, to seal as v1 by hand.
	plain := persist.NewMemory()
	seed, err := OpenTokenStore(plain, TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := seed.Create("first", TokenKindAPI, "", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	doc, err := plain.Load(context.Background())
	if err != nil || !doc.Exists {
		t.Fatalf("seed token document: %v", err)
	}

	inner := persist.NewMemory()
	primeMemory(t, inner, string(reseal167SealV1Text(t, oldK, "tokens", doc.Payload)))
	s, err := OpenTokenStore(reseal167Backend(t, inner, "tokens", newK, oldK), TokenOptions{})
	if err != nil {
		t.Fatalf("OpenTokenStore over v1 under OLD with (NEW, OLD): %v", err)
	}
	if len(s.List()) != 1 {
		t.Fatalf("the v1 document's token did not load: %d tokens", len(s.List()))
	}
	if _, _, err := s.Create("second", TokenKindAPI, "", nil, time.Now()); err != nil {
		t.Fatalf("Create: %v", err)
	}
	reseal167AssertV2Under(t, inner, newK, "tokens")

	_, err = OpenTokenStore(reseal167Backend(t, inner, "tokens", oldK), TokenOptions{})
	reseal167WantUnknownKeyAtOpen(t, err)
}

func TestSignInHistoryResealsUnderTheNewKeyOnWrite(t *testing.T) {
	ctx := context.Background()
	oldK, newK := reseal167Key(0xB5), reseal167Key(0xB6)
	event := SignInEvent{Username: "kit", Outcome: SignInSuccess, Method: SignInMethodPassword}

	plain := persist.NewMemory()
	seed := openTestHistory(t, plain, SignInHistoryOptions{})
	seed.Record(event, signInBase)
	if err := seed.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	doc, err := plain.Load(ctx)
	if err != nil || !doc.Exists {
		t.Fatalf("seed sign-in document: %v", err)
	}

	inner := persist.NewMemory()
	primeMemory(t, inner, string(reseal167SealV1Text(t, oldK, "signins", doc.Payload)))
	h := openTestHistory(t, reseal167Backend(t, inner, "signins", newK, oldK), SignInHistoryOptions{})
	if total, _ := h.Summary(); total != 1 {
		t.Fatalf("the v1 document's row did not load: %d rows", total)
	}
	h.Record(event, signInBase.Add(time.Hour))
	if err := h.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	reseal167AssertV2Under(t, inner, newK, "signins")

	_, err = OpenSignInHistory(reseal167Backend(t, inner, "signins", oldK), SignInHistoryOptions{})
	reseal167WantUnknownKeyAtOpen(t, err)
}
