package gauntlet

import (
	"context"
	"errors"
	"testing"

	"github.com/tomlawesome/gauntlet/persist"
)

// #168: unencrypted data is never accepted. A backend that is not
// protected at rest is refused by every store, and so is an unencrypted
// document under persist.Encrypt.

func TestOpenStoreRefusesAnUnprotectedBackend(t *testing.T) {
	b := &plaintextBackend{inner: persist.NewMemory()}
	s, err := OpenStore(b, Options{})
	if !errors.Is(err, ErrPlaintextAtRest) {
		t.Fatalf("OpenStore = (%v, %v), want ErrPlaintextAtRest", s, err)
	}
	if s != nil {
		t.Error("OpenStore handed back a store it refused")
	}
	if b.loads != 0 {
		t.Errorf("backend read %d times before the refusal", b.loads)
	}
}

func TestOpenSignInHistoryRefusesAnUnprotectedBackend(t *testing.T) {
	b := &plaintextBackend{inner: persist.NewMemory()}
	h, err := OpenSignInHistory(b, SignInHistoryOptions{})
	if !errors.Is(err, ErrPlaintextAtRest) {
		t.Fatalf("OpenSignInHistory = (%v, %v), want ErrPlaintextAtRest", h, err)
	}
	if b.loads != 0 {
		t.Errorf("backend read %d times before the refusal", b.loads)
	}
}

func TestOpenTokenStoreRefusesAnUnprotectedBackend(t *testing.T) {
	b := &plaintextBackend{inner: persist.NewMemory()}
	s, err := OpenTokenStore(b, TokenOptions{})
	if !errors.Is(err, ErrPlaintextAtRest) {
		t.Fatalf("OpenTokenStore = (%v, %v), want ErrPlaintextAtRest", s, err)
	}
	var se *persist.StartupError
	if !errors.As(err, &se) {
		t.Errorf("error %v (%T) is not a *persist.StartupError", err, err)
	}
	if s != nil {
		t.Error("OpenTokenStore handed back a store it refused")
	}
}

func TestOpenStoreRefusesAPlaintextDocument(t *testing.T) {
	inner := persist.NewMemory()
	primeMemory(t, inner, accountsFixture)
	s, err := OpenStore(encryptedMemoryBackend(t, inner, false), Options{})
	var se *persist.StartupError
	if !errors.As(err, &se) {
		t.Errorf("OpenStore = (%v, %v), want a *persist.StartupError", s, err)
	}
	if stored, _ := inner.Load(context.Background()); string(stored.Payload) != accountsFixture {
		t.Error("the plaintext document was rewritten")
	}
}

// Neighbours: encrypted and Memory backends, and a sealed document, still open.
func TestEncryptedAndMemoryBackendsStillOpen(t *testing.T) {
	if _, err := OpenStore(encryptedMemoryBackend(t, persist.NewMemory(), false), Options{}); err != nil {
		t.Errorf("OpenStore(Encrypt(Memory)): %v", err)
	}
	if _, err := OpenStore(persist.NewMemory(), Options{}); err != nil {
		t.Errorf("OpenStore(Memory): %v", err)
	}
	if _, err := OpenSignInHistory(encryptedMemoryBackend(t, persist.NewMemory(), false), SignInHistoryOptions{}); err != nil {
		t.Errorf("OpenSignInHistory(Encrypt(Memory)): %v", err)
	}
	if _, err := OpenSignInHistory(persist.NewMemory(), SignInHistoryOptions{}); err != nil {
		t.Errorf("OpenSignInHistory(Memory): %v", err)
	}
	if _, err := OpenTokenStore(encryptedMemoryBackend(t, persist.NewMemory(), false), TokenOptions{}); err != nil {
		t.Errorf("OpenTokenStore(Encrypt(Memory)): %v", err)
	}
	if _, err := OpenTokenStore(persist.NewMemory(), TokenOptions{}); err != nil {
		t.Errorf("OpenTokenStore(Memory): %v", err)
	}
	inner := persist.NewMemory()
	if _, err := encryptedMemoryBackend(t, inner, false).Save(context.Background(), []byte(accountsFixture), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(encryptedMemoryBackend(t, inner, false), Options{}); err != nil {
		t.Errorf("OpenStore over a sealed document: %v", err)
	}
}
