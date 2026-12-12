package persist_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/tomlawesome/gauntlet/persist"
)

// #168: unencrypted data is never accepted. A plaintext document under
// Encrypt / EncryptWithKeys is refused and never sealed in place.

func noPlainWrappers(t *testing.T, inner *persist.Memory) map[string]*persist.Encrypted {
	t.Helper()
	opts := persist.EncryptOptions{Label: "accounts"}
	k := sealKey(0xA1)
	a, err := persist.Encrypt(inner, k, opts)
	if err != nil {
		t.Fatal(err)
	}
	c, err := persist.EncryptWithKeys(inner, mustKeyring(t, k), opts)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*persist.Encrypted{"Encrypt": a, "EncryptWithKeys": c}
}

func TestPlaintextDocumentIsRefusedOnLoadAndOpen(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"Encrypt", "EncryptWithKeys"} {
		t.Run(name, func(t *testing.T) {
			inner := memHolding(t, []byte(docPlain))
			before := storedRaw(t, inner)
			b := noPlainWrappers(t, inner)[name]
			snap, err := b.Load(ctx)
			if err == nil {
				t.Fatalf("Load of a plaintext document succeeded (%q), want a refusal", snap.Payload)
			}
			decoded := false
			_, _, openErr := persist.Open(ctx, b, "the accounts store", func([]byte) error { decoded = true; return nil })
			var se *persist.StartupError
			if !errors.As(openErr, &se) {
				t.Errorf("Open = %v (%T), want a *persist.StartupError", openErr, openErr)
			}
			if decoded {
				t.Error("decode ran against a refused document")
			}
			after := storedRaw(t, inner)
			if !bytes.Equal(after.Payload, before.Payload) || after.Version != before.Version {
				t.Error("the stored plaintext was rewritten (sealed in place)")
			}
		})
	}
}

func TestPlaintextDocumentIsRefusedOnReseal(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"Encrypt", "EncryptWithKeys"} {
		t.Run(name, func(t *testing.T) {
			inner := memHolding(t, []byte(docPlain))
			before := storedRaw(t, inner)
			resealed, err := noPlainWrappers(t, inner)[name].Reseal(ctx)
			if err == nil || resealed {
				t.Errorf("Reseal = (%v, %v), want (false, error)", resealed, err)
			}
			after := storedRaw(t, inner)
			if !bytes.Equal(after.Payload, before.Payload) || after.Version != before.Version {
				t.Error("Reseal wrote over the stored plaintext")
			}
		})
	}
}

// Neighbour: an encrypted document still opens and reseals cleanly.
func TestEncryptedDocumentStillOpens(t *testing.T) {
	ctx := context.Background()
	inner := persist.NewMemory()
	w := noPlainWrappers(t, inner)
	if _, err := w["Encrypt"].Save(ctx, []byte(docPlain), 0); err != nil {
		t.Fatal(err)
	}
	snap, err := noPlainWrappers(t, inner)["Encrypt"].Load(ctx)
	if err != nil || string(snap.Payload) != docPlain {
		t.Errorf("Load of an encrypted document = (%q, %v)", snap.Payload, err)
	}
	if resealed, err := noPlainWrappers(t, inner)["EncryptWithKeys"].Reseal(ctx); err != nil {
		t.Errorf("Reseal of an encrypted document = (%v, %v), want no error", resealed, err)
	}
}
