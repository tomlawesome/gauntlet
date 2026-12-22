package persist_test

// Seal envelope version 2, the keyring and Reseal (#167,
// docs/adr/0021-seal-envelope-v2-and-keyring.md). Written from the
// specification alone: every envelope here is built and taken apart by
// hand with the standard library, so the byte layout is pinned
// independently of persist's own seal code.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tomlawesome/gauntlet/persist"
)

// ---- the layout, by hand (A1) ----

const (
	v2Overhead   = 58 // 42-byte header + 16-byte GCM tag
	v2HeaderLen  = 42
	v2AADHeader  = 30 // bytes 0..29 are associated data
	v1InfoString = "mikroview/state-store/v1/"
	v2InfoString = "gauntlet/seal/v2/aes-256-gcm"
	keyIDInfo    = "gauntlet/seal/key-id"
)

func sealKey(seed byte) []byte { return bytes.Repeat([]byte{seed}, persist.MinKeyBytes) }

func handKeyID(t *testing.T, key []byte) []byte {
	t.Helper()
	id, err := hkdf.Key(sha256.New, key, nil, keyIDInfo, 8)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func handGCM(t *testing.T, key, salt []byte, info string) cipher.AEAD {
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

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// handSealV1 builds mikroview's version 1 binary envelope:
// "MVS1" | 0x01 | salt(16) | nonce(12) | ciphertext+tag, AAD = label.
func handSealV1(t *testing.T, key []byte, label string, plaintext []byte) []byte {
	t.Helper()
	salt, nonce := randBytes(t, 16), randBytes(t, 12)
	gcm := handGCM(t, key, salt, v1InfoString)
	env := append([]byte("MVS1"), 0x01)
	env = append(env, salt...)
	env = append(env, nonce...)
	return gcm.Seal(env, nonce, plaintext, []byte(label))
}

// handBuildV2 builds a version 2 binary envelope with the given header
// bytes, correctly authenticated for that header: AAD = env[0:30] then
// the label. version 2 and algorithm 1 with the key's own id is the
// valid envelope; anything else is a well-formed envelope this build
// must still refuse.
func handBuildV2(t *testing.T, key []byte, label string, plaintext []byte, version, alg byte, id []byte) []byte {
	t.Helper()
	salt, nonce := randBytes(t, 16), randBytes(t, 12)
	gcm := handGCM(t, key, salt, v2InfoString)
	env := append([]byte("MVS1"), version, alg)
	env = append(env, id...)
	env = append(env, salt...)
	env = append(env, nonce...)
	aad := append(append([]byte{}, env[:v2AADHeader]...), label...)
	return gcm.Seal(env, nonce, plaintext, aad)
}

func handSealV2(t *testing.T, key []byte, label string, plaintext []byte) []byte {
	t.Helper()
	return handBuildV2(t, key, label, plaintext, 0x02, 0x01, handKeyID(t, key))
}

// handOpenV2 checks the fixed header and decrypts by hand.
func handOpenV2(t *testing.T, key []byte, label string, env []byte) []byte {
	t.Helper()
	if len(env) < v2Overhead {
		t.Fatalf("envelope is %d bytes, shorter than the %d-byte v2 overhead", len(env), v2Overhead)
	}
	if string(env[0:4]) != "MVS1" || env[4] != 0x02 || env[5] != 0x01 {
		t.Fatalf("envelope header = % x, want MVS1 02 01", env[0:6])
	}
	if want := handKeyID(t, key); !bytes.Equal(env[6:14], want) {
		t.Fatalf("envelope key id = %x, want %x", env[6:14], want)
	}
	gcm := handGCM(t, key, env[14:30], v2InfoString)
	aad := append(append([]byte{}, env[:v2AADHeader]...), label...)
	pt, err := gcm.Open(nil, env[30:42], env[42:], aad)
	if err != nil {
		t.Fatalf("hand decryption of the stored v2 envelope failed: %v", err)
	}
	return pt
}

func textForm(t *testing.T, env []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"sealed": base64.StdEncoding.EncodeToString(env)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fromTextForm decodes {"sealed":"<base64>"}, failing the test if the
// stored payload is not in the text form.
func fromTextForm(t *testing.T, payload []byte) []byte {
	t.Helper()
	var obj map[string]string
	if err := json.Unmarshal(payload, &obj); err != nil || len(obj) != 1 {
		t.Fatalf("stored payload %q is not the text form {\"sealed\":...}", payload)
	}
	env, err := base64.StdEncoding.DecodeString(obj["sealed"])
	if err != nil {
		t.Fatalf("text form's sealed member is not standard base64: %v", err)
	}
	return env
}

// ---- backends ----

func memHolding(t *testing.T, payload []byte) *persist.Memory {
	t.Helper()
	m := persist.NewMemory()
	if payload != nil {
		if _, err := m.Save(context.Background(), payload, 0); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func mustKeyring(t *testing.T, current []byte, readOnly ...[]byte) *persist.Keyring {
	t.Helper()
	k, err := persist.NewKeyring(current, readOnly...)
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return k
}

func withKeys(t *testing.T, inner persist.Backend, keys *persist.Keyring, label string) *persist.Encrypted {
	t.Helper()
	b, err := persist.EncryptWithKeys(inner, keys, persist.EncryptOptions{Label: label})
	if err != nil {
		t.Fatalf("EncryptWithKeys: %v", err)
	}
	return b
}

func storedRaw(t *testing.T, m *persist.Memory) persist.Snapshot {
	t.Helper()
	s, err := m.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mentionsNumber reports whether msg names n as a number of its own
// (decimal, or 0x-prefixed hex), not as part of a longer number.
func mentionsNumber(msg string, n int) bool {
	re := regexp.MustCompile(fmt.Sprintf(`(^|[^0-9A-Za-z])(0x0*)?%d([^0-9]|$)`, n))
	return re.MatchString(msg)
}

func neitherSentinel(t *testing.T, what string, err error) {
	t.Helper()
	if errors.Is(err, persist.ErrUnsupportedSeal) || errors.Is(err, persist.ErrUnknownKey) {
		t.Errorf("%s: error %q matches a seal sentinel, want neither", what, err)
	}
}

const docPlain = `{"version":3,"users":[{"username":"kit","totpSecret":"JBSWY3DPEHPK3PXP"}]}`

// ---- A2 case 1: today's format still opens ----

func TestSealV2ReadsAHandBuiltV1EnvelopeInBothForms(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x11)
	env := handSealV1(t, k, "accounts", []byte(docPlain))

	for form, payload := range map[string][]byte{"text": textForm(t, env), "binary": env} {
		t.Run(form, func(t *testing.T) {
			b, err := persist.Encrypt(memHolding(t, payload), k, persist.EncryptOptions{Label: "accounts"})
			if err != nil {
				t.Fatal(err)
			}
			snap, err := b.Load(ctx)
			if err != nil || string(snap.Payload) != docPlain {
				t.Errorf("Load of a v1 %s envelope = (%q, %v), want the plaintext", form, snap.Payload, err)
			}
		})
	}

	t.Run("file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "store.json")
		if err := os.WriteFile(path, handSealV1(t, k, path, []byte(docPlain)), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := persist.NewEncryptedFileBackend(path, k)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := b.Load(ctx)
		if err != nil || string(snap.Payload) != docPlain {
			t.Errorf("file Load of a v1 envelope = (%q, %v), want the plaintext", snap.Payload, err)
		}
	})
}

// ---- A2 case 2: a new seal carries version and key id ----

func TestSealV2SaveWritesVersion2UnderTheCurrentKeyTextForm(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x12)
	inner := persist.NewMemory()
	b, err := persist.Encrypt(inner, k, persist.EncryptOptions{Label: "accounts"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := b.Save(ctx, []byte(docPlain), 0)
	if err != nil {
		t.Fatal(err)
	}
	first := fromTextForm(t, storedRaw(t, inner).Payload)
	if len(first) != len(docPlain)+v2Overhead {
		t.Errorf("envelope length = %d, want plaintext + %d = %d", len(first), v2Overhead, len(docPlain)+v2Overhead)
	}
	if got := handOpenV2(t, k, "accounts", first); string(got) != docPlain {
		t.Errorf("hand-opened plaintext = %q, want %q", got, docPlain)
	}

	if _, err := b.Save(ctx, []byte(docPlain), v); err != nil {
		t.Fatal(err)
	}
	second := fromTextForm(t, storedRaw(t, inner).Payload)
	if bytes.Equal(first[14:30], second[14:30]) {
		t.Error("two saves of the same plaintext share a salt")
	}
	if bytes.Equal(first[30:42], second[30:42]) {
		t.Error("two saves of the same plaintext share a nonce")
	}
}

func TestSealV2FileBackendWritesBinaryVersion2BoundToThePath(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x13)
	path := filepath.Join(t.TempDir(), "store.json")
	b, err := persist.NewEncryptedFileBackend(path, k)
	if err != nil {
		t.Fatal(err)
	}
	v, err := b.Save(ctx, []byte(docPlain), 0)
	if err != nil {
		t.Fatal(err)
	}
	first := readFile(t, path)
	if len(first) != len(docPlain)+v2Overhead {
		t.Errorf("file length = %d, want plaintext + %d", len(first), v2Overhead)
	}
	if got := handOpenV2(t, k, path, first); string(got) != docPlain {
		t.Errorf("hand-opened plaintext = %q, want %q", got, docPlain)
	}
	if _, err := b.Save(ctx, []byte(docPlain), v); err != nil {
		t.Fatal(err)
	}
	second := readFile(t, path)
	if bytes.Equal(first[14:30], second[14:30]) || bytes.Equal(first[30:42], second[30:42]) {
		t.Error("two saves of the same plaintext share a salt or nonce")
	}
}

// A hand-built v2 envelope (both forms) opens through the API.
func TestSealV2ReadsAHandBuiltV2EnvelopeInBothForms(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x14)
	env := handSealV2(t, k, "tokens", []byte(docPlain))
	for form, payload := range map[string][]byte{"text": textForm(t, env), "binary": env} {
		t.Run(form, func(t *testing.T) {
			b := withKeys(t, memHolding(t, payload), mustKeyring(t, k), "tokens")
			snap, err := b.Load(ctx)
			if err != nil || string(snap.Payload) != docPlain {
				t.Errorf("Load = (%q, %v), want the plaintext", snap.Payload, err)
			}
		})
	}
}

// ---- A2 case 3: two keys ----

func TestSealV2TwoKeysReadOldThenSaveUnderNew(t *testing.T) {
	ctx := context.Background()
	oldK, newK := sealKey(0x21), sealKey(0x22)

	v1 := handSealV1(t, oldK, "accounts", []byte(docPlain))

	// v2 under OLD, written by a keyring whose current is OLD.
	oldInner := persist.NewMemory()
	if _, err := withKeys(t, oldInner, mustKeyring(t, oldK), "accounts").Save(ctx, []byte(docPlain), 0); err != nil {
		t.Fatal(err)
	}
	v2Old := storedRaw(t, oldInner).Payload
	if got := handOpenV2(t, oldK, "accounts", fromTextForm(t, v2Old)); string(got) != docPlain {
		t.Fatalf("OLD keyring's seal hand-opens to %q", got)
	}

	for name, payload := range map[string][]byte{"v1": textForm(t, v1), "v2": v2Old} {
		t.Run(name, func(t *testing.T) {
			inner := memHolding(t, payload)
			b := withKeys(t, inner, mustKeyring(t, newK, oldK), "accounts")
			before := storedRaw(t, inner)
			snap, err := b.Load(ctx)
			if err != nil || string(snap.Payload) != docPlain {
				t.Fatalf("Load with (NEW, OLD) = (%q, %v), want the plaintext", snap.Payload, err)
			}
			after := storedRaw(t, inner)
			if !bytes.Equal(before.Payload, after.Payload) || before.Version != after.Version {
				t.Error("Load changed the stored bytes or version")
			}

			if _, err := b.Save(ctx, []byte(docPlain), snap.Version); err != nil {
				t.Fatal(err)
			}
			if got := handOpenV2(t, newK, "accounts", fromTextForm(t, storedRaw(t, inner).Payload)); string(got) != docPlain {
				t.Errorf("after Save, hand-opened under NEW = %q", got)
			}
			if snap, err := withKeys(t, inner, mustKeyring(t, newK), "accounts").Load(ctx); err != nil || string(snap.Payload) != docPlain {
				t.Errorf("NEW-only Load after Save = (%q, %v)", snap.Payload, err)
			}
			if _, err := withKeys(t, inner, mustKeyring(t, oldK), "accounts").Load(ctx); !errors.Is(err, persist.ErrUnknownKey) {
				t.Errorf("OLD-only Load after Save = %v, want ErrUnknownKey", err)
			}
		})
	}
}

// ---- A2 case 4: unknown version or algorithm ----

func TestSealV2UnknownVersionOrAlgorithmIsUnsupported(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x31)
	id := handKeyID(t, k)
	cases := []struct {
		name         string
		version, alg byte
		number       int
	}{
		{"version 3", 0x03, 0x01, 3},
		{"version 0", 0x00, 0x01, 0},
		{"algorithm 2", 0x02, 0x02, 2},
	}
	for _, c := range cases {
		env := handBuildV2(t, k, "accounts", []byte(docPlain), c.version, c.alg, id)
		for form, payload := range map[string][]byte{"text": textForm(t, env), "binary": env} {
			t.Run(c.name+"/"+form, func(t *testing.T) {
				snap, err := withKeys(t, memHolding(t, payload), mustKeyring(t, k), "accounts").Load(ctx)
				if err == nil {
					t.Fatalf("Load = %q, want an error", snap.Payload)
				}
				if !errors.Is(err, persist.ErrUnsupportedSeal) {
					t.Errorf("Load = %v, want ErrUnsupportedSeal", err)
				}
				if errors.Is(err, persist.ErrUnknownKey) {
					t.Errorf("Load = %v, also matches ErrUnknownKey", err)
				}
				if !mentionsNumber(err.Error(), c.number) {
					t.Errorf("Load error %q does not give the number %d", err, c.number)
				}
			})
		}
	}
}

// ---- A2 case 5: unknown key id ----

func TestSealV2UnknownKeyIDNamesTheID(t *testing.T) {
	ctx := context.Background()
	stranger, k := sealKey(0x41), sealKey(0x42)
	env := handSealV2(t, stranger, "accounts", []byte(docPlain))
	idHex := hex.EncodeToString(handKeyID(t, stranger))
	for form, payload := range map[string][]byte{"text": textForm(t, env), "binary": env} {
		t.Run(form, func(t *testing.T) {
			_, err := withKeys(t, memHolding(t, payload), mustKeyring(t, k), "accounts").Load(ctx)
			if !errors.Is(err, persist.ErrUnknownKey) {
				t.Fatalf("Load = %v, want ErrUnknownKey", err)
			}
			if errors.Is(err, persist.ErrUnsupportedSeal) {
				t.Errorf("Load = %v, also matches ErrUnsupportedSeal", err)
			}
			if !strings.Contains(err.Error(), idHex) {
				t.Errorf("Load error %q does not name the id %s", err, idHex)
			}
		})
	}
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "store.json")
		if err := os.WriteFile(path, handSealV2(t, stranger, path, []byte(docPlain)), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := persist.NewEncryptedFileBackendWithKeys(path, mustKeyring(t, k))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Load(ctx); !errors.Is(err, persist.ErrUnknownKey) || !strings.Contains(fmt.Sprint(err), idHex) {
			t.Errorf("file Load = %v, want ErrUnknownKey naming %s", err, idHex)
		}
	})
}

// ---- A2 case 6: header tampering ----

func TestSealV2EveryHeaderBitIsAuthenticated(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x51)
	env := handSealV2(t, k, "accounts", []byte(docPlain))

	for _, form := range []string{"text", "binary"} {
		for i := 0; i < v2HeaderLen; i++ {
			t.Run(fmt.Sprintf("%s/byte %d", form, i), func(t *testing.T) {
				for bit := 0; bit < 8; bit++ {
					tampered := append([]byte{}, env...)
					tampered[i] ^= 1 << bit
					payload := tampered
					if form == "text" {
						payload = textForm(t, tampered)
					}
					snap, err := withKeys(t, memHolding(t, payload), mustKeyring(t, k), "accounts").Load(ctx)
					if err == nil {
						t.Fatalf("bit %d: Load succeeded with %q, want an error", bit, snap.Payload)
					}
					if string(snap.Payload) == docPlain {
						t.Fatalf("bit %d: Load returned the plaintext alongside %v", bit, err)
					}
					what := fmt.Sprintf("byte %d bit %d", i, bit)
					switch {
					case i >= 6 && i <= 13:
						if !errors.Is(err, persist.ErrUnknownKey) {
							t.Errorf("%s: %v, want ErrUnknownKey", what, err)
						}
					case i == 4 || i == 5:
						if !errors.Is(err, persist.ErrUnsupportedSeal) {
							t.Errorf("%s: %v, want ErrUnsupportedSeal", what, err)
						}
					case i >= 14:
						neitherSentinel(t, what, err)
						if !strings.Contains(err.Error(), "did not decrypt") {
							t.Errorf("%s: %q, want the \"did not decrypt\" error", what, err)
						}
					}
				}
			})
		}
	}

	t.Run("byte 4 set to 1 is read as version 1", func(t *testing.T) {
		tampered := append([]byte{}, env...)
		tampered[4] = 0x01
		_, err := withKeys(t, memHolding(t, textForm(t, tampered)), mustKeyring(t, k), "accounts").Load(ctx)
		if err == nil || !strings.Contains(err.Error(), "did not decrypt") {
			t.Fatalf("Load = %v, want the \"did not decrypt\" error", err)
		}
		neitherSentinel(t, "byte 4 = 1", err)
	})

	t.Run("ciphertext and tag", func(t *testing.T) {
		for _, i := range []int{v2HeaderLen, len(env) / 2, len(env) - 16, len(env) - 1} {
			tampered := append([]byte{}, env...)
			tampered[i] ^= 0x01
			snap, err := withKeys(t, memHolding(t, textForm(t, tampered)), mustKeyring(t, k), "accounts").Load(ctx)
			if err == nil || string(snap.Payload) == docPlain {
				t.Errorf("flip at byte %d: Load = (%q, %v), want an error", i, snap.Payload, err)
			}
		}
	})

	t.Run("other label", func(t *testing.T) {
		_, err := withKeys(t, memHolding(t, textForm(t, env)), mustKeyring(t, k), "tokens").Load(ctx)
		if err == nil || !strings.Contains(err.Error(), "did not decrypt") {
			t.Fatalf("Load under another label = %v, want the \"did not decrypt\" error", err)
		}
		neitherSentinel(t, "other label", err)
	})
}

// ---- A2 case 7: wrong key, v1 ----

func TestSealV2V1UnderNoKeyInTheRingDoesNotDecrypt(t *testing.T) {
	env := handSealV1(t, sealKey(0x61), "accounts", []byte(docPlain))
	ring := mustKeyring(t, sealKey(0x62), sealKey(0x63))
	_, err := withKeys(t, memHolding(t, textForm(t, env)), ring, "accounts").Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), "did not decrypt") {
		t.Fatalf("Load = %v, want the \"did not decrypt\" error", err)
	}
	neitherSentinel(t, "v1 under a stranger key", err)
}

// ---- A2 case 8: errors pass through persist.Open ----

func TestSealV2SentinelsSurvivePersistOpen(t *testing.T) {
	k := sealKey(0x71)
	cases := map[string]struct {
		env  []byte
		want error
	}{
		"unsupported version": {handBuildV2(t, k, "accounts", []byte(docPlain), 0x03, 0x01, handKeyID(t, k)), persist.ErrUnsupportedSeal},
		"unknown key":         {handSealV2(t, sealKey(0x72), "accounts", []byte(docPlain)), persist.ErrUnknownKey},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := withKeys(t, memHolding(t, textForm(t, c.env)), mustKeyring(t, k), "accounts")
			decoded := false
			_, _, err := persist.Open(context.Background(), b, "the accounts store", func([]byte) error { decoded = true; return nil })
			var se *persist.StartupError
			if !errors.As(err, &se) {
				t.Fatalf("Open = %v (%T), want a *persist.StartupError", err, err)
			}
			if !errors.Is(err, c.want) {
				t.Errorf("Open = %v, want errors.Is %v", err, c.want)
			}
			if decoded {
				t.Error("decode was called on a document that did not open")
			}
		})
	}
}

// ---- A3: keyring and KeyID ----

func TestNewKeyringRefusesShortOrMissingKeys(t *testing.T) {
	short := sealKey(0x81)[:persist.MinKeyBytes-1]
	if _, err := persist.NewKeyring(short); err == nil {
		t.Error("NewKeyring accepted a short current key")
	}
	if _, err := persist.NewKeyring(sealKey(0x81), sealKey(0x82), short); err == nil {
		t.Error("NewKeyring accepted a short read-only key")
	}
	if _, err := persist.NewKeyring(nil); err == nil {
		t.Error("NewKeyring(nil) succeeded")
	}
}

func TestNewKeyringCopiesItsKeys(t *testing.T) {
	ctx := context.Background()
	cur, ro := sealKey(0x83), sealKey(0x84)
	curCopy, roCopy := append([]byte{}, cur...), append([]byte{}, ro...)
	ring := mustKeyring(t, cur, ro)
	clear(cur)
	clear(ro)

	inner := memHolding(t, textForm(t, handSealV2(t, roCopy, "accounts", []byte(docPlain))))
	b := withKeys(t, inner, ring, "accounts")
	snap, err := b.Load(ctx)
	if err != nil || string(snap.Payload) != docPlain {
		t.Fatalf("Load under the read-only key after zeroing = (%q, %v)", snap.Payload, err)
	}
	if _, err := b.Save(ctx, []byte(docPlain), snap.Version); err != nil {
		t.Fatal(err)
	}
	if got := handOpenV2(t, curCopy, "accounts", fromTextForm(t, storedRaw(t, inner).Payload)); string(got) != docPlain {
		t.Errorf("Save after zeroing hand-opens to %q", got)
	}
}

func TestNewKeyringRepeatedKeysAreKeptOnce(t *testing.T) {
	ctx := context.Background()
	k, old := sealKey(0x85), sealKey(0x86)
	same, err := persist.NewKeyring(k, k)
	if err != nil {
		t.Fatalf("NewKeyring(K, K): %v", err)
	}
	// String prints how many keys the ring holds; a repeat kept twice
	// would print "Keyring(2 keys)" here.
	if got := fmt.Sprint(same); got != "Keyring(1 key)" {
		t.Errorf("NewKeyring(K, K) = %s, want Keyring(1 key)", got)
	}
	many, err := persist.NewKeyring(k, k, old, k)
	if err != nil {
		t.Fatalf("NewKeyring(K, K, OLD, K): %v", err)
	}
	// Kept once each: 2 keys. Kept per repeat it would be "Keyring(4 keys)".
	if got := fmt.Sprint(many); got != "Keyring(2 keys)" {
		t.Errorf("NewKeyring(K, K, OLD, K) = %s, want Keyring(2 keys)", got)
	}
	ring, err := persist.NewKeyring(k, old, old)
	if err != nil {
		t.Fatalf("NewKeyring(K, OLD, OLD): %v", err)
	}
	inner := memHolding(t, textForm(t, handSealV2(t, old, "accounts", []byte(docPlain))))
	b := withKeys(t, inner, ring, "accounts")
	snap, err := b.Load(ctx)
	if err != nil || string(snap.Payload) != docPlain {
		t.Fatalf("Load = (%q, %v)", snap.Payload, err)
	}
	if _, err := b.Save(ctx, []byte(docPlain), snap.Version); err != nil {
		t.Fatal(err)
	}
	handOpenV2(t, k, "accounts", fromTextForm(t, storedRaw(t, inner).Payload))

	inner2 := persist.NewMemory()
	if _, err := withKeys(t, inner2, mustKeyring(t, k, k), "accounts").Save(ctx, []byte(docPlain), 0); err != nil {
		t.Fatal(err)
	}
	handOpenV2(t, k, "accounts", fromTextForm(t, storedRaw(t, inner2).Payload))
}

func TestKeyIDIsTheHKDFCheckValueInHex(t *testing.T) {
	lowerHex16 := regexp.MustCompile(`^[0-9a-f]{16}$`)
	for _, key := range [][]byte{sealKey(0x87), bytes.Repeat([]byte("0123456789abcdef"), 4)} {
		got, err := persist.KeyID(key)
		if err != nil {
			t.Fatalf("KeyID: %v", err)
		}
		if !lowerHex16.MatchString(got) {
			t.Errorf("KeyID = %q, want 16 lower-case hex digits", got)
		}
		if want := hex.EncodeToString(handKeyID(t, key)); got != want {
			t.Errorf("KeyID = %s, want %s", got, want)
		}
	}
	if _, err := persist.KeyID(sealKey(0x87)[:persist.MinKeyBytes-1]); err == nil {
		t.Error("KeyID accepted a key shorter than MinKeyBytes")
	}
}

func TestEncryptWithKeysAndFileWithKeysRefuseBadArguments(t *testing.T) {
	ring := mustKeyring(t, sealKey(0x88))
	if _, err := persist.EncryptWithKeys(persist.NewMemory(), nil, persist.EncryptOptions{Label: "accounts"}); err == nil {
		t.Error("EncryptWithKeys accepted nil keys")
	}
	if _, err := persist.EncryptWithKeys(nil, ring, persist.EncryptOptions{Label: "accounts"}); err == nil {
		t.Error("EncryptWithKeys accepted a nil inner backend")
	}
	if _, err := persist.EncryptWithKeys(persist.NewMemory(), ring, persist.EncryptOptions{}); err == nil {
		t.Error("EncryptWithKeys accepted an empty label")
	}
	if _, err := persist.NewEncryptedFileBackendWithKeys("", ring); err == nil {
		t.Error("NewEncryptedFileBackendWithKeys accepted an empty path")
	}
	if _, err := persist.NewEncryptedFileBackendWithKeys(filepath.Join(t.TempDir(), "s.json"), nil); err == nil {
		t.Error("NewEncryptedFileBackendWithKeys accepted nil keys")
	}
}

// Encrypt(inner, K, opts) is EncryptWithKeys(inner, NewKeyring(K), opts):
// each reads what the other wrote, and both write v2 under K.
func TestEncryptIsAKeyringOfOne(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x89)

	inner := persist.NewMemory()
	single, err := persist.Encrypt(inner, k, persist.EncryptOptions{Label: "accounts"})
	if err != nil {
		t.Fatal(err)
	}
	ringed := withKeys(t, inner, mustKeyring(t, k), "accounts")

	v, err := single.Save(ctx, []byte(`{"by":"single"}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := handOpenV2(t, k, "accounts", fromTextForm(t, storedRaw(t, inner).Payload)); string(got) != `{"by":"single"}` {
		t.Errorf("Encrypt's seal hand-opens to %q", got)
	}
	if snap, err := ringed.Load(ctx); err != nil || string(snap.Payload) != `{"by":"single"}` {
		t.Errorf("keyring Load of Encrypt's seal = (%q, %v)", snap.Payload, err)
	}
	if _, err := ringed.Save(ctx, []byte(`{"by":"ring"}`), v); err != nil {
		t.Fatal(err)
	}
	if got := handOpenV2(t, k, "accounts", fromTextForm(t, storedRaw(t, inner).Payload)); string(got) != `{"by":"ring"}` {
		t.Errorf("keyring seal hand-opens to %q", got)
	}
	if snap, err := single.Load(ctx); err != nil || string(snap.Payload) != `{"by":"ring"}` {
		t.Errorf("Encrypt Load of the keyring's seal = (%q, %v)", snap.Payload, err)
	}
}

func TestNewEncryptedFileBackendIsAKeyringOfOne(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x8A)
	path := filepath.Join(t.TempDir(), "store.json")
	single, err := persist.NewEncryptedFileBackend(path, k)
	if err != nil {
		t.Fatal(err)
	}
	ringed, err := persist.NewEncryptedFileBackendWithKeys(path, mustKeyring(t, k))
	if err != nil {
		t.Fatal(err)
	}
	v, err := single.Save(ctx, []byte(`{"by":"single"}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	handOpenV2(t, k, path, readFile(t, path))
	if snap, err := ringed.Load(ctx); err != nil || string(snap.Payload) != `{"by":"single"}` {
		t.Errorf("keyring Load = (%q, %v)", snap.Payload, err)
	}
	if _, err := ringed.Save(ctx, []byte(`{"by":"ring"}`), v); err != nil {
		t.Fatal(err)
	}
	if got := handOpenV2(t, k, path, readFile(t, path)); string(got) != `{"by":"ring"}` {
		t.Errorf("keyring file seal hand-opens to %q", got)
	}
	if snap, err := single.Load(ctx); err != nil || string(snap.Payload) != `{"by":"ring"}` {
		t.Errorf("single-key Load = (%q, %v)", snap.Payload, err)
	}
}

func TestReadOnlyKeyNeverSeals(t *testing.T) {
	ctx := context.Background()
	a, bKey := sealKey(0x8B), sealKey(0x8C)
	inner := persist.NewMemory()
	b := withKeys(t, inner, mustKeyring(t, a, bKey), "accounts")
	var v int64
	for i := range 5 {
		var err error
		if v, err = b.Save(ctx, fmt.Appendf(nil, `{"n":%d}`, i), v); err != nil {
			t.Fatal(err)
		}
		env := fromTextForm(t, storedRaw(t, inner).Payload)
		if !bytes.Equal(env[6:14], handKeyID(t, a)) {
			t.Fatalf("save %d carries key id %x, want the current key's %x", i, env[6:14], handKeyID(t, a))
		}
	}
}

// ---- A4: Reseal ----

func TestResealNothingStored(t *testing.T) {
	ctx := context.Background()
	inner := persist.NewMemory()
	b := withKeys(t, inner, mustKeyring(t, sealKey(0x91)), "accounts")
	resealed, err := b.Reseal(ctx)
	if resealed || err != nil {
		t.Errorf("Reseal of an empty store = (%v, %v), want (false, nil)", resealed, err)
	}
	if storedRaw(t, inner).Exists {
		t.Error("Reseal of an empty store wrote a document")
	}

	path := filepath.Join(t.TempDir(), "store.json")
	fb, err := persist.NewEncryptedFileBackendWithKeys(path, mustKeyring(t, sealKey(0x91)))
	if err != nil {
		t.Fatal(err)
	}
	if resealed, err := fb.Reseal(ctx); resealed || err != nil {
		t.Errorf("file Reseal of no file = (%v, %v), want (false, nil)", resealed, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file Reseal of no file created it (stat: %v)", err)
	}
}

func TestResealLeavesACurrentV2DocumentAlone(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x92)
	inner := memHolding(t, textForm(t, handSealV2(t, k, "accounts", []byte(docPlain))))
	before := storedRaw(t, inner)
	resealed, err := withKeys(t, inner, mustKeyring(t, k, sealKey(0x93)), "accounts").Reseal(ctx)
	if resealed || err != nil {
		t.Errorf("Reseal = (%v, %v), want (false, nil)", resealed, err)
	}
	after := storedRaw(t, inner)
	if !bytes.Equal(before.Payload, after.Payload) || before.Version != after.Version {
		t.Error("Reseal rewrote a document already v2 under the current key")
	}
}

func TestResealMovesV1ToV2UnderTheCurrentKey(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x94)
	// A v1 document in the binary form, read by the text-form wrapper:
	// the reseal writes the wrapper's own (text) form.
	inner := memHolding(t, handSealV1(t, k, "accounts", []byte(docPlain)))
	b := withKeys(t, inner, mustKeyring(t, k), "accounts")
	resealed, err := b.Reseal(ctx)
	if !resealed || err != nil {
		t.Fatalf("Reseal of v1 = (%v, %v), want (true, nil)", resealed, err)
	}
	if got := handOpenV2(t, k, "accounts", fromTextForm(t, storedRaw(t, inner).Payload)); string(got) != docPlain {
		t.Errorf("resealed document hand-opens to %q", got)
	}
	if resealed, err := b.Reseal(ctx); resealed || err != nil {
		t.Errorf("second Reseal = (%v, %v), want (false, nil)", resealed, err)
	}
}

func TestResealMovesAReadOnlyKeysDocumentToCurrent(t *testing.T) {
	ctx := context.Background()
	cur, old := sealKey(0x95), sealKey(0x96)
	inner := memHolding(t, textForm(t, handSealV2(t, old, "accounts", []byte(docPlain))))
	resealed, err := withKeys(t, inner, mustKeyring(t, cur, old), "accounts").Reseal(ctx)
	if !resealed || err != nil {
		t.Fatalf("Reseal = (%v, %v), want (true, nil)", resealed, err)
	}
	if got := handOpenV2(t, cur, "accounts", fromTextForm(t, storedRaw(t, inner).Payload)); string(got) != docPlain {
		t.Errorf("resealed document hand-opens to %q", got)
	}
}

func TestResealFileBackendKeepsTheBinaryForm(t *testing.T) {
	ctx := context.Background()
	cur, old := sealKey(0x97), sealKey(0x98)
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, handSealV1(t, old, path, []byte(docPlain)), 0o600); err != nil {
		t.Fatal(err)
	}
	fb, err := persist.NewEncryptedFileBackendWithKeys(path, mustKeyring(t, cur, old))
	if err != nil {
		t.Fatal(err)
	}
	resealed, err := fb.Reseal(ctx)
	if !resealed || err != nil {
		t.Fatalf("file Reseal = (%v, %v), want (true, nil)", resealed, err)
	}
	if got := handOpenV2(t, cur, path, readFile(t, path)); string(got) != docPlain {
		t.Errorf("resealed file hand-opens to %q", got)
	}
	if resealed, err := fb.Reseal(ctx); resealed || err != nil {
		t.Errorf("second file Reseal = (%v, %v), want (false, nil)", resealed, err)
	}
}

// Every document Load refuses, Reseal refuses with the same error and
// writes nothing.
func TestResealRefusesWhatLoadRefusesAndWritesNothing(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x99)
	good := handSealV2(t, k, "accounts", []byte(docPlain))
	tampered := append([]byte{}, good...)
	tampered[20] ^= 0x01
	cases := map[string][]byte{
		"unknown key":     textForm(t, handSealV2(t, sealKey(0x9A), "accounts", []byte(docPlain))),
		"unknown version": textForm(t, handBuildV2(t, k, "accounts", []byte(docPlain), 0x03, 0x01, handKeyID(t, k))),
		"tampered":        textForm(t, tampered),
		"v1 wrong key":    textForm(t, handSealV1(t, sealKey(0x9B), "accounts", []byte(docPlain))),
		"plaintext":       []byte(docPlain),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			inner := memHolding(t, payload)
			b := withKeys(t, inner, mustKeyring(t, k), "accounts")
			_, loadErr := b.Load(ctx)
			if loadErr == nil {
				t.Fatal("Load succeeded; the case is not one Load refuses")
			}
			before := storedRaw(t, inner)
			resealed, err := b.Reseal(ctx)
			if err == nil || resealed {
				t.Fatalf("Reseal = (%v, %v), want (false, error)", resealed, err)
			}
			if !strings.Contains(err.Error(), loadErr.Error()) {
				t.Errorf("Reseal error %q, want Load's error %q", err, loadErr)
			}
			for _, s := range []error{persist.ErrUnknownKey, persist.ErrUnsupportedSeal} {
				if errors.Is(err, s) != errors.Is(loadErr, s) {
					t.Errorf("Reseal and Load disagree on errors.Is(%v): %v vs %v", s, err, loadErr)
				}
			}
			after := storedRaw(t, inner)
			if !bytes.Equal(before.Payload, after.Payload) || before.Version != after.Version {
				t.Error("Reseal wrote over a document it could not open")
			}
		})
	}
}

// otherWriter is Memory with another process getting in before each of
// the first `times` Saves: it stores `theirs` itself, so the caller's
// Save, made against the version it loaded, conflicts.
type otherWriter struct {
	*persist.Memory
	theirs []byte
	times  int
	saves  int
}

func (w *otherWriter) Save(ctx context.Context, payload []byte, expect int64) (int64, error) {
	w.saves++
	if w.times > 0 {
		w.times--
		cur, err := w.Load(ctx)
		if err != nil {
			return 0, err
		}
		if _, err := w.Memory.Save(ctx, w.theirs, cur.Version); err != nil {
			return 0, err
		}
	}
	return w.Memory.Save(ctx, payload, expect)
}

func TestResealStartsAgainOnceOnConflict(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x9E)
	theirs := textForm(t, handSealV1(t, k, "accounts", []byte(`{"by":"them"}`)))

	t.Run("one conflict", func(t *testing.T) {
		w := &otherWriter{Memory: memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain)))), theirs: theirs, times: 1}
		resealed, err := withKeys(t, w, mustKeyring(t, k), "accounts").Reseal(ctx)
		if !resealed || err != nil {
			t.Fatalf("Reseal = (%v, %v), want (true, nil) after one conflict", resealed, err)
		}
		// It loaded again: what is resealed is the other writer's document.
		if got := handOpenV2(t, k, "accounts", fromTextForm(t, storedRaw(t, w.Memory).Payload)); string(got) != `{"by":"them"}` {
			t.Errorf("after the retry the store holds %q, want the other writer's document resealed", got)
		}
	})

	t.Run("two conflicts", func(t *testing.T) {
		w := &otherWriter{Memory: memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain)))), theirs: theirs, times: 1 << 30}
		_, err := withKeys(t, w, mustKeyring(t, k), "accounts").Reseal(ctx)
		if !errors.Is(err, persist.ErrConflict) {
			t.Fatalf("Reseal = %v, want ErrConflict after a second conflict", err)
		}
		if w.saves != 2 {
			t.Errorf("Reseal tried %d saves, want 2 (start again once)", w.saves)
		}
	})
}

// Version never decrypts, so it answers for documents Load refuses.
func TestVersionStillNeverDecrypts(t *testing.T) {
	ctx := context.Background()
	k := sealKey(0x9F)
	for name, payload := range map[string][]byte{
		"unknown key":     textForm(t, handSealV2(t, sealKey(0xA0), "accounts", []byte(docPlain))),
		"unknown version": textForm(t, handBuildV2(t, k, "accounts", []byte(docPlain), 0x03, 0x01, handKeyID(t, k))),
	} {
		t.Run(name, func(t *testing.T) {
			inner := memHolding(t, payload)
			v, exists, err := withKeys(t, inner, mustKeyring(t, k), "accounts").Version(ctx)
			if err != nil || !exists || v != storedRaw(t, inner).Version {
				t.Errorf("Version = (%d, %v, %v), want (%d, true, nil)", v, exists, err, storedRaw(t, inner).Version)
			}
		})
	}
}
