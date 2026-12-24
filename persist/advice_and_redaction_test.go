package persist_test

// Start-up advice per refusal (#174) and Keyring redaction (#175).
// Written from the specification alone.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"

	"github.com/tomlawesome/gauntlet/persist"
)

// ---- #175: a Keyring never prints its keys ----

// distinctKey is a recognisable, non-repeating key of persist.MinKeyBytes.
func distinctKey(seed byte) []byte {
	k := make([]byte, persist.MinKeyBytes)
	for i := range k {
		k[i] = seed + byte(i*37+(i*i)%11)
	}
	return k
}

// forms returns every textual rendering of key (whole and 8-byte runs)
// that must never appear in output.
func forms(key []byte) map[string]string {
	out := map[string]string{}
	add := func(name, s string) { out[name+":"+s] = s }
	decimal := func(b []byte) string {
		parts := make([]string, len(b))
		for i, x := range b {
			parts[i] = strconv.Itoa(int(x))
		}
		return strings.Join(parts, " ")
	}
	add("raw", string(key))
	add("hex", hex.EncodeToString(key))
	add("HEX", strings.ToUpper(hex.EncodeToString(key)))
	add("dec", decimal(key))
	for i := 0; i+8 <= len(key); i++ {
		w := key[i : i+8]
		add("raw8", string(w))
		add("hex8", hex.EncodeToString(w))
		add("HEX8", strings.ToUpper(hex.EncodeToString(w)))
		add("dec8", decimal(w))
	}
	encs := []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding}
	for _, e := range encs {
		add("b64whole", e.EncodeToString(key))
		// Any 8-byte run appears in the encoding at one of three
		// alignments; check 10-char runs of each alignment's encoding,
		// leaving off the final group, which padding can alter.
		for a := 0; a < 3; a++ {
			s := e.EncodeToString(key[a:])
			s = s[:len(s)-4]
			for j := 0; j+10 <= len(s); j++ {
				add("b64run", s[j:j+10])
			}
		}
	}
	return out
}

func checkNoKeys(t *testing.T, what, output string, keys ...[]byte) {
	t.Helper()
	for _, k := range keys {
		for name, f := range forms(k) {
			if f != "" && strings.Contains(output, f) {
				t.Errorf("%s leaks key material (%s): %q", what, name, output)
				return
			}
		}
	}
}

type ringHolder struct{ K *persist.Keyring }
type ringValueHolder struct{ K persist.Keyring }

func redactionFixture(t *testing.T) (map[string]any, [][]byte) {
	t.Helper()
	cur, ro1, ro2 := distinctKey(0x11), distinctKey(0x5A), distinctKey(0xC3)
	kr := mustKeyring(t, cur, ro1, ro2)
	floor, err := kr.RequireSealVersion(2)
	if err != nil {
		t.Fatalf("RequireSealVersion: %v", err)
	}
	return map[string]any{
		"*Keyring":                kr,
		"Keyring value":           *kr,
		"struct with *Keyring":    ringHolder{K: kr},
		"struct with Keyring":     ringValueHolder{K: *kr},
		"pointer to struct ptr":   &ringHolder{K: kr},
		"RequireSealVersion ring": floor,
	}, [][]byte{cur, ro1, ro2}
}

func TestKeyringFormattingNeverPrintsKeys(t *testing.T) {
	vals, keys := redactionFixture(t)
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"}
	for name, v := range vals {
		for _, verb := range verbs {
			checkNoKeys(t, name+" Sprintf("+verb+")", fmt.Sprintf(verb, v), keys...)
		}
		checkNoKeys(t, name+" Sprint", fmt.Sprint(v), keys...)
	}
}

func TestKeyringLogsNeverPrintKeys(t *testing.T) {
	vals, keys := redactionFixture(t)
	for name, v := range vals {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("msg", "ring", v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("msg", "ring", v)
		slog.New(slog.NewTextHandler(&text, nil)).Info("msg", slog.Any("ring", v))
		checkNoKeys(t, name+" slog text", text.String(), keys...)
		checkNoKeys(t, name+" slog json", js.String(), keys...)
		// Without MarshalText the output is {}: no key, but no name either.
		if !strings.Contains(js.String(), "Keyring(") {
			t.Errorf("%s slog json = %q, want it to contain \"Keyring(\"", name, js.String())
		}
	}
}

func TestKeyringJSONNeverPrintsKeys(t *testing.T) {
	vals, keys := redactionFixture(t)
	for name, v := range vals {
		b, err := json.Marshal(v)
		if err != nil {
			t.Errorf("%s json.Marshal: %v", name, err)
			continue
		}
		checkNoKeys(t, name+" json.Marshal", string(b), keys...)
		if !strings.Contains(string(b), "Keyring(") {
			t.Errorf("%s json.Marshal = %q, want it to contain \"Keyring(\"", name, b)
		}
	}
}

func TestKeyringPrintsItsNameAndKeyCount(t *testing.T) {
	kr := mustKeyring(t, distinctKey(0x21), distinctKey(0x42), distinctKey(0x63))
	for _, verb := range []string{"%v", "%s"} {
		out := fmt.Sprintf(verb, kr)
		if !strings.Contains(out, "Keyring") {
			t.Errorf("Sprintf(%s) = %q, want it to contain \"Keyring\"", verb, out)
		}
		if !strings.Contains(out, "3") {
			t.Errorf("Sprintf(%s) = %q, want it to contain the key count 3", verb, out)
		}
	}
}

func TestNilKeyringFormatsWithoutPanic(t *testing.T) {
	var kr *persist.Keyring
	// fmt recovers a panic itself and prints it, so check the output.
	for _, verb := range []string{"%v", "%s", "%+v"} {
		if out := fmt.Sprintf(verb, kr); out != "<nil>" {
			t.Errorf("Sprintf(%s, nil *Keyring) = %q, want \"<nil>\"", verb, out)
		}
	}
}

// ---- #174: each refusal gives its own way back ----

func wantNoBackupAdvice(t *testing.T, what, msg string) {
	t.Helper()
	for _, bad := range []string{"from a backup", "fresh"} {
		if strings.Contains(msg, bad) {
			t.Errorf("%s message contains %q: %q", what, bad, msg)
		}
	}
}

func wantContains(t *testing.T, what, msg string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(msg, w) {
			t.Errorf("%s message does not contain %q: %q", what, w, msg)
		}
	}
}

func TestStartupErrorUnknownKeyHandBuilt(t *testing.T) {
	cause := fmt.Errorf("the document's key is not in the keyring: %w", persist.ErrUnknownKey)
	e := &persist.StartupError{Store: "the accounts store", Location: "memory store", Err: cause}
	msg := e.Error()
	wantNoBackupAdvice(t, "unknown key", msg)
	wantContains(t, "unknown key", msg, "memory store", cause.Error(), "keyring", "read-only", "damaged", "restore a sealed backup")
}

func TestStartupErrorSealTooOldHandBuilt(t *testing.T) {
	cause := fmt.Errorf("document is version 1, floor is 2: %w", persist.ErrSealTooOld)
	e := &persist.StartupError{Store: "the accounts store", Location: "memory store", Err: cause}
	msg := e.Error()
	wantNoBackupAdvice(t, "too old", msg)
	wantContains(t, "too old", msg, "memory store", cause.Error(), "floor", "Reseal", "without the floor")
}

func TestStartupErrorOrdinaryDecodeFailureKeepsBackupAdvice(t *testing.T) {
	e := &persist.StartupError{Store: "the accounts store", Location: "memory store", Err: errors.New("bad json")}
	wantContains(t, "ordinary", e.Error(), "from a backup", "bad json", "memory store")
}

func openErr(t *testing.T, b persist.Backend) (*persist.StartupError, error) {
	t.Helper()
	_, _, err := persist.Open(context.Background(), b, "the accounts store", func([]byte) error { return nil })
	var se *persist.StartupError
	if !errors.As(err, &se) {
		t.Fatalf("Open = %v (%T), want a *persist.StartupError", err, err)
	}
	return se, err
}

func TestStartupErrorUnknownKeyRealPath(t *testing.T) {
	a, b := sealKey(0x91), sealKey(0x92)
	inner := memHolding(t, textForm(t, handSealV2(t, a, "accounts", []byte(docPlain))))
	se, err := openErr(t, withKeys(t, inner, mustKeyring(t, b), "accounts"))
	if !errors.Is(err, persist.ErrUnknownKey) {
		t.Fatalf("Open = %v, want errors.Is ErrUnknownKey", err)
	}
	msg := se.Error()
	wantNoBackupAdvice(t, "unknown key (real)", msg)
	wantContains(t, "unknown key (real)", msg, se.Location, se.Err.Error(), "keyring", "read-only")
}

// A damaged key id reports the same ErrUnknownKey as a missing key, so the
// advice must cover both: add the key, or restore a sealed backup (#181).
func TestStartupErrorUnknownKeyDamagedIDRealPath(t *testing.T) {
	k := sealKey(0x97)
	env := handSealV2(t, k, "accounts", []byte(docPlain))
	env[6] ^= 0xff // first byte of the key id (after magic, version, algorithm)
	inner := memHolding(t, textForm(t, env))
	se, err := openErr(t, withKeys(t, inner, mustKeyring(t, k), "accounts"))
	if !errors.Is(err, persist.ErrUnknownKey) {
		t.Fatalf("Open = %v, want errors.Is ErrUnknownKey", err)
	}
	msg := se.Error()
	wantNoBackupAdvice(t, "damaged key id (real)", msg)
	wantContains(t, "damaged key id (real)", msg, "keyring", "read-only", "damaged", "restore a sealed backup")
	if strings.Contains(msg, "fresh") {
		t.Errorf("message suggests starting fresh: %q", msg)
	}
	if i, j := strings.Index(msg, "read-only"), strings.Index(msg, "restore a sealed backup"); i < 0 || j < 0 || i > j {
		t.Errorf("key advice (at %d) must come before backup advice (at %d): %q", i, j, msg)
	}
}

func TestStartupErrorSealTooOldRealPath(t *testing.T) {
	k := sealKey(0x93)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	se, err := openErr(t, withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts"))
	if !errors.Is(err, persist.ErrSealTooOld) {
		t.Fatalf("Open = %v, want errors.Is ErrSealTooOld", err)
	}
	msg := se.Error()
	wantNoBackupAdvice(t, "too old (real)", msg)
	wantContains(t, "too old (real)", msg, se.Location, se.Err.Error(), "floor", "Reseal", "without the floor")
}

func TestStartupErrorUnsealedDocumentRealPath(t *testing.T) {
	inner := memHolding(t, []byte(docPlain))
	se, _ := openErr(t, withKeys(t, inner, mustKeyring(t, sealKey(0x94)), "accounts"))
	msg := se.Error()
	wantNoBackupAdvice(t, "unsealed (real)", msg)
	wantContains(t, "unsealed (real)", msg, se.Location, se.Err.Error(), "not", "MigratePlaintext")
	if !strings.Contains(msg, "sealed") && !strings.Contains(msg, "encrypted") {
		t.Errorf("unsealed message does not say the document is not sealed/encrypted: %q", msg)
	}
}

// ---- #174: ErrSealTooOld's own text ----

func TestSealTooOldCauseSaysWithoutTheFloor(t *testing.T) {
	k := sealKey(0x95)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	se, _ := openErr(t, withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts"))
	if !strings.Contains(se.Err.Error(), "without the floor") {
		t.Errorf("cause text %q does not contain \"without the floor\"", se.Err.Error())
	}
	if !strings.Contains(errors.Unwrap(se).Error(), "without the floor") {
		t.Errorf("unwrapped cause %q does not contain \"without the floor\"", errors.Unwrap(se))
	}
}

func TestFlooredResealOfV1IsRefusedAndLeavesBytesAlone(t *testing.T) {
	k := sealKey(0x96)
	inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
	before := storedRaw(t, inner)
	resealed, err := withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts").Reseal(context.Background())
	if resealed {
		t.Error("Reseal under the floor returned true")
	}
	if !errors.Is(err, persist.ErrSealTooOld) {
		t.Errorf("Reseal = %v, want errors.Is ErrSealTooOld", err)
	}
	sameSnapshot(t, "floored Reseal of v1", before, storedRaw(t, inner))
}

// ---- #180: the safe step comes first, and the risky one carries its condition ----

// adviceOf is the part of the message after the cause, so the cause cannot
// satisfy an advice check.
func adviceOf(t *testing.T, se *persist.StartupError) string {
	t.Helper()
	msg, cause := se.Error(), se.Err.Error()
	i := strings.Index(msg, cause)
	if i < 0 {
		t.Fatalf("message %q does not contain its cause %q", msg, cause)
	}
	return msg[i+len(cause):]
}

func wantBefore(t *testing.T, where, text, first, second string) {
	t.Helper()
	text = strings.ToLower(text)
	i, j := strings.Index(text, strings.ToLower(first)), strings.Index(text, strings.ToLower(second))
	if i < 0 || j < 0 || i > j {
		t.Errorf("%s: %q (at %d) must come before %q (at %d) in %q", where, first, i, second, j, text)
	}
}

func TestStartupErrorSafeStepFirstRealPath(t *testing.T) {
	cases := []struct {
		name   string
		se     func(t *testing.T) *persist.StartupError
		has    []string
		order  [][2]string
		causeO [][2]string
	}{
		{"seal too old", func(t *testing.T) *persist.StartupError {
			k := sealKey(0x98)
			inner := memHolding(t, textForm(t, handSealV1(t, k, "accounts", []byte(docPlain))))
			se, _ := openErr(t, withKeys(t, inner, floored(t, mustKeyring(t, k), 2), "accounts"))
			return se
		}, []string{"who can write the storage"},
			[][2]string{{"restore the newer copy", "without the floor"}, {"yourself", "without the floor"}},
			[][2]string{{"restore the newer copy", "without the floor"}, {"yourself", "without the floor"}}},
		{"unsealed document", func(t *testing.T) *persist.StartupError {
			se, _ := openErr(t, withKeys(t, memHolding(t, []byte(docPlain)), mustKeyring(t, sealKey(0x99)), "accounts"))
			return se
		}, []string{"replaced", "who can write the storage"},
			[][2]string{{"restore a sealed backup", "MigratePlaintext"}, {"never been sealed", "MigratePlaintext"}}, nil},
		{"unknown key", func(t *testing.T) *persist.StartupError {
			a, b := sealKey(0x9a), sealKey(0x9b)
			inner := memHolding(t, textForm(t, handSealV2(t, a, "accounts", []byte(docPlain))))
			se, _ := openErr(t, withKeys(t, inner, mustKeyring(t, b), "accounts"))
			return se
		}, []string{"dropped", "who can write the storage"},
			[][2]string{{"yourself", "read-only"}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			se := c.se(t)
			advice := strings.ToLower(adviceOf(t, se))
			for _, h := range c.has {
				if !strings.Contains(advice, strings.ToLower(h)) {
					t.Errorf("advice lacks %q: %q", h, advice)
				}
			}
			for _, o := range c.order {
				wantBefore(t, "advice", advice, o[0], o[1])
			}
			for _, o := range c.causeO {
				wantBefore(t, "cause", se.Err.Error(), o[0], o[1])
			}
		})
	}
}
