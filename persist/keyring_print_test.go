package persist_test

// A Keyring never prints its keys (#181, after #175). fmt calls no method
// on a value held in an unexported struct field, so a *Keyring there must
// not lead to the key bytes either. Written from the specification alone;
// it uses only the public API and names no internal field.
//
// The first test for each holder shape (direct, exported field) passes
// before and after the fix; the unexported-field tests fail until the fix.
// A failure names the verb and the form of the leak, never the bytes.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/tomlawesome/gauntlet/persist"
)

// printVerbs are every verb the specification names.
var printVerbs = []string{
	"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t", "%p", "%T",
	"%o", "%b", "%c", "%U", "%e", "%f", "%g",
}

// leakRun is how many consecutive key bytes make a leak.
const leakRun = 8

// fakeKey is a clearly fake key: a counting pattern, different for each
// seed. It avoids bracket and brace bytes, which fmt uses around a slice.
func fakeKey(seed byte) []byte {
	k := make([]byte, persist.MinKeyBytes)
	for i := range k {
		b := seed + byte(i)*3
		switch b {
		case '[', ']', '{', '}', 0:
			b++
		}
		k[i] = b
	}
	return k
}

// leakForms returns the ways a run of key bytes could appear in text,
// keyed by a name that is safe to print.
func leakForms(run []byte) map[string]string {
	join := func(sep string, f func(byte) string) string {
		parts := make([]string, len(run))
		for i, b := range run {
			parts[i] = f(b)
		}
		return strings.Join(parts, sep)
	}
	forms := map[string]string{
		"raw":        string(run),
		"quoted":     strconv.Quote(string(run)),
		"hex-lower":  hex.EncodeToString(run),
		"hex-upper":  strings.ToUpper(hex.EncodeToString(run)),
		"hex-spaced": fmt.Sprintf("% x", run),
	}
	for _, sep := range []string{" ", ", ", ","} {
		forms["decimal list sep="+sep] = join(sep, func(b byte) string { return strconv.Itoa(int(b)) })
		forms["go list sep="+sep] = join(sep, func(b byte) string { return fmt.Sprintf("0x%x", b) })
		forms["octal list sep="+sep] = join(sep, func(b byte) string { return strconv.FormatInt(int64(b), 8) })
		forms["binary list sep="+sep] = join(sep, func(b byte) string { return strconv.FormatInt(int64(b), 2) })
	}
	return forms
}

// verbForms is what fmt itself writes for a run of bytes under verb, with
// the surrounding slice brackets taken off, so a leak through any verb is
// found whatever the verb does to a byte.
func verbForm(verb string, run []byte) string {
	if verb == "%p" || verb == "%T" {
		return ""
	}
	s := fmt.Sprintf(verb, run)
	if i := strings.IndexAny(s, "[{"); i >= 0 && (strings.HasPrefix(s, "[") || strings.HasPrefix(s, "[]byte{")) {
		s = s[i+1:]
		if j := strings.LastIndexAny(s, "]}"); j >= 0 {
			s = s[:j]
		}
	}
	return s
}

// findLeak reports the first leak of key in out, as a printable name.
func findLeak(verb, out string, key []byte) string {
	for i := 0; i+leakRun <= len(key); i++ {
		run := key[i : i+leakRun]
		for name, form := range leakForms(run) {
			if strings.Contains(out, form) {
				return name
			}
		}
		if form := verbForm(verb, run); form != "" && len(form) >= leakRun && strings.Contains(out, form) {
			return "fmt's own " + verb + " of the bytes"
		}
	}
	return ""
}

// checkNoLeak prints v under every verb and fails for each verb that
// shows any of keys. It never prints the output.
func checkNoLeak(t *testing.T, v any, keys ...[]byte) {
	t.Helper()
	for _, verb := range printVerbs {
		out := fmt.Sprintf(verb, v)
		if strings.Contains(out, "PANIC") {
			t.Errorf("verb %s: printing panicked", verb)
		}
		for n, key := range keys {
			if name := findLeak(verb, out, key); name != "" {
				t.Errorf("verb %s: key %d (0=current, 1=read-only) leaks as %s", verb, n, name)
			}
		}
	}
}

// ringVariants makes a keyring in every exported way, with a current and
// a read-only key, including each way of setting a seal-version floor.
func ringVariants(t *testing.T) (cur, ro []byte, rings map[string]*persist.Keyring) {
	t.Helper()
	cur, ro = fakeKey(1), fakeKey(2)
	base, err := persist.NewKeyring(cur, ro)
	if err != nil {
		t.Fatal(err)
	}
	only, err := persist.NewKeyring(cur)
	if err != nil {
		t.Fatal(err)
	}
	rings = map[string]*persist.Keyring{"NewKeyring": base, "NewKeyring current only": only}
	for name, k := range map[string]*persist.Keyring{"floor 1": base, "floor 2": base} {
		min := 1
		if name == "floor 2" {
			min = 2
		}
		f, err := k.RequireSealVersion(min)
		if err != nil {
			t.Fatalf("RequireSealVersion(%d): %v", min, err)
		}
		rings["RequireSealVersion "+name] = f
	}
	again, err := rings["RequireSealVersion floor 2"].RequireSealVersion(1)
	if err != nil {
		t.Fatal(err)
	}
	rings["RequireSealVersion called twice"] = again
	return cur, ro, rings
}

type exportedHolder struct{ Ring *persist.Keyring }
type unexportedHolder struct{ ring *persist.Keyring }
type unexportedSliceHolder struct{ rings []*persist.Keyring }
type unexportedMapHolder struct{ rings map[string]*persist.Keyring }
type nestedHolder struct {
	Name string
	in   unexportedHolder
}

func TestKeyringPrintsNoKeyDirectly(t *testing.T) { // passes before and after
	cur, ro, rings := ringVariants(t)
	for name, k := range rings {
		t.Run(name, func(t *testing.T) { checkNoLeak(t, k, cur, ro) })
	}
}

func TestKeyringPrintsNoKeyInExportedField(t *testing.T) { // passes before and after
	cur, ro, rings := ringVariants(t)
	for name, k := range rings {
		t.Run(name, func(t *testing.T) {
			checkNoLeak(t, exportedHolder{k}, cur, ro)
			checkNoLeak(t, &exportedHolder{k}, cur, ro)
		})
	}
}

func TestKeyringPrintsNoKeyInUnexportedField(t *testing.T) { // fails before the fix
	cur, ro, rings := ringVariants(t)
	for name, k := range rings {
		t.Run(name, func(t *testing.T) {
			t.Run("struct by value", func(t *testing.T) { checkNoLeak(t, unexportedHolder{k}, cur, ro) })
			t.Run("struct by pointer", func(t *testing.T) { checkNoLeak(t, &unexportedHolder{k}, cur, ro) })
			t.Run("nested", func(t *testing.T) { checkNoLeak(t, nestedHolder{"app", unexportedHolder{k}}, cur, ro) })
			t.Run("keyring by value", func(t *testing.T) { checkNoLeak(t, struct{ ring persist.Keyring }{*k}, cur, ro) })
		})
	}
}

func TestKeyringPrintsNoKeyInUnexportedSliceAndMap(t *testing.T) { // fails before the fix
	cur, ro, rings := ringVariants(t)
	for name, k := range rings {
		t.Run(name, func(t *testing.T) {
			t.Run("slice by value", func(t *testing.T) { checkNoLeak(t, unexportedSliceHolder{[]*persist.Keyring{k}}, cur, ro) })
			t.Run("slice by pointer", func(t *testing.T) { checkNoLeak(t, &unexportedSliceHolder{[]*persist.Keyring{k}}, cur, ro) })
			t.Run("map by value", func(t *testing.T) { checkNoLeak(t, unexportedMapHolder{map[string]*persist.Keyring{"k": k}}, cur, ro) })
			t.Run("map by pointer", func(t *testing.T) { checkNoLeak(t, &unexportedMapHolder{map[string]*persist.Keyring{"k": k}}, cur, ro) })
		})
	}
}

// The detector must see a leak when there is one, or the tests above
// prove nothing. This passes before and after.
func TestKeyringLeakDetectorFindsPlantedKeys(t *testing.T) {
	key := fakeKey(9)
	for _, verb := range printVerbs {
		for _, planted := range []any{key, struct{ k []byte }{key}, &struct{ k []byte }{key}} {
			if verb == "%p" || verb == "%T" {
				continue
			}
			out := fmt.Sprintf(verb, planted)
			if verb == "%t" || verb == "%e" || verb == "%f" || verb == "%g" || verb == "%c" || verb == "%U" {
				// Bad or odd verbs for bytes: only fmt's own form must match.
				if findLeak(verb, out, key) == "" {
					t.Errorf("verb %s: planted key not detected", verb)
				}
				continue
			}
			if findLeak(verb, out, key) == "" {
				t.Errorf("verb %s: planted key not detected", verb)
			}
		}
	}
	if findLeak("%v", "Keyring(2 keys)", key) != "" {
		t.Error("detector flags the redacted form")
	}
	if bytes.Contains([]byte("Keyring(2 keys)"), key[:leakRun]) {
		t.Error("fake key collides with the redacted form")
	}
}

func TestKeyringNilAndZeroPrintAndRefuse(t *testing.T) { // passes before and after
	var nilRing *persist.Keyring
	var zero persist.Keyring
	subjects := map[string]any{
		"nil pointer":             nilRing,
		"zero value":              zero,
		"pointer to zero":         &zero,
		"nil in exported field":   exportedHolder{nilRing},
		"nil in unexported field": unexportedHolder{nilRing},
		"zero in unexported":      unexportedHolder{&zero},
		"nil in slice":            unexportedSliceHolder{[]*persist.Keyring{nilRing}},
		"nil in map":              unexportedMapHolder{map[string]*persist.Keyring{"k": nilRing}},
	}
	for name, v := range subjects {
		t.Run("print "+name, func(t *testing.T) {
			for _, verb := range printVerbs {
				if out := fmt.Sprintf(verb, v); strings.Contains(out, "PANIC") {
					t.Errorf("verb %s: printing panicked", verb)
				}
			}
		})
	}
	for name, k := range map[string]*persist.Keyring{"nil": nilRing, "zero": &zero} {
		t.Run("use "+name, func(t *testing.T) {
			if _, err := persist.EncryptWithKeys(persist.NewMemory(), k, persist.EncryptOptions{Label: "label"}); err == nil {
				t.Error("EncryptWithKeys returned no error")
			}
			if _, err := k.RequireSealVersion(1); err == nil {
				t.Error("RequireSealVersion returned no error")
			}
		})
	}
}
