package gauntlet

// The password KDF table (#167, ADR-0021 decision 4): no exported API
// changes, so these test behaviour only, plus one internal test that
// registers a fake KDF through the test-only hook registerKDFForTest
// (export_test.go). Written from the specification.

import (
	"strings"
	"testing"
)

// A hash under a name the table does not hold is a non-match, never a
// panic -- including one shaped exactly like a valid argon2id hash.
func TestVerifyPasswordRefusesUnregisteredKDFNames(t *testing.T) {
	valid, err := HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("pw", valid) {
		t.Fatal("a fresh argon2id hash does not verify")
	}
	_, rest, ok := strings.Cut(valid, "$")
	if !ok {
		t.Fatalf("HashPassword gave %q, with no name before a $", valid)
	}
	for name, encoded := range map[string]string{
		"bcrypt":        "bcrypt$" + rest,
		"argon2i":       "argon2i$" + rest,
		"ARGON2ID":      "ARGON2ID$" + rest,
		"empty name":    "$" + rest,
		"only a dollar": "$",
		"name only":     "argon2id",
		"empty":         "",
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("VerifyPassword panicked on %q: %v", encoded, r)
				}
			}()
			if VerifyPassword("pw", encoded) {
				t.Errorf("VerifyPassword accepted %q", encoded)
			}
		})
	}
}

// A second, registered KDF verifies its own hashes and is always
// reported as needing an upgrade, because it is not the one
// HashPassword writes -- even when its own needsUpgrade says it is up
// to date. HashPassword keeps writing argon2id.
func TestRegisteredNonCurrentKDFVerifiesAndNeedsUpgrade(t *testing.T) {
	const fake = "fakekdf167$secret-is-open-sesame"
	restore := registerKDFForTest("fakekdf167",
		func(password, encoded string) bool {
			return encoded == fake && password == "open-sesame"
		},
		func(string) bool { return false },
	)
	restored := false
	defer func() {
		if !restored {
			restore()
		}
	}()

	if !VerifyPassword("open-sesame", fake) {
		t.Error("a hash under the registered fake KDF did not verify")
	}
	if VerifyPassword("wrong", fake) {
		t.Error("the fake KDF's hash verified a wrong password")
	}
	if !hashNeedsUpgrade(fake) {
		t.Error("hashNeedsUpgrade = false for a KDF that is not the current one, want true")
	}

	current, err := HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(current, "argon2id$") {
		t.Errorf("HashPassword wrote %q with the fake KDF registered, want argon2id", current)
	}
	if !VerifyPassword("pw", current) {
		t.Error("argon2id stopped verifying with a second KDF registered")
	}
	if hashNeedsUpgrade(current) {
		t.Error("a fresh argon2id hash needs an upgrade with a second KDF registered")
	}

	restore()
	restored = true
	if VerifyPassword("open-sesame", fake) {
		t.Error("the fake KDF's hash still verifies after its registration was restored")
	}
}
