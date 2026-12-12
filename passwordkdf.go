package gauntlet

import "strings"

// The password KDF table (#167, ADR-0021 decision 4). A stored hash
// names its KDF before the first "$"; VerifyPassword and
// hashNeedsUpgrade look the name up here and delegate. Each entry parses
// its own parameters and enforces its own floor and ceilings
// (ADR-0020). The table is fixed at compile time: there is no way to
// register a KDF from outside the package.

// currentPasswordKDF names the KDF HashPassword writes. A hash under any
// other registered KDF verifies and needs an upgrade, so #153's path
// moves it to this one at the next sign-in.
const currentPasswordKDF = "argon2id"

type passwordKDF struct {
	// verify reports whether password matches the whole encoded hash.
	verify func(password, encoded string) bool
	// needsUpgrade reports whether a hash under this KDF, when it is
	// the current one, should be rehashed (a cost change).
	needsUpgrade func(encoded string) bool
}

var passwordKDFs = map[string]passwordKDF{
	"argon2id": {verify: verifyArgon2id, needsUpgrade: argon2idNeedsUpgrade},
}

// passwordKDFFor returns the name and table entry for encoded's KDF;
// false for a hash with no "$" or a name the table does not hold.
func passwordKDFFor(encoded string) (string, passwordKDF, bool) {
	name, _, ok := strings.Cut(encoded, "$")
	if !ok {
		return "", passwordKDF{}, false
	}
	kdf, ok := passwordKDFs[name]
	return name, kdf, ok
}
