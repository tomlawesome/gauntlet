package gate

import (
	"os"
	"testing"

	"github.com/tomlawesome/gauntlet/gauntlettest"
)

// TestMain runs gate's tests with cheap password hashes (gauntlettest):
// every fixture account hashes a password, and nothing here is about
// the Argon2id cost. The unknown-username dummy hash is cheap too.
func TestMain(m *testing.M) {
	gauntlettest.UseCheapPasswordHashes(m)
	os.Exit(m.Run())
}
