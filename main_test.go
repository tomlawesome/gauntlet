package gauntlet

import (
	"os"
	"testing"

	"github.com/tomlawesome/gauntlet/gauntlettest"
	"github.com/tomlawesome/gauntlet/internal/hashcost"
)

// TestMain runs this package's tests with cheap password hashes
// (gauntlettest), as an application's tests would: the production cost
// is ~150 real Argon2id hashes across the suite for nothing the tests
// check. The switch remakes the dummy hash at the cheap cost itself. A
// test that is about the cost itself calls useProductionHashCost.
func TestMain(m *testing.M) {
	gauntlettest.UseCheapPasswordHashes(m)
	os.Exit(m.Run())
}

// useProductionHashCost makes the rest of t hash at the production
// cost, and verify against the production floor, for a test about the
// cost itself.
func useProductionHashCost(t *testing.T) {
	t.Helper()
	was := hashcost.Use(false)
	t.Cleanup(func() { hashcost.Use(was) })
}
