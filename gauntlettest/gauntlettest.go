// Package gauntlettest is test support for applications that use
// gauntlet, in the manner of net/http/httptest.
//
// It does not import gauntlet itself: gauntlet's own tests call it, and
// the import would be a cycle.
package gauntlettest

import (
	"testing"

	"github.com/tomlawesome/gauntlet/internal/hashcost"
)

// UseCheapPasswordHashes makes every password hash the rest of this test
// process creates cheap (64 KiB, one pass) instead of the production
// 64 MiB and three passes, and lowers VerifyPassword's floor on stored
// hashes to match. Call it from TestMain before m.Run:
//
//	func TestMain(m *testing.M) {
//		gauntlettest.UseCheapPasswordHashes(m)
//		os.Exit(m.Run())
//	}
//
// It takes *testing.M because the setting is process-wide and one-way:
// there is no way back to the production cost, so it belongs to the
// test binary, not to one test. Calling it again is harmless. It panics
// on a nil m, and outside a test binary.
func UseCheapPasswordHashes(m *testing.M) {
	if m == nil {
		panic("gauntlettest: UseCheapPasswordHashes needs the *testing.M from TestMain")
	}
	hashcost.Use(true)
}
