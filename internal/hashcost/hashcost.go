// Package hashcost lets tests make password hashes cheaply. A
// production Argon2id hash costs 64 MiB and three passes by design
// (gauntlet's password.go), which is most of a test suite's time once
// every fixture account hashes a password.
//
// HashPassword reads it for new hashes, and VerifyPassword for its floor
// on stored hashes: while the cheap cost is on, the floor drops to the
// cheap cost so the hashes a test made verify. A hash records its own
// cost, so one made at the production cost verifies at that cost
// whatever this says. Applications reach it only through the public
// gauntlettest package; Use refuses to switch to the cheap cost outside
// a test binary, so no production build can end up with it.
package hashcost

import (
	"sync"
	"sync/atomic"
	"testing"
)

// The cheap cost: the least Argon2id accepts with one thread, near
// enough. VerifyPassword's floor drops to it while the cheap cost is on;
// with the cheap cost off, a hash made at it is refused.
const (
	Memory  uint32 = 64 // KiB
	Time    uint32 = 1
	Threads uint8  = 1
)

var (
	cheap atomic.Bool

	// mu orders switches and the hook, so the hook's work for one
	// switch finishes before the next switch starts.
	mu       sync.Mutex
	onChange func()
)

// OnChange registers f to run whenever Use actually changes the setting,
// replacing any earlier registration. gauntlet uses it to remake its
// dummy hash at the new cost; it cannot be done from the caller of Use,
// because gauntlettest must not import gauntlet (gauntlet's own tests
// call gauntlettest).
func OnChange(f func()) {
	mu.Lock()
	defer mu.Unlock()
	onChange = f
}

// Use switches new password hashes in this process to the cheap cost
// (on) or back to the production cost (off), and reports the setting it
// replaced so a test can put it back. Switching on panics outside a
// test binary.
func Use(on bool) (was bool) {
	if on && !testing.Testing() {
		panic("hashcost: the cheap password-hash cost is for tests only")
	}
	mu.Lock()
	defer mu.Unlock()
	was = cheap.Swap(on)
	if was != on && onChange != nil {
		onChange()
	}
	return was
}

// Cheap reports whether new password hashes use the cheap cost. False
// unless a test switched it on.
func Cheap() bool { return cheap.Load() }
