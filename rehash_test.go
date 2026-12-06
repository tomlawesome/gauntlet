package gauntlet

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tomlawesome/gauntlet/internal/hashcost"
	"github.com/tomlawesome/gauntlet/persist"
)

// Tests for upgrading a stored password hash to the current cost at the
// next successful sign-in (#153). A full-cost account is made first,
// then the cheap cost the test binary runs with is switched back on, so
// the stored hash differs from the current cost.

const rehashPassword = "password-placeholder-1"

// toggleSaveBackend is a Memory backend whose saves can be made to fail
// and then to work again.
type toggleSaveBackend struct {
	*persist.Memory
	fail atomic.Bool
}

func (b *toggleSaveBackend) Save(ctx context.Context, payload []byte, expect int64) (int64, error) {
	if b.fail.Load() {
		return 0, errTestBackendUnavailable
	}
	return b.Memory.Save(ctx, payload, expect)
}

// currentCostOf is the cost string a hash made right now would carry.
func currentCostOf() string {
	m, t, p := newHashCost()
	return fmt.Sprintf("m=%d,t=%d,p=%d", m, t, p)
}

// costOf is the m,t,p part of a hash string.
func costOf(hash string) string {
	parts := strings.Split(hash, "$")
	if len(parts) < 3 {
		return "malformed:" + hash
	}
	return parts[2]
}

// openFullCostAccount makes a store over b holding "alice" with a
// full-cost hash of rehashPassword, then switches the cheap cost back
// on for the rest of the test.
func openFullCostAccount(t *testing.T, b persist.Backend) (*Store, string) {
	t.Helper()
	useProductionHashCost(t)
	s, err := OpenStore(b, Options{})
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	u, err := s.Register("alice", rehashPassword, time.Now())
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	hashcost.Use(true)
	stored, _ := s.Get(u.ID)
	if got := costOf(stored.PasswordHash); got == currentCostOf() {
		t.Fatalf("fixture hash already at the current cost %s", got)
	}
	return s, u.ID
}

func storedHash(t *testing.T, s *Store, id string) string {
	t.Helper()
	u, ok := s.Get(id)
	if !ok {
		t.Fatalf("account %s missing", id)
	}
	return u.PasswordHash
}

func reopenedHash(t *testing.T, b persist.Backend, id string) string {
	t.Helper()
	s, err := OpenStore(b, Options{})
	if err != nil {
		t.Fatalf("re-opening the store: %v", err)
	}
	return storedHash(t, s, id)
}

func TestRehashUpgradesTheStoredHashAtSignIn(t *testing.T) {
	m := persist.NewMemory()
	s, id := openFullCostAccount(t, m)

	u, err := s.Authenticate("alice", rehashPassword, time.Now())
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got := costOf(storedHash(t, s, id)); got != currentCostOf() {
		t.Errorf("stored hash cost after sign-in = %s, want %s", got, currentCostOf())
	}
	if u.PasswordHash != "" && costOf(u.PasswordHash) != currentCostOf() {
		t.Errorf("returned user carries cost %s, want %s", costOf(u.PasswordHash), currentCostOf())
	}
	if _, err := s.Authenticate("alice", rehashPassword, time.Now()); err != nil {
		t.Errorf("the same password no longer signs in after the upgrade: %v", err)
	}
}

func TestRehashUpgradeIsDurable(t *testing.T) {
	m := persist.NewMemory()
	s, id := openFullCostAccount(t, m)
	if _, err := s.Authenticate("alice", rehashPassword, time.Now()); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got := costOf(reopenedHash(t, m, id)); got != currentCostOf() {
		t.Errorf("re-opened store holds cost %s, want %s", got, currentCostOf())
	}
	s2, err := OpenStore(m, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Authenticate("alice", rehashPassword, time.Now()); err != nil {
		t.Errorf("sign-in on the re-opened store: %v", err)
	}
}

func TestRehashWrongPasswordChangesNothing(t *testing.T) {
	m := persist.NewMemory()
	s, id := openFullCostAccount(t, m)
	before, _ := s.Get(id)

	if _, err := s.Authenticate("alice", "wrong-password-here", time.Now()); err != ErrInvalidCredentials {
		t.Fatalf("wrong password: err = %v, want ErrInvalidCredentials", err)
	}
	if got := storedHash(t, s, id); got != before.PasswordHash {
		t.Errorf("hash changed by a wrong password: %s -> %s", before.PasswordHash, got)
	}
	if got := reopenedHash(t, m, id); got != before.PasswordHash {
		t.Errorf("saved hash changed by a wrong password: %s -> %s", before.PasswordHash, got)
	}
}

func TestRehashLeavesAHashAlreadyAtTheCurrentCostUnchanged(t *testing.T) {
	m := persist.NewMemory()
	s, err := OpenStore(m, Options{})
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.Register("alice", rehashPassword, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before := storedHash(t, s, u.ID)
	if costOf(before) != currentCostOf() {
		t.Fatalf("fixture hash cost %s, want current %s", costOf(before), currentCostOf())
	}
	for i := 0; i < 2; i++ {
		if _, err := s.Authenticate("alice", rehashPassword, time.Now().Add(2*time.Hour*time.Duration(i+1))); err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if got := storedHash(t, s, u.ID); got != before {
			t.Errorf("sign-in %d changed a current-cost hash: %s -> %s", i+1, before, got)
		}
	}
	if got := reopenedHash(t, m, u.ID); got != before {
		t.Errorf("saved current-cost hash changed: %s -> %s", before, got)
	}
}

// An upgrade is not a password change: only the hash and last-login move.
func TestRehashUpgradeIsNotAPasswordChange(t *testing.T) {
	m := persist.NewMemory()
	s, id := openFullCostAccount(t, m)
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-48 * time.Hour)

	setTOTPForTest(t, s, id, testTOTPSecret, base, 42)
	if _, err := s.GenerateRecoveryCodes(id, base); err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if _, err := s.AddPasskey(id, testPasskey(1, "YubiKey")); err != nil {
		t.Fatalf("AddPasskey: %v", err)
	}
	err := s.mutate(func(st *storeState) error {
		u := st.byID[id]
		u.PasswordChangedAt = base
		u.SessionsEndedAt = base
		u.BreachCheckPending = true
		return nil
	})
	if err != nil {
		t.Fatalf("setting fixture fields: %v", err)
	}
	before, _ := s.Get(id)

	now := time.Now().UTC().Truncate(time.Millisecond)
	u, err := s.Authenticate("alice", rehashPassword, now)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if u.PasswordHash != "" && costOf(u.PasswordHash) != currentCostOf() {
		t.Errorf("returned user carries cost %s, want %s", costOf(u.PasswordHash), currentCostOf())
	}

	check := func(label string, s *Store) {
		t.Helper()
		after, _ := s.Get(id)
		if costOf(after.PasswordHash) != currentCostOf() {
			t.Errorf("%s: hash cost %s, want %s", label, costOf(after.PasswordHash), currentCostOf())
		}
		same := func(name string, a, b any) {
			if !reflect.DeepEqual(a, b) {
				t.Errorf("%s: %s changed: %v -> %v", label, name, a, b)
			}
		}
		same("PasswordChangedAt", before.PasswordChangedAt, after.PasswordChangedAt)
		same("SessionsEndedAt", before.SessionsEndedAt, after.SessionsEndedAt)
		same("BreachCheckPending", before.BreachCheckPending, after.BreachCheckPending)
		same("MustChangePassword", before.MustChangePassword, after.MustChangePassword)
		same("RecoveryCodes", before.RecoveryCodes, after.RecoveryCodes)
		same("TOTPSecret", before.TOTPSecret, after.TOTPSecret)
		same("TOTPConfirmedAt", before.TOTPConfirmedAt, after.TOTPConfirmedAt)
		same("TOTPLastCounter", before.TOTPLastCounter, after.TOTPLastCounter)
		same("Passkeys", before.Passkeys, after.Passkeys)
		same("ResetCodeHash", before.ResetCodeHash, after.ResetCodeHash)
		same("HasLocalPassword", before.HasLocalPassword, after.HasLocalPassword)
		same("Role", before.Role, after.Role)
		same("Username", before.Username, after.Username)
	}
	check("in memory", s)
	s2, err := OpenStore(m, Options{})
	if err != nil {
		t.Fatal(err)
	}
	check("re-opened", s2)
}

func TestRehashFailedSaveStillSignsInAndTriesAgain(t *testing.T) {
	b := &toggleSaveBackend{Memory: persist.NewMemory()}
	s, id := openFullCostAccount(t, b)
	before := storedHash(t, s, id)

	b.fail.Store(true)
	if _, err := s.Authenticate("alice", rehashPassword, time.Now()); err != nil {
		t.Fatalf("sign-in with a failing save = %v, want success", err)
	}
	if got := storedHash(t, s, id); got != before {
		t.Errorf("hash in memory changed although the save failed: %s -> %s", before, got)
	}
	if got := reopenedHash(t, b.Memory, id); got != before {
		t.Errorf("saved hash changed although the save failed: %s -> %s", before, got)
	}

	b.fail.Store(false)
	if _, err := s.Authenticate("alice", rehashPassword, time.Now()); err != nil {
		t.Fatalf("next sign-in: %v", err)
	}
	if got := costOf(storedHash(t, s, id)); got != currentCostOf() {
		t.Errorf("hash cost after the retry = %s, want %s", got, currentCostOf())
	}
	if got := costOf(reopenedHash(t, b.Memory, id)); got != currentCostOf() {
		t.Errorf("saved hash cost after the retry = %s, want %s", got, currentCostOf())
	}
}

func TestRehashSignInsAtTheSameMomentAllSucceed(t *testing.T) {
	const rounds, workers = 3, 4
	for round := 0; round < rounds; round++ {
		m := persist.NewMemory()
		s, id := openFullCostAccount(t, m)

		start := make(chan struct{})
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[i] = s.Authenticate("alice", rehashPassword, time.Now())
			}()
		}
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Errorf("round %d sign-in %d: %v, want success", round, i, err)
			}
		}
		if got := costOf(storedHash(t, s, id)); got != currentCostOf() {
			t.Errorf("round %d: hash cost %s, want %s", round, got, currentCostOf())
		}
		if got := costOf(reopenedHash(t, m, id)); got != currentCostOf() {
			t.Errorf("round %d: saved hash cost %s, want %s", round, got, currentCostOf())
		}
	}
}

// A real password change landing while the old password is being
// checked still refuses it, and the upgrade of the old hash must not
// bring the old password back.
func TestRehashPasswordChangedDuringTheCheckStaysChanged(t *testing.T) {
	m := persist.NewMemory()
	s, id := openFullCostAccount(t, m)

	changed := false
	testHookAuthenticateVerified = func() {
		if changed {
			return
		}
		changed = true
		if err := s.SetPassword("alice", "alice-new-password", time.Now()); err != nil {
			t.Errorf("SetPassword: %v", err)
		}
	}
	t.Cleanup(func() { testHookAuthenticateVerified = nil })

	if u, err := s.Authenticate("alice", rehashPassword, time.Now()); err != ErrInvalidCredentials {
		t.Fatalf("old password with the change mid-check = (%v, %v), want ErrInvalidCredentials", u, err)
	}
	if !changed {
		t.Fatal("the hook never ran")
	}
	testHookAuthenticateVerified = nil
	for label, src := range map[string]*Store{"in memory": s, "re-opened": mustOpen(t, m)} {
		if _, err := src.Authenticate("alice", rehashPassword, time.Now()); err != ErrInvalidCredentials {
			t.Errorf("%s: old password err = %v, want ErrInvalidCredentials", label, err)
		}
		if _, err := src.Authenticate("alice", "alice-new-password", time.Now()); err != nil {
			t.Errorf("%s: new password: %v", label, err)
		}
	}
	_ = id
}

func mustOpen(t *testing.T, b persist.Backend) *Store {
	t.Helper()
	s, err := OpenStore(b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A sign-in by reset code upgrades neither the reset-code hash (kept as
// the spent hash) nor the password hash.
func TestRehashResetCodeSignInUpgradesNothing(t *testing.T) {
	m := persist.NewMemory()
	useProductionHashCost(t)
	s := mustOpen(t, m)
	u, err := s.Register("alice", rehashPassword, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, code, err := s.IssueResetCode(u.ID, now)
	if err != nil {
		t.Fatalf("IssueResetCode: %v", err)
	}
	hashcost.Use(true)
	before, _ := s.Get(u.ID)
	if costOf(before.ResetCodeHash) == currentCostOf() || before.ResetCodeHash == "" {
		t.Fatalf("fixture reset-code hash %q is not at a different cost", before.ResetCodeHash)
	}

	if _, err := s.Authenticate("alice", code, now); err != nil {
		t.Fatalf("sign-in by reset code: %v", err)
	}
	check := func(label string, s *Store) {
		t.Helper()
		after, _ := s.Get(u.ID)
		if after.PasswordHash != before.PasswordHash {
			t.Errorf("%s: password hash changed: %s -> %s", label, before.PasswordHash, after.PasswordHash)
		}
		if after.ResetCodeSpentHash != before.ResetCodeHash {
			t.Errorf("%s: spent reset-code hash = %s, want the issued %s", label, after.ResetCodeSpentHash, before.ResetCodeHash)
		}
		if after.ResetCodeHash != "" && after.ResetCodeHash != before.ResetCodeHash {
			t.Errorf("%s: reset-code hash changed: %s -> %s", label, before.ResetCodeHash, after.ResetCodeHash)
		}
	}
	check("in memory", s)
	check("re-opened", mustOpen(t, m))
}

func TestRehashNeverUpgradesRecoveryCodeHashes(t *testing.T) {
	m := persist.NewMemory()
	s, id := openFullCostAccount(t, m)
	hashcost.Use(false) // recovery codes at the full cost as well
	if _, err := s.GenerateRecoveryCodes(id, time.Now()); err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	hashcost.Use(true)
	before, _ := s.Get(id)
	if len(before.RecoveryCodes) == 0 {
		t.Fatal("no recovery codes made")
	}

	if _, err := s.Authenticate("alice", rehashPassword, time.Now()); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	for label, src := range map[string]*Store{"in memory": s, "re-opened": mustOpen(t, m)} {
		after, _ := src.Get(id)
		if !reflect.DeepEqual(before.RecoveryCodes, after.RecoveryCodes) {
			t.Errorf("%s: recovery-code hashes changed by a sign-in", label)
		}
	}
}
