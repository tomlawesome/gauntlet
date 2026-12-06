package gauntlet

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/tomlawesome/gauntlet/internal/hashcost"
)

// Tests for the floor on stored password hashes: with the production
// cost on, a hash weaker than the production cost is refused whatever the
// password; with the cheap cost on, the floor drops to the cheap cost.

const floorPassword = "floor-password-placeholder"

// hashAt builds a hash of password at the given cost, in the stored format.
func hashAt(t *testing.T, password string, m, passes uint32, p uint8) string {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	key := argon2.IDKey([]byte(password), salt, passes, m, p, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", m, passes, p, enc.EncodeToString(salt), enc.EncodeToString(key))
}

func TestHashFloorRefusesWeakHashesAtProductionCost(t *testing.T) {
	useProductionHashCost(t)
	cases := []struct {
		m, passes uint32
		p         uint8
		accepted  bool
	}{
		{64, 1, 1, false},
		{19456, 2, 1, false},
		{65536, 2, 4, false},
		{32768, 3, 4, false},
		{65535, 3, 4, false},
		{65536, 3, 4, true},
		{65536, 3, 1, true},
		{65536, 4, 4, true},
	}
	for _, c := range cases {
		name := fmt.Sprintf("m=%d,t=%d,p=%d", c.m, c.passes, c.p)
		t.Run(name, func(t *testing.T) {
			h := hashAt(t, floorPassword, c.m, c.passes, c.p)
			if got := VerifyPassword(floorPassword, h); got != c.accepted {
				t.Errorf("VerifyPassword(right password, %s) = %v, want %v", name, got, c.accepted)
			}
		})
	}
}

func TestHashFloorDropsToCheapCostWhenCheapIsOn(t *testing.T) {
	cheap := hashAt(t, floorPassword, 64, 1, 1)
	if !VerifyPassword(floorPassword, cheap) {
		t.Error("a cheap-cost hash of the right password is refused with the cheap cost on")
	}
	if VerifyPassword("some-other-password", cheap) {
		t.Error("a cheap-cost hash accepted the wrong password")
	}
	full := hashAt(t, floorPassword, 65536, 3, 4)
	if !VerifyPassword(floorPassword, full) {
		t.Error("a full-cost hash is refused with the cheap cost on")
	}
}

func TestHashFloorRefusesSignInOnABelowFloorPassword(t *testing.T) {
	s := openTestStore(t)
	u, err := s.Register("alice", floorPassword, time.Now()) // cheap hash
	if err != nil {
		t.Fatal(err)
	}
	before := storedHash(t, s, u.ID)

	was := hashcost.Use(false)
	_, err = s.Authenticate("alice", floorPassword, time.Now())
	hashcost.Use(was)
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("Authenticate with the right password on a below-floor hash = %v, want ErrInvalidCredentials", err)
	}
	if after := storedHash(t, s, u.ID); after != before {
		t.Errorf("the stored hash changed from %s to %s; a refused sign-in must not upgrade it", costOf(before), costOf(after))
	}

	if _, err := s.Authenticate("alice", floorPassword, time.Now()); err != nil {
		t.Errorf("with the cheap cost back on, the same password no longer signs in: %v", err)
	}
}

func TestHashFloorRefusesBelowFloorRecoveryCode(t *testing.T) {
	s, id := newRecoveryTestStore(t)
	codes, err := s.GenerateRecoveryCodes(id, time.Now()) // cheap hashes
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}

	was := hashcost.Use(false)
	ok, err := s.BurnRecoveryCode(id, codes[0], time.Now())
	hashcost.Use(was)
	if err != nil || ok {
		t.Errorf("BurnRecoveryCode on a below-floor code = (%v, %v), want (false, nil)", ok, err)
	}

	ok, err = s.BurnRecoveryCode(id, codes[0], time.Now())
	if err != nil || !ok {
		t.Errorf("with the cheap cost back on, the code = (%v, %v), want (true, nil): it was spent or damaged by the refusal", ok, err)
	}
}

func TestHashFloorRefusesBelowFloorResetCode(t *testing.T) {
	s, id := newResetTestStore(t)
	_, code, err := s.IssueResetCode(id, time.Now()) // cheap hash
	if err != nil {
		t.Fatalf("IssueResetCode: %v", err)
	}

	was := hashcost.Use(false)
	_, err = s.Authenticate("bilbo", code, time.Now())
	hashcost.Use(was)
	if err == nil {
		t.Error("a below-floor reset code signed in")
	}

	if _, err := s.Authenticate("bilbo", code, time.Now()); err != nil {
		t.Errorf("with the cheap cost back on, the reset code does not sign in: %v", err)
	}
}

func TestHashFloorFullCostAccountSignsInAtProductionCost(t *testing.T) {
	useProductionHashCost(t)
	s := openTestStore(t)
	if _, err := s.Register("alice", floorPassword, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("alice", floorPassword, time.Now()); err != nil {
		t.Errorf("a full-cost account does not sign in at the production cost: %v", err)
	}
}
