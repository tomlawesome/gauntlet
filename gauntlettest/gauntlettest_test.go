package gauntlettest_test

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/tomlawesome/gauntlet"
	"github.com/tomlawesome/gauntlet/gauntlettest"
	"github.com/tomlawesome/gauntlet/persist"
)

const pw = "cheap-hashes-password-placeholder"

func hashAt(password string, m, passes uint32, p uint8) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	key := argon2.IDKey([]byte(password), salt, passes, m, p, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", m, passes, p, enc.EncodeToString(salt), enc.EncodeToString(key))
}

func costOf(hash string) string {
	parts := strings.Split(hash, "$")
	if len(parts) < 3 {
		return "malformed:" + hash
	}
	return parts[2]
}

// What the process did before the switch.
var (
	beforeCheapRefused bool
	beforeMadeCost     string
)

func TestMain(m *testing.M) {
	beforeCheapRefused = !gauntlet.VerifyPassword(pw, hashAt(pw, 64, 1, 1))
	if h, err := gauntlet.HashPassword(pw); err == nil {
		beforeMadeCost = costOf(h)
	}
	gauntlettest.UseCheapPasswordHashes(m)
	os.Exit(m.Run())
}

func TestCheapHashesBeforeTheSwitchProductionRulesApplied(t *testing.T) {
	if !beforeCheapRefused {
		t.Error("before the switch, a cheap hash of the right password was accepted")
	}
	if beforeMadeCost != "m=65536,t=3,p=4" {
		t.Errorf("before the switch, HashPassword made cost %q, want m=65536,t=3,p=4", beforeMadeCost)
	}
}

func TestCheapHashesAfterTheSwitchHashPasswordIsCheap(t *testing.T) {
	h, err := gauntlet.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if got := costOf(h); got != "m=64,t=1,p=1" {
		t.Errorf("HashPassword cost = %s, want m=64,t=1,p=1", got)
	}
	if !gauntlet.VerifyPassword(pw, h) {
		t.Error("a hash HashPassword just made does not verify")
	}
}

func TestCheapHashesAfterTheSwitchVerifyAcceptsCheapAndFull(t *testing.T) {
	if !gauntlet.VerifyPassword(pw, hashAt(pw, 64, 1, 1)) {
		t.Error("a cheap hash of the right password is refused after the switch")
	}
	if !gauntlet.VerifyPassword(pw, hashAt(pw, 65536, 3, 4)) {
		t.Error("a full-cost hash of the right password is refused after the switch")
	}
}

func TestCheapHashesCallingTwiceIsHarmless(t *testing.T) {
	gauntlettest.UseCheapPasswordHashes(&testing.M{})
	h, err := gauntlet.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if got := costOf(h); got != "m=64,t=1,p=1" {
		t.Errorf("after a second call HashPassword cost = %s, want m=64,t=1,p=1", got)
	}
}

func TestCheapHashesNilMPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("UseCheapPasswordHashes(nil) did not panic")
		}
	}()
	gauntlettest.UseCheapPasswordHashes(nil)
}

func TestCheapHashesOutsideATestBinaryPanics(t *testing.T) {
	cmd := exec.Command("go", "run", "-mod=readonly", "./gauntlettest/testdata/notatest")
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Errorf("running the program outside a test binary exited 0; output:\n%s", out)
	}
	if strings.Contains(string(out), "SWITCHED") {
		t.Errorf("the program printed SWITCHED; output:\n%s", out)
	}
}

func TestCheapHashesUnknownUsernameStillFailsInvalidCredentials(t *testing.T) {
	s, err := gauntlet.OpenStore(persist.NewMemory(), gauntlet.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("alice", pw, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("nobody", pw, time.Now()); !errors.Is(err, gauntlet.ErrInvalidCredentials) {
		t.Errorf("Authenticate with an unknown username = %v, want ErrInvalidCredentials", err)
	}
}
