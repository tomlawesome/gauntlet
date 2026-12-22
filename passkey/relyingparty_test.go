// Ported from mikroview's internal/api/webauthn_test.go
// (TestNewRelyingParty), with DisplayName in place of the literal
// "MikroView" and two cases mikroview has no equivalent for: the empty
// DisplayName refusal and the explicit policy.
package passkey

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/tomlawesome/gauntlet"
)

const testDisplayName = "Passkey Test Suite"

func TestNewRelyingParty(t *testing.T) {
	cases := []struct {
		name       string
		publicURL  string
		wantStatus gauntlet.PasskeyStatus
		wantRPID   string
		wantOrigin string
	}{
		{name: "unset", publicURL: "", wantStatus: gauntlet.PasskeyStatusUnset},
		{name: "unparsable is ignored same as unset", publicURL: "://not a url", wantStatus: gauntlet.PasskeyStatusUnset},
		{name: "relative URL has no host, ignored", publicURL: "/just/a/path", wantStatus: gauntlet.PasskeyStatusUnset},
		{name: "IP literal host", publicURL: "https://192.0.2.10:8443", wantStatus: gauntlet.PasskeyStatusIP},
		{name: "IPv6 literal host", publicURL: "https://[2001:db8::1]", wantStatus: gauntlet.PasskeyStatusIP},
		{name: "http on a real host is insecure", publicURL: "http://app.example", wantStatus: gauntlet.PasskeyStatusInsecure},
		{name: "non-http(s) scheme is insecure", publicURL: "ftp://app.example", wantStatus: gauntlet.PasskeyStatusInsecure},
		{
			name: "http on localhost is allowed", publicURL: "http://localhost:5173",
			wantStatus: gauntlet.PasskeyStatusReady, wantRPID: "localhost", wantOrigin: "http://localhost:5173",
		},
		{
			name: "https ready, plain", publicURL: "https://app.home.lan:8443",
			wantStatus: gauntlet.PasskeyStatusReady, wantRPID: "app.home.lan", wantOrigin: "https://app.home.lan:8443",
		},
		{
			name: "path, query and fragment are stripped but still usable", publicURL: "https://app.home.lan:8443/setup?x=1#y",
			wantStatus: gauntlet.PasskeyStatusReady, wantRPID: "app.home.lan", wantOrigin: "https://app.home.lan:8443",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rp, err := New(Config{PublicURL: tc.publicURL, DisplayName: testDisplayName})
			if err != nil {
				t.Fatalf("New(%q): unexpected error: %v", tc.publicURL, err)
			}
			if rp.Status() != tc.wantStatus {
				t.Fatalf("Status = %q, want %q", rp.Status(), tc.wantStatus)
			}
			if tc.wantStatus != gauntlet.PasskeyStatusReady {
				if rp.wa != nil || rp.RPID() != "" || rp.Origin() != "" {
					t.Fatalf("status %q: want no library instance and empty RPID/Origin, got wa=%v rpID=%q origin=%q", rp.Status(), rp.wa != nil, rp.RPID(), rp.Origin())
				}
				return
			}
			if rp.wa == nil {
				t.Fatal("library instance is nil despite Status being ready")
			}
			if rp.RPID() != tc.wantRPID {
				t.Fatalf("RPID = %q, want %q", rp.RPID(), tc.wantRPID)
			}
			if rp.Origin() != tc.wantOrigin {
				t.Fatalf("Origin = %q, want %q", rp.Origin(), tc.wantOrigin)
			}
			if got := rp.wa.Config.RPID; got != tc.wantRPID {
				t.Fatalf("webauthn.Config.RPID = %q, want %q", got, tc.wantRPID)
			}
			if got := rp.wa.Config.RPOrigins; len(got) != 1 || got[0] != tc.wantOrigin {
				t.Fatalf("webauthn.Config.RPOrigins = %v, want [%q]", got, tc.wantOrigin)
			}
			if got := rp.wa.Config.RPDisplayName; got != testDisplayName {
				t.Fatalf("webauthn.Config.RPDisplayName = %q, want %q", got, testDisplayName)
			}
		})
	}
}

// TestNewRefusesAnEmptyDisplayName: the one setting New fails closed on,
// as gate.New does for an empty Config.ProductName -- an empty name would
// reach the browser's passkey prompt.
func TestNewRefusesAnEmptyDisplayName(t *testing.T) {
	for _, url := range []string{"", "https://app.example"} {
		if rp, err := New(Config{PublicURL: url}); err == nil {
			t.Errorf("New with no DisplayName (PublicURL %q) = %+v, want an error", url, rp)
		}
	}
}

// TestNewWritesThePolicyOut pins ADR-0004 decision 5: user verification
// asked for but not required, attestation "none", no metadata service,
// resident-key preference left unset.
func TestNewWritesThePolicyOut(t *testing.T) {
	rp, err := New(Config{PublicURL: "https://app.example", DisplayName: testDisplayName})
	if err != nil {
		t.Fatal(err)
	}
	cfg := rp.wa.Config
	if got := cfg.AuthenticatorSelection.UserVerification; got != protocol.VerificationPreferred {
		t.Errorf("UserVerification = %q, want %q", got, protocol.VerificationPreferred)
	}
	if got := cfg.AttestationPreference; got != protocol.PreferNoAttestation {
		t.Errorf("AttestationPreference = %q, want %q", got, protocol.PreferNoAttestation)
	}
	if cfg.MDS != nil {
		t.Error("a metadata service is configured, want none")
	}
	if cfg.AuthenticatorSelection.ResidentKey != "" || cfg.AuthenticatorSelection.RequireResidentKey != nil {
		t.Errorf("resident-key preference = %q/%v, want unset", cfg.AuthenticatorSelection.ResidentKey, cfg.AuthenticatorSelection.RequireResidentKey)
	}
}

// TestNewNormalisesOriginAndRPID (#179): the origin and RP ID are what a
// browser sends -- host in lower case, a default port dropped, any other
// port kept, path dropped; the RP ID is the lower-case hostname alone.
func TestNewNormalisesOriginAndRPID(t *testing.T) {
	cases := []struct {
		name, publicURL, wantOrigin, wantRPID string
	}{
		{"upper-case host", "https://Notes.Example.com", "https://notes.example.com", "notes.example.com"},
		{"explicit default https port dropped", "https://notes.example.com:443", "https://notes.example.com", "notes.example.com"},
		{"other port kept in origin only", "https://notes.example.com:8443", "https://notes.example.com:8443", "notes.example.com"},
		{"leading-zero default port dropped", "https://notes.example.com:0443", "https://notes.example.com", "notes.example.com"},
		{"leading-zero other port written plainly", "https://notes.example.com:08443", "https://notes.example.com:8443", "notes.example.com"},
		{"path dropped", "https://notes.example.com/app/setup", "https://notes.example.com", "notes.example.com"},
		{"upper-case host, default port and path together", "https://Notes.Example.com:443/x", "https://notes.example.com", "notes.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rp, err := New(Config{PublicURL: tc.publicURL, DisplayName: testDisplayName})
			if err != nil {
				t.Fatalf("New(%q): unexpected error: %v", tc.publicURL, err)
			}
			if rp.Status() != gauntlet.PasskeyStatusReady {
				t.Fatalf("Status = %q, want ready", rp.Status())
			}
			if got := rp.Origin(); got != tc.wantOrigin {
				t.Errorf("Origin = %q, want %q", got, tc.wantOrigin)
			}
			if got := rp.RPID(); got != tc.wantRPID {
				t.Errorf("RPID = %q, want %q", got, tc.wantRPID)
			}
			if got := rp.wa.Config.RPOrigins; len(got) != 1 || got[0] != tc.wantOrigin {
				t.Errorf("webauthn.Config.RPOrigins = %v, want [%q]", got, tc.wantOrigin)
			}
			if got := rp.wa.Config.RPID; got != tc.wantRPID {
				t.Errorf("webauthn.Config.RPID = %q, want %q", got, tc.wantRPID)
			}
		})
	}
}

// TestNewReportsAHostTheLibraryRefusesAsAStatus (#179): a host name the
// WebAuthn library will not take as an RP ID (one word, a trailing dot,
// non-ASCII) is a not-ready status with a reason, never an error, so the
// application still starts.
func TestNewReportsAHostTheLibraryRefusesAsAStatus(t *testing.T) {
	for _, publicURL := range []string{
		"https://nas",
		"https://notes.example.com.",
		"https://bücher.example",
	} {
		t.Run(publicURL, func(t *testing.T) {
			rp, err := New(Config{PublicURL: publicURL, DisplayName: testDisplayName})
			if err != nil {
				t.Fatalf("New(%q): unexpected error: %v", publicURL, err)
			}
			if rp.Status() != gauntlet.PasskeyStatusHostRefused {
				t.Fatalf("Status = %q, want %q", rp.Status(), gauntlet.PasskeyStatusHostRefused)
			}
			if rp.StatusReason() == "" {
				t.Error("StatusReason is empty, want the reason the host was refused")
			}
			if rp.wa != nil || rp.RPID() != "" || rp.Origin() != "" {
				t.Errorf("want no library instance and empty RPID/Origin, got wa=%v rpID=%q origin=%q", rp.wa != nil, rp.RPID(), rp.Origin())
			}
			u := testUser()
			if _, _, err := rp.BeginRegistration(u); !errors.Is(err, ErrNotReady) {
				t.Errorf("BeginRegistration: %v, want ErrNotReady", err)
			}
			if _, err := rp.FinishRegistration(u, "", nil); !errors.Is(err, ErrNotReady) {
				t.Errorf("FinishRegistration: %v, want ErrNotReady", err)
			}
			if _, _, err := rp.BeginLogin(u); !errors.Is(err, ErrNotReady) {
				t.Errorf("BeginLogin: %v, want ErrNotReady", err)
			}
			if _, err := rp.FinishLogin(u, "", nil); !errors.Is(err, ErrNotReady) {
				t.Errorf("FinishLogin: %v, want ErrNotReady", err)
			}
			if _, _, err := rp.BeginSignIn(); !errors.Is(err, ErrNotReady) {
				t.Errorf("BeginSignIn: %v, want ErrNotReady", err)
			}
		})
	}
}

// Each status that turns passkeys off gives its own cause as the reason,
// so a log line never sends an operator to the wrong setting (#179).
func TestStatusReasonNamesTheCause(t *testing.T) {
	cases := []struct {
		name       string
		publicURL  string
		wantStatus gauntlet.PasskeyStatus
		want       string // a phrase only this cause's reason holds
	}{
		{"unset", "", gauntlet.PasskeyStatusUnset, "no public URL is set"},
		{"not absolute", "/just/a/path", gauntlet.PasskeyStatusUnset, "not an absolute URL"},
		{"IP address", "https://192.0.2.10", gauntlet.PasskeyStatusIP, "IP address"},
		{"not https", "http://notes.example.com", gauntlet.PasskeyStatusInsecure, "not https"},
		{"host refused", "https://nas", gauntlet.PasskeyStatusHostRefused, `"nas" cannot be a relying-party ID`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rp, err := New(Config{PublicURL: tc.publicURL, DisplayName: testDisplayName})
			if err != nil {
				t.Fatalf("New(%q): unexpected error: %v", tc.publicURL, err)
			}
			if rp.Status() != tc.wantStatus {
				t.Fatalf("Status = %q, want %q", rp.Status(), tc.wantStatus)
			}
			if got := rp.StatusReason(); !strings.Contains(got, tc.want) {
				t.Errorf("StatusReason = %q, want it to say %q", got, tc.want)
			}
		})
	}

	rp, err := New(Config{PublicURL: "https://notes.example.com", DisplayName: testDisplayName})
	if err != nil {
		t.Fatalf("New: unexpected error: %v", err)
	}
	if got := rp.StatusReason(); got != "" {
		t.Errorf("StatusReason of a ready relying party = %q, want empty", got)
	}
}
