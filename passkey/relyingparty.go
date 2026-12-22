package passkey

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/tomlawesome/gauntlet"
)

// Config is what an application supplies to build its relying party.
type Config struct {
	// PublicURL is the address people reach the application on, from
	// the application's own setting (for example
	// "https://mikroview.home.lan:8443"). Its hostname becomes the
	// relying-party ID and scheme://host[:port] the one accepted origin,
	// both as a browser sends them: the host in lower case, a default
	// port (443 for https, 80 for http) dropped, any other port kept in
	// the origin only; a path, query or fragment is dropped. Never
	// derived from a request's Host header. Empty, not absolute, an
	// IP-address host, a non-secure scheme or a host name the WebAuthn
	// library refuses is not an error: New succeeds and Status says why
	// passkeys are off.
	PublicURL string
	// DisplayName is the product name the browser shows when a passkey
	// is created. Required.
	DisplayName string
}

// RelyingParty is the application's WebAuthn relying party, built once
// at startup by New. It implements gauntlet.PasskeyCeremony and
// gauntlet.PasskeySignIn (ADR-0012); its fields are deliberately
// unexported (ADR-0004 decision 2).
type RelyingParty struct {
	status gauntlet.PasskeyStatus
	// reason is the WebAuthn library's own words when status is
	// host-refused; "" otherwise.
	reason string
	rpID   string
	origin string
	// wa is nil unless status is ready.
	wa *webauthn.WebAuthn
}

var (
	_ gauntlet.PasskeyCeremony = (*RelyingParty)(nil)
	_ gauntlet.PasskeySignIn   = (*RelyingParty)(nil)
)

// Sealed ceremony state that cannot be used -- expired, tampered with,
// sealed for the other ceremony or by another process, or already used
// -- is reported by wrapping gauntlet.ErrPasskeyCeremonyInvalid, so gate
// can recognise it without importing this package. Which of those it
// was reaches only the log.
var (
	// ErrNotReady is returned by the ceremony methods while Status is
	// not gauntlet.PasskeyStatusReady.
	ErrNotReady = errors.New("passkey: relying party is not ready")
	// ErrNoUsablePasskey is returned by BeginLogin when the account
	// holds no passkey registered under the current relying-party ID.
	ErrNoUsablePasskey = errors.New("passkey: this account has no passkey registered for this relying party")
)

// New builds the relying party for cfg. A missing or unusable
// PublicURL is not an error -- it is a Status (unset, ip, insecure,
// host-refused), because an application reached only by IP address, or
// by a host name the WebAuthn library will not take as a relying-party
// ID (one word such as "nas", a trailing dot, an internationalised name
// not written in its xn-- form), must keep starting, with passkeys off
// and the reason reported (ADR-0004 decision 4; StatusReason). New
// returns an error only for an empty DisplayName, or when the library
// rejects a configuration whose host it has already accepted, which
// would be a bug here rather than a bad setting.
//
// Policy is written out rather than left to the library's defaults:
// user verification preferred for a registration and a second-step login
// (asked for, never required -- this is a second factor behind a
// password, and requiring it would shut out security keys without a
// PIN), attestation "none" and no metadata service. Every registration
// also asks for a discoverable credential, "preferred" (ADR-0012
// decision 7, superseding ADR-0004 decision 5's "unset"): a PIN-less
// key that cannot hold one still registers, as a second factor. Signing
// in with a passkey alone is the one ceremony that requires user
// verification (BeginSignIn). The library always requires user
// presence.
func New(cfg Config) (*RelyingParty, error) {
	if cfg.DisplayName == "" {
		return nil, errors.New("passkey: Config.DisplayName is required")
	}
	if cfg.PublicURL == "" {
		return &RelyingParty{status: gauntlet.PasskeyStatusUnset}, nil
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return &RelyingParty{status: gauntlet.PasskeyStatusUnset}, nil
	}
	// The RP ID and origin are compared with what the browser sends,
	// which writes the host in lower case and leaves a default port out.
	hostname := strings.ToLower(u.Hostname())
	if net.ParseIP(hostname) != nil {
		return &RelyingParty{status: gauntlet.PasskeyStatusIP}, nil
	}
	// Browsers run a passkey ceremony only from a secure context: https,
	// or http on localhost. Every other scheme is refused for the same
	// reason.
	secure := u.Scheme == "https" || (u.Scheme == "http" && hostname == "localhost")
	if !secure {
		return &RelyingParty{status: gauntlet.PasskeyStatusInsecure}, nil
	}
	// The library's own check, run here so a host it refuses is a
	// status rather than an error from webauthn.New.
	if err := protocol.ValidateRPID(hostname); err != nil {
		return &RelyingParty{status: gauntlet.PasskeyStatusHostRefused, reason: fmt.Sprintf("the public URL's host %q cannot be a relying-party ID: %v", hostname, err)}, nil
	}
	// An origin is only ever scheme://host[:port]: a path, query or
	// fragment on the URL is dropped rather than carried into it.
	origin := u.Scheme + "://" + hostname
	// The port is compared as a number, as a browser does, so ":0443"
	// is the default port too.
	if port, err := strconv.Atoi(u.Port()); err == nil && port != defaultPort[u.Scheme] {
		origin += ":" + strconv.Itoa(port)
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  hostname,
		RPDisplayName:         cfg.DisplayName,
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: constructing the WebAuthn relying party: %w", err)
	}
	return &RelyingParty{status: gauntlet.PasskeyStatusReady, rpID: hostname, origin: origin, wa: wa}, nil
}

// defaultPort is the port a browser leaves out of an origin.
var defaultPort = map[string]int{"https": 443, "http": 80}

// Status says whether passkeys work here, and why not when they do not.
func (rp *RelyingParty) Status() gauntlet.PasskeyStatus { return rp.status }

// StatusReason says, in a sentence fit for a log line, why passkeys
// are off: for host-refused it carries the WebAuthn library's reason.
// "" when Status is ready.
func (rp *RelyingParty) StatusReason() string {
	switch rp.status {
	case gauntlet.PasskeyStatusReady:
		return ""
	case gauntlet.PasskeyStatusUnset:
		return "no public URL is set, or it is not an absolute URL"
	case gauntlet.PasskeyStatusIP:
		return "the public URL's host is an IP address; browsers make passkeys only for a domain name"
	case gauntlet.PasskeyStatusInsecure:
		return "the public URL is not https (nor http on localhost); browsers run passkeys only from a secure context"
	case gauntlet.PasskeyStatusHostRefused:
		return rp.reason
	default:
		return string(rp.status)
	}
}

// RPID is the relying-party ID passkeys are registered under: the
// public URL's hostname. "" unless Status is ready.
func (rp *RelyingParty) RPID() string { return rp.rpID }

// Origin is the one origin ceremonies are accepted from. "" unless
// Status is ready.
func (rp *RelyingParty) Origin() string { return rp.origin }

func (rp *RelyingParty) ready() bool { return rp.status == gauntlet.PasskeyStatusReady }
