package contracttest

import (
	"encoding/json"
	"testing"
)

// First-factor enrolment continues the sign-in (#146), checked against
// docs/api/auth.yaml. Two tests: the session body carries passwordFresh
// while a first factor is owed, and drops it once a factor is live (the
// SessionState schema is closed, so the body is validated against it);
// and, in the first, the enrol call made without a password is the
// documented 200. The password-required 401 is not exercised here; the
// gate package's own tests pin it.

func TestContractSessionBodyCarriesPasswordFreshWhileEnrolling(t *testing.T) {
	c := newContractChecker(t)
	f := newSignInsGate(t)
	ts := newTestServer(t, f.g)
	u := ts.URL
	const adminPass = "contract-admin-password"

	admin := c.client()
	c.do(admin, u, call{method: "POST", path: "/api/auth/register", body: registerRequest{"admin", adminPass, f.setupCode}}, 201, nil)

	resp, raw := c.send(admin, u, call{method: "GET", path: "/api/auth/session"})
	if resp.StatusCode != 200 {
		t.Fatalf("session = %d: %s", resp.StatusCode, raw)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["mustEnrolSecondFactor"] != true {
		t.Fatalf("test setup: mustEnrolSecondFactor = %v in %s", body["mustEnrolSecondFactor"], raw)
	}
	if body["passwordFresh"] != true {
		t.Errorf("passwordFresh = %v in %s, want true straight after the sign-in that checked the password", body["passwordFresh"], raw)
	}

	// The call it licenses: enrolment with no password is the ordinary 200.
	var enrolled totpEnrolResponse
	c.do(admin, u, call{method: "POST", path: "/api/auth/totp/enrol", body: totpEnrolRequest{}}, 200, &enrolled)
	if enrolled.Secret == "" {
		t.Error("enrol without a password returned no secret")
	}
}

func TestContractSessionBodyOmitsPasswordFreshOnceAFactorIsLive(t *testing.T) {
	c := newContractChecker(t)
	f := newSignInsGate(t)
	ts := newTestServer(t, f.g)
	u := ts.URL
	const adminPass = "contract-admin-password"

	admin := c.client()
	c.do(admin, u, call{method: "POST", path: "/api/auth/register", body: registerRequest{"admin", adminPass, f.setupCode}}, 201, nil)
	enrolTOTPFactor(t, c, u, admin, adminPass)

	_, raw := c.send(admin, u, call{method: "GET", path: "/api/auth/session"})
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["mustEnrolSecondFactor"] != false {
		t.Fatalf("test setup: mustEnrolSecondFactor = %v in %s", body["mustEnrolSecondFactor"], raw)
	}
	if _, present := body["passwordFresh"]; present {
		t.Errorf("passwordFresh is sent with no enrolment owed: %s", raw)
	}
}
