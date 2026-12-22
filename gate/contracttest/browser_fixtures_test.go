package contracttest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-webauthn/webauthn/protocol"

	"github.com/tomlawesome/gauntlet/internal/passkeytest"
)

// browserTestdata holds the fixtures browser/passkey.test.ts reads (ADR-0023
// point 7), relative to this package.
const browserTestdata = "../../browser/testdata"

// browserFixture names one fixture and the document's schema it must fit:
// a begin route's 200 body (response) or a finish route's request body.
type browserFixture struct {
	file     string
	path     string
	response bool
}

// browserFixtures is every file in browser/testdata, each with every route
// browser/passkey.ts sends it to or reads it from. The sign-in assertion goes
// to both login/passkey and reauthenticate.
var browserFixtures = []browserFixture{
	{"register-begin-response.json", "/api/auth/passkeys/register/begin", true},
	{"register-finish-request.json", "/api/auth/passkeys/register/finish", false},
	{"signin-begin-response.json", "/api/auth/login/passkey/begin", true},
	{"signin-request.json", "/api/auth/login/passkey", false},
	{"signin-request.json", "/api/auth/reauthenticate", false},
}

// browserFixtureSchema is the application/json schema a fixture is held to.
func browserFixtureSchema(t *testing.T, doc *openapi3.T, f browserFixture) *openapi3.Schema {
	t.Helper()
	item := doc.Paths.Find(f.path)
	if item == nil || item.Post == nil {
		t.Fatalf("docs/api/auth.yaml has no POST %s", f.path)
	}
	var content openapi3.Content
	if f.response {
		ok := item.Post.Responses.Status(http.StatusOK)
		if ok == nil || ok.Value == nil {
			t.Fatalf("POST %s documents no 200", f.path)
		}
		content = ok.Value.Content
	} else {
		if item.Post.RequestBody == nil || item.Post.RequestBody.Value == nil {
			t.Fatalf("POST %s documents no request body", f.path)
		}
		content = item.Post.RequestBody.Value.Content
	}
	media := content.Get("application/json")
	if media == nil || media.Schema == nil || media.Schema.Value == nil {
		t.Fatalf("POST %s documents no application/json schema", f.path)
	}
	return media.Schema.Value
}

func readBrowserFixture(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(browserTestdata, name))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

// TestContractBrowserFixtures (#179, ADR-0023 point 7): the shared fixtures
// the browser file's tests use fit the document's schemas. Those leave the
// WebAuthn objects open, so this sees only the top-level member; the begin
// fixtures are held to the real routes by TestContractBrowserFixturesMatchServer
// and the finish fixtures to go-webauthn's types by
// TestContractBrowserFixturesParse (#180). Each fixture is also checked to
// fail once broken at the top level.
func TestContractBrowserFixtures(t *testing.T) {
	doc := loadContractDoc(t)

	entries, err := os.ReadDir(browserTestdata)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk, listed []string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".json" {
			onDisk = append(onDisk, e.Name())
		}
	}
	seen := map[string]bool{}
	for _, f := range browserFixtures {
		if !seen[f.file] {
			seen[f.file] = true
			listed = append(listed, f.file)
		}
	}
	sort.Strings(onDisk)
	sort.Strings(listed)
	if !slices.Equal(onDisk, listed) {
		t.Fatalf("browser/testdata holds %v, this test checks %v: give every fixture its route", onDisk, listed)
	}

	for _, f := range browserFixtures {
		t.Run(f.file+" "+f.path, func(t *testing.T) {
			schema := browserFixtureSchema(t, doc, f)
			body := readBrowserFixture(t, f.file)
			if err := schema.VisitJSON(body, openapi3.MultiErrors()); err != nil {
				t.Errorf("%s does not fit POST %s: %v", f.file, f.path, err)
			}

			// Broken on purpose: a begin body without publicKey (required),
			// a finish body with a member the closed request schema refuses.
			broken := readBrowserFixture(t, f.file)
			if f.response {
				delete(broken, "publicKey")
			} else {
				broken["notInTheContract"] = true
			}
			if err := schema.VisitJSON(broken, openapi3.MultiErrors()); err == nil {
				t.Errorf("a broken %s still fits POST %s: the check proves nothing", f.file, f.path)
			}
		})
	}
}

// The begin fixtures are compared with what the real routes send, because
// the document's WebAuthn schemas are open objects: the schema check above
// sees only the top-level member (#180).

// jsonKind is the JSON type name of a decoded value.
func jsonKind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	}
	return "null"
}

// shapeDiff reports every difference in member names and JSON types
// between fixture and real, both ways, at every depth. Every fixture array
// item is held to the real array's first item; lengths are not compared.
// authenticatorDependent names members that exist only when the
// authenticator reported them (a credential's transports): a fixture or
// real item may omit them, but where both have one the types must agree.
func shapeDiff(path string, fixture, real any, authenticatorDependent ...string) []string {
	if jsonKind(fixture) != jsonKind(real) {
		return []string{fmt.Sprintf("%s: fixture is %s, server sends %s", path, jsonKind(fixture), jsonKind(real))}
	}
	var out []string
	switch f := fixture.(type) {
	case map[string]any:
		r := real.(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(f)) {
			if _, ok := r[k]; !ok && !slices.Contains(authenticatorDependent, k) {
				out = append(out, fmt.Sprintf("%s.%s: in the fixture, not sent by the server", path, k))
			}
		}
		for _, k := range slices.Sorted(maps.Keys(r)) {
			if _, ok := f[k]; !ok && !slices.Contains(authenticatorDependent, k) {
				out = append(out, fmt.Sprintf("%s.%s: sent by the server, not in the fixture", path, k))
			}
		}
		for _, k := range slices.Sorted(maps.Keys(f)) {
			if rv, ok := r[k]; ok {
				out = append(out, shapeDiff(path+"."+k, f[k], rv, authenticatorDependent...)...)
			}
		}
	case []any:
		r := real.([]any)
		for i, item := range f {
			if len(r) == 0 {
				out = append(out, fmt.Sprintf("%s[%d]: in the fixture, the server sends no items", path, i))
				continue
			}
			out = append(out, shapeDiff(fmt.Sprintf("%s[%d]", path, i), item, r[0], authenticatorDependent...)...)
		}
	}
	return out
}

// at walks a decoded JSON document by object keys and array indexes
// (string and int steps); nil when a step is missing.
func at(v any, steps ...any) any {
	for _, s := range steps {
		switch s := s.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[s]
		case int:
			a, _ := v.([]any)
			if s >= len(a) {
				return nil
			}
			v = a[s]
		}
	}
	return v
}

// unpadded reports whether v is an unpadded base64url string.
func unpadded(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && base64.RawURLEncoding.EncodeToString(b) == s
}

// beginDiff compares one begin fixture with the server's body: shape,
// the fixed settings, the offered algorithms and the encoding of every
// binary member. Transports is the one authenticator-dependent member: the
// server echoes what the registering authenticator reported.
func beginDiff(fixture, real map[string]any) []string {
	out := shapeDiff("$", fixture, real, "transports")
	for _, p := range [][]any{
		{"publicKey", "timeout"}, {"publicKey", "attestation"},
		{"publicKey", "authenticatorSelection"}, {"publicKey", "userVerification"},
	} {
		if !reflect.DeepEqual(at(fixture, p...), at(real, p...)) {
			out = append(out, fmt.Sprintf("%v: fixture has %v, server sends %v", p, at(fixture, p...), at(real, p...)))
		}
	}
	offered, _ := at(real, "publicKey", "pubKeyCredParams").([]any)
	fixed, _ := at(fixture, "publicKey", "pubKeyCredParams").([]any)
	for _, f := range fixed {
		if !slices.ContainsFunc(offered, func(o any) bool { return reflect.DeepEqual(o, f) }) {
			out = append(out, fmt.Sprintf("pubKeyCredParams: fixture has %v, which the server does not offer", f))
		}
	}
	for _, doc := range []struct {
		name string
		m    map[string]any
	}{{"fixture", fixture}, {"server", real}} {
		ids := [][]any{{"publicKey", "challenge"}, {"publicKey", "user", "id"}}
		for _, list := range []string{"excludeCredentials", "allowCredentials"} {
			n := 0
			if l, ok := at(doc.m, "publicKey", list).([]any); ok {
				n = len(l)
			}
			for i := 0; i < n; i++ {
				ids = append(ids, []any{"publicKey", list, i, "id"})
			}
		}
		for _, p := range ids {
			if v := at(doc.m, p...); v != nil && !unpadded(v) {
				out = append(out, fmt.Sprintf("%s %v: %q is not an unpadded base64url string", doc.name, p, v))
			}
		}
		if at(doc.m, "publicKey", "challenge") == nil {
			out = append(out, doc.name+": no publicKey.challenge")
		}
	}
	return out
}

// serverBegin returns the raw 200 bodies of register/begin (for an account
// holding one passkey, so excludeCredentials is filled) and
// login/passkey/begin.
func serverBegin(t *testing.T) (register, signin map[string]any) {
	const adminPass = "contract-admin-password"
	const publicURL = "https://passkeys.example.org"
	c := newContractChecker(t)
	_, ts, admin := passkeySignInGate(t, c, publicURL, true, nil)
	u := ts.URL
	begin := call{method: "POST", path: "/api/auth/passkeys/register/begin", body: passwordRequest{adminPass}}
	var creation protocol.CredentialCreation
	c.do(admin, u, begin, 200, &creation)
	fake := passkeytest.New("passkeys.example.org", publicURL)
	regBody, err := fake.RegisterResponse(&creation)
	if err != nil {
		t.Fatal(err)
	}
	c.do(admin, u, call{method: "POST", path: "/api/auth/passkeys/register/finish", body: passkeyRegisterFinishRequest{json.RawMessage(regBody), "key"}}, 200, nil)
	c.do(admin, u, call{method: "POST", path: enrolmentConfirmPath}, 200, nil)

	get := func(client *http.Client, in call) map[string]any {
		resp, raw := c.send(client, u, in)
		var v map[string]any
		if resp.StatusCode != 200 || json.Unmarshal(raw, &v) != nil {
			t.Fatalf("%s: status %d: %s", in.path, resp.StatusCode, raw)
		}
		return v
	}
	return get(admin, begin), get(c.client(), call{method: "POST", path: "/api/auth/login/passkey/begin"})
}

// TestContractBrowserFixturesMatchServer: the begin fixtures have the
// members, types, fixed settings and encodings of the real routes' bodies.
func TestContractBrowserFixturesMatchServer(t *testing.T) {
	register, signin := serverBegin(t)
	for name, real := range map[string]map[string]any{
		"register-begin-response.json": register,
		"signin-begin-response.json":   signin,
	} {
		for _, d := range beginDiff(readBrowserFixture(t, name), real) {
			t.Errorf("%s: %s", name, d)
		}
	}
}

// TestContractBrowserFixturesBroken: beginDiff reports each way a begin
// fixture can drift from the server, so a pass above means something.
func TestContractBrowserFixturesBroken(t *testing.T) {
	register, _ := serverBegin(t)
	good := readBrowserFixture(t, "register-begin-response.json")
	if d := beginDiff(good, register); len(d) != 0 {
		t.Fatalf("the unbroken fixture differs: %v", d)
	}
	rename := func(from, to string, steps ...any) func(map[string]any) {
		return func(m map[string]any) {
			parent := at(m, steps...).(map[string]any)
			parent[to] = parent[from]
			delete(parent, from)
		}
	}
	set := func(v any, key string, steps ...any) func(map[string]any) {
		return func(m map[string]any) { at(m, steps...).(map[string]any)[key] = v }
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{"challenge renamed", rename("challenge", "challenges", "publicKey"), "challenge"},
		{"excludeCredentials id renamed", rename("id", "credentialId", "publicKey", "excludeCredentials", 0), "excludeCredentials[0].id"},
		{"challenge padded", set("AAECAw==", "challenge", "publicKey"), "unpadded base64url"},
		{"challenge standard base64", set("-_-_/+==", "challenge", "publicKey"), "unpadded base64url"},
		{"residentKey required", set("required", "residentKey", "publicKey", "authenticatorSelection"), "authenticatorSelection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(good)
			var broken map[string]any
			_ = json.Unmarshal(raw, &broken)
			tc.edit(broken)
			d := strings.Join(beginDiff(broken, register), "\n")
			if !strings.Contains(d, tc.want) {
				t.Errorf("differences %q do not mention %q", d, tc.want)
			}
		})
	}
}

// finishDiff decodes a finish fixture's browser credential into the
// go-webauthn type the server parses it with ("register" or "signin"),
// refusing members that type does not know, and reports every value the
// server reads that comes out empty. authenticatorAttachment, transports and
// clientExtensionResults are known to the library, so none is special-cased.
func finishDiff(member map[string]any, kind string) []string {
	raw, _ := json.Marshal(member)
	var into any = &protocol.CredentialAssertionResponse{}
	if kind == "register" {
		into = &protocol.CredentialCreationResponse{}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return []string{"go-webauthn's type refuses it: " + err.Error()}
	}
	var vals map[string]string
	switch r := into.(type) {
	case *protocol.CredentialCreationResponse:
		vals = map[string]string{"clientDataJSON": string(r.AttestationResponse.ClientDataJSON), "attestationObject": string(r.AttestationResponse.AttestationObject),
			"id": r.ID, "rawId": string(r.RawID), "type": r.Type}
	case *protocol.CredentialAssertionResponse:
		vals = map[string]string{"clientDataJSON": string(r.AssertionResponse.ClientDataJSON), "authenticatorData": string(r.AssertionResponse.AuthenticatorData),
			"signature": string(r.AssertionResponse.Signature), "userHandle": string(r.AssertionResponse.UserHandle),
			"id": r.ID, "rawId": string(r.RawID), "type": r.Type}
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(vals)) {
		if vals[k] == "" {
			out = append(out, k+" is empty after decoding")
		}
	}
	return out
}

// TestContractBrowserFixturesParse: the finish fixtures decode into
// go-webauthn's own credential types, and finishDiff reports a renamed
// response.clientDataJSON.
func TestContractBrowserFixturesParse(t *testing.T) {
	for file, kind := range map[string]string{"register-finish-request.json": "register", "signin-request.json": "signin"} {
		member := "assertion"
		if kind == "register" {
			member = "credential"
		}
		good := readBrowserFixture(t, file)[member].(map[string]any)
		for _, d := range finishDiff(good, kind) {
			t.Errorf("%s: %s", file, d)
		}
		resp := good["response"].(map[string]any)
		resp["clientDataJSONx"] = resp["clientDataJSON"]
		delete(resp, "clientDataJSON")
		if len(finishDiff(good, kind)) == 0 {
			t.Errorf("%s: a renamed response.clientDataJSON is not reported", file)
		}
	}
}
