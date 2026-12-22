// SPDX-License-Identifier: Apache-2.0

package login

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	home       = "https://login.example.com"
	settingsAt = home + openIDPage
	keysAt     = home + "/keys"
)

// All keys are made up, and nobody has the other half of one.
func bytesOf(count int) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xc5}, count))
}

func rsaKey(bits int, more string) string {
	return fmt.Sprintf(`{"kty":"RSA","e":"AQAB","n":%q%s}`, bytesOf(bits/8), more)
}

func newKeyOf(size, more string) string {
	return fmt.Sprintf(`{"kty":"AKP","alg":"ML-DSA-%s","pub":%q%s}`, size, bytesOf(map[string]int{"44": 1312, "65": 1952, "87": 2592}[size]), more) // FIPS 204, table 2.
}

func curveKey(kty, curve, more string) string {
	return fmt.Sprintf(`{"kty":%q,"crv":%q,"x":%q,"y":%q%s}`, kty, curve, bytesOf(32), bytesOf(32), more)
}

func settingsPage(methods string) string {
	if methods != "" {
		methods = `,"id_token_signing_alg_values_supported":` + methods
	}
	return fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q%s}`, home, keysAt, methods)
}

func keySet(keys ...string) string { return `{"keys":[` + strings.Join(keys, ",") + `]}` }

// site answers with the page for an address, or with the code 404.
type site struct {
	pages map[string]Page
	asked []string
}

func (s *site) fetch(_ context.Context, _ string, address *url.URL) (Page, error) {
	s.asked = append(s.asked, address.String())
	if page, found := s.pages[address.String()]; found {
		if page.Status == 0 {
			page.Status = 200
		}
		return page, nil
	}
	return Page{Status: 404}, nil
}

func check(t *testing.T, address string, s *site) *engine.Run {
	t.Helper()
	parsed, err := Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("login-system", parsed.String(), "test")
	Check(context.Background(), parsed, s.fetch, run)
	if len(s.asked) > 3 {
		t.Errorf("%d requests: %v", len(s.asked), s.asked)
	}
	return run
}

func usual(methods string, keys ...string) *site {
	return &site{pages: map[string]Page{settingsAt: {Body: []byte(settingsPage(methods))}, keysAt: {Body: []byte(keySet(keys...))}}}
}

func TestResult(t *testing.T) {
	const both, old = `["RS256","ML-DSA-65"]`, `["RS256"]`
	enc := `,"use":"enc"`
	for _, tc := range []struct {
		name     string
		site     *site
		result   string
		progress string
		status   int      // The exit code without --fail-on-risk.
		rows     []string // result method parameter bits kind
		notes    []string
	}{
		{"older key only", usual(old, rsaKey(2048, `,"use":"sig","alg":"RS256"`), rsaKey(2048, "")), "at_risk", "not_offered", 0,
			[]string{"at_risk RSA  2048 OBSERVED"}, nil},
		{"both kinds of key", usual(both, rsaKey(2048, ""), newKeyOf("65", "")), "at_risk", "offered", 0,
			[]string{"at_risk RSA  2048 OBSERVED", "ready ML-DSA 65 0 OBSERVED"}, nil},
		{"only new keys", usual(both, newKeyOf("65", "")), "ready", "offered", 0,
			[]string{"ready ML-DSA 65 0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it. The standard asks"}},
		{"new keys and no list", usual("", newKeyOf("44", "")), "ready", "offered", 0, []string{"ready ML-DSA 44 0 OBSERVED"}, []string{"no list of methods"}},
		{"older key and no list", usual("", rsaKey(3072, "")), "at_risk", "not_offered", 0, []string{"at_risk RSA  3072 OBSERVED"}, []string{"no list of methods"}},
		{"new key that is not in the list", usual(old, newKeyOf("65", "")), "unknown", "started", 2, []string{"unknown ML-DSA 65 0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it."}},
		{"new key of another size than the list", usual(`["ML-DSA-44"]`, newKeyOf("87", "")), "unknown", "started", 2, []string{"unknown ML-DSA 87 0 OBSERVED"}, nil},
		{"the same beside an older key", usual(old, rsaKey(2048, ""), newKeyOf("65", "")), "at_risk", "started", 0,
			[]string{"at_risk RSA  2048 OBSERVED", "unknown ML-DSA 65 0 NAMED"}, nil},
		{"in the list without a key", usual(both, rsaKey(2048, "")), "at_risk", "started", 0, []string{"at_risk RSA  2048 OBSERVED"}, nil},
		{"new key and a list that cannot be read", usual(`"ML-DSA-65"`, newKeyOf("65", "")), "unknown", "started", 2, []string{"unknown ML-DSA 65 0 OBSERVED"}, []string{"empty or could not be read"}},
		{"unknown key beside a new one", usual(both, newKeyOf("65", ""), `{"kty":"XYZ"}`), "unknown", "offered", 2,
			[]string{"ready ML-DSA 65 0 OBSERVED", "unknown   0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it."}},
		{"unknown key beside an older one", usual(old, `{"kty":"XYZ"}`, rsaKey(2048, "")), "at_risk", "not_offered", 2,
			[]string{"unknown   0 OBSERVED", "at_risk RSA  2048 OBSERVED"}, nil},
		{"small key", usual(old, rsaKey(1024, "")), "at_risk", "not_offered", 0, []string{"at_risk RSA  1024 OBSERVED"}, nil},
		{"no key", usual(old), "unknown", "not_offered", 2, nil, []string{"RS256: in the list, without"}},
		{"shared secret only", usual(`["HS256","none"]`), "unknown", "not_offered", 2, nil, []string{"HS256: signs with a secret that", "none: the list allows"}},
		{"key for encryption only", usual(old, rsaKey(2048, enc)), "unknown", "not_offered", 2, nil, []string{"RS256: in the list, without a signing key for it.", "RSA (2048 bits): a key for encryption"}},
		{"key for encryption beside a new one", usual(both, newKeyOf("65", ""), rsaKey(2048, enc), curveKey("OKP", "X25519", "")), "ready", "offered", 0,
			[]string{"ready ML-DSA 65 0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it.", "RSA (2048 bits), X25519: a key for encryption"}},
		{"curves", usual(`["ES256","ES384","EdDSA","FUTURE-1"]`, curveKey("EC", "P-256", ""), curveKey("OKP", "Ed25519", ""), curveKey("OKP", "Ed448", "")), "at_risk", "not_offered", 0,
			[]string{"at_risk ECC P-256 256 OBSERVED", "at_risk Ed25519  0 OBSERVED", "at_risk ECC ed448 0 OBSERVED"}, []string{"ES384: in the list, without a signing key for it.", "FUTURE-1: in the list, and this check does not know it"}},
		{"secret part shown", usual(both, newKeyOf("65", `,"priv":"AAAA"`)), "at_risk", "offered", 0, []string{"at_risk published secret key  0 OBSERVED", "ready ML-DSA 65 0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it."}},
		{"secret part of an older key", usual(old, rsaKey(2048, `,"d":"AAAA"`), rsaKey(3072, "")), "at_risk", "not_offered", 0,
			[]string{"at_risk published secret key  0 OBSERVED", "at_risk RSA  2048 OBSERVED", "at_risk RSA  3072 OBSERVED"}, nil},
		{"secret part of a key for encryption", usual(both, newKeyOf("65", ""), rsaKey(2048, `,"use":"enc","d":"AAAA"`)), "at_risk", "offered", 0,
			[]string{"at_risk published secret key  0 OBSERVED", "ready ML-DSA 65 0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it.", "RSA (2048 bits): a key for encryption"}},
		{"shared secret shown", usual(`["HS256"]`, `{"kty":"oct","k":"AAAA"}`), "at_risk", "not_offered", 0, []string{"at_risk published secret key  0 OBSERVED"}, []string{"HS256: signs with a secret that"}},
		{"shared secret not shown", usual(`["HS256"]`, `{"kty":"oct"}`), "unknown", "not_offered", 2, []string{"unknown   0 OBSERVED"}, []string{"HS256: signs with a secret that"}},
		{"two sizes, one of them in the list", usual(both, newKeyOf("65", ""), newKeyOf("87", "")), "ready", "offered", 0,
			[]string{"ready ML-DSA 65 0 OBSERVED", "unknown ML-DSA 87 0 NAMED"}, []string{"RS256: in the list, without a signing key for it."}},
		{"both kinds of key and no list", usual("", rsaKey(2048, ""), newKeyOf("65", "")), "at_risk", "started", 0,
			[]string{"at_risk RSA  2048 OBSERVED", "unknown ML-DSA 65 0 NAMED"}, []string{"no list of methods"}},
		{"new and unknown key and no list", usual("", newKeyOf("65", ""), `{"kty":"XYZ"}`), "unknown", "started", 2,
			[]string{"unknown ML-DSA 65 0 OBSERVED", "unknown   0 OBSERVED"}, []string{"no list of methods"}},
		{"unlisted new key beside a secret part", usual(old, newKeyOf("65", `,"priv":"AAAA"`)), "at_risk", "started", 0,
			[]string{"at_risk published secret key  0 OBSERVED", "unknown ML-DSA 65 0 NAMED"}, []string{"RS256: in the list, without a signing key for it."}},
		{"one unlisted new key and an unknown one", usual(both, newKeyOf("65", ""), newKeyOf("87", ""), `{"kty":"XYZ"}`), "unknown", "offered", 2,
			[]string{"ready ML-DSA 65 0 OBSERVED", "unknown ML-DSA 87 0 NAMED", "unknown   0 OBSERVED"}, []string{"RS256: in the list, without a signing key for it."}},
		{"small curve", usual("", curveKey("EC", "P-192", "")), "at_risk", "not_offered", 0, []string{"at_risk ECC P-192 192 OBSERVED"}, []string{"no list of methods"}},
		{"curve that is not in the standard", usual(`["BP256R1"]`, curveKey("EC", "BP-256", `,"alg":"BP256R1"`)), "at_risk", "not_offered", 0, []string{"at_risk ECC  0 OBSERVED"}, []string{"BP256R1: in the list, and this check does not know it"}},
		{"size that cannot be read beside a new key", usual(both, `{"kty":"RSA","n":5}`, newKeyOf("65", "")), "at_risk", "offered", 0, []string{"at_risk RSA  0 OBSERVED", "ready ML-DSA 65 0 OBSERVED"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := check(t, home, tc.site)
			seen := run.Login
			if seen.Result != tc.result || seen.NewMethod != tc.progress || run.Status(false) != tc.status {
				t.Errorf("result %s, progress %s, exit code %d; expected %s, %s, %d (%s)", seen.Result, seen.NewMethod, run.Status(false), tc.result, tc.progress, tc.status, seen.Reason)
			}
			var rows []string
			for _, item := range run.Observations {
				rows = append(rows, fmt.Sprintf("%s %s %s %d %s", item.Result, item.Algorithm, item.Parameter, item.Bits, item.Kind))
				if item.Source != Source || item.Locator != home || (item.Purpose == "signature") == (item.Algorithm == engine.SecretShown) {
					t.Errorf("wrong finding %+v", item)
				}
				advice := ""
				switch {
				case item.Algorithm == engine.SecretShown:
					advice = "a new key today"
				case item.Algorithm == "RSA" && item.Bits == 1024, item.Parameter == "P-192":
					advice = "a larger key now"
				case item.Result == engine.AtRisk && tc.progress == "offered":
					advice = "which this login system already offers"
				case item.Result == engine.AtRisk:
					advice = "as soon as the login system offers it"
				}
				if !strings.Contains(item.ReplaceWith, advice) || (advice == "") != (item.ReplaceWith == "") || (item.Confidence == "INFERRED") != (item.Algorithm == engine.SecretShown) {
					t.Errorf("%s has the replacement %q, and is %s", item.Algorithm, item.ReplaceWith, item.Confidence)
				}
			}
			if !slices.Equal(rows, tc.rows) {
				t.Errorf("findings %q, expected %q", rows, tc.rows)
			}
			if len(seen.Notes) != len(tc.notes) {
				t.Errorf("notes %q, expected %q", seen.Notes, tc.notes)
			} else {
				for i, note := range tc.notes {
					if !strings.Contains(seen.Notes[i], note) {
						t.Errorf("note %q, expected %q", seen.Notes[i], note)
					}
				}
			}
			if seen.Result == engine.AtRisk && !run.AtRisk() {
				t.Error("at risk, and --fail-on-risk would not see it")
			}
		})
	}
}

func TestKeysThatCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		name, methods string
		result        string
		progress      string
		rows          int
	}{
		{"older methods", `["RS256","PS256","ES256"]`, "at_risk", "not_offered", 2},
		{"both", `["RS256","ML-DSA-44"]`, "unknown", "started", 0},
		{"no list", "", "unknown", "unknown", 0},
		{"shared secret", `["HS256"]`, "unknown", "not_offered", 0},
		{"list of the wrong shape", `{"a":1}`, "unknown", "unknown", 0},
	} {
		for problem, page := range map[string]Page{
			"the code 500":           {Status: 500},
			"a web page":             {Body: []byte("<html>"), Type: "text/html; charset=utf-8"},
			"not what the standard":  {Body: []byte(`{"keys":{"a":1}}`)},
			"follows no redirect":    {Status: 302, Location: "https://other.example.com/keys"},
			"not what the standard ": {Body: []byte(strings.Repeat("[", 100000))},
		} {
			s := &site{pages: map[string]Page{settingsAt: {Body: []byte(settingsPage(tc.methods))}, keysAt: page}}
			run := check(t, home, s)
			if run.Login.Result != tc.result || run.Login.NewMethod != tc.progress || len(run.Observations) != tc.rows || run.Login.KeysRead {
				t.Errorf("%s, %s: %+v with %d findings", tc.name, problem, run.Login, len(run.Observations))
			}
			if len(run.Coverage.Skipped) != 1 || !strings.Contains(run.Coverage.Skipped[0].Reason, strings.TrimSpace(problem)) || run.Status(false) != 2 {
				t.Errorf("%s, %s: gaps %v", tc.name, problem, run.Coverage.Skipped)
			}
		}
	}
	for where, reason := range map[string]string{"": "name no address", "http://login.example.com/keys": "not a plain https address", "https://a:b@login.example.com/keys": "not a plain https address", "/keys": "not a plain https address"} {
		body := fmt.Sprintf(`{"issuer":%q,"jwks_uri":%q}`, home, where)
		run := check(t, home, &site{pages: map[string]Page{settingsAt: {Body: []byte(body)}}})
		if len(run.Coverage.Skipped) != 1 || !strings.Contains(run.Coverage.Skipped[0].Reason, reason) {
			t.Errorf("keys at %q: gaps %v", where, run.Coverage.Skipped)
		}
	}
}

func TestSettings(t *testing.T) {
	good, keys := Page{Body: []byte(settingsPage(`["RS256"]`))}, Page{Body: []byte(keySet(rsaKey(2048, "")))}
	for _, tc := range []struct {
		name, address string
		pages         map[string]Page
		asked         []string
		reason        string // Why it could not be checked.
	}{
		{"plain name", "Login.Example.com", map[string]Page{settingsAt: good, keysAt: keys}, []string{settingsAt, keysAt}, ""},
		{"slash at the end", home + "/", map[string]Page{settingsAt: good, keysAt: keys}, []string{settingsAt, keysAt}, ""},
		{"the settings page itself", settingsAt, map[string]Page{settingsAt: good, keysAt: keys}, []string{settingsAt, keysAt}, ""},
		{"path", home + "/realms/staff", map[string]Page{home + "/realms/staff" + openIDPage: good, keysAt: keys}, []string{home + "/realms/staff" + openIDPage, keysAt}, ""},
		{"OAuth only", home + "/realms/staff", map[string]Page{home + oauthPage + "/realms/staff": good, keysAt: keys},
			[]string{home + "/realms/staff" + openIDPage, home + oauthPage + "/realms/staff", keysAt}, ""},
		{"the OAuth page itself", home + oauthPage + "/a", map[string]Page{home + oauthPage + "/a": good, keysAt: keys}, []string{home + "/a" + openIDPage, home + oauthPage + "/a", keysAt}, ""},
		{"a web page first", home, map[string]Page{settingsAt: {Body: []byte("<html>"), Type: "text/html"}, home + oauthPage: good, keysAt: keys}, []string{settingsAt, home + oauthPage, keysAt}, ""},
		{"a question mark", home + "?appid=secret", map[string]Page{settingsAt + "?appid=secret": good, keysAt: keys}, []string{settingsAt + "?appid=secret", keysAt}, ""},
		{"nothing there", home, nil, []string{settingsAt, home + oauthPage}, "answered with the code 404"},
		{"a redirect", home, map[string]Page{settingsAt: {Status: 301, Location: "https://sso.example.com" + openIDPage + "?a=secret"}}, []string{settingsAt, home + oauthPage}, "it leads to https://sso.example.com, and"},
		{"a redirect without https", home, map[string]Page{settingsAt: {Status: 301, Location: "http://sso.example.com/"}}, []string{settingsAt, home + oauthPage}, "it leads to another address"},
		{"another page", home, map[string]Page{settingsAt: {Body: []byte(`{"error":"x"}`)}}, []string{settingsAt, home + oauthPage}, "not what the standard describes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &site{pages: tc.pages}
			run := check(t, tc.address, s)
			if !slices.Equal(s.asked, tc.asked) {
				t.Errorf("asked for %q, expected %q", s.asked, tc.asked)
			}
			whole, _ := json.Marshal(run)
			if strings.Contains(string(whole), "secret") {
				t.Errorf("the part after the question mark is in the report: %s", whole)
			}
			if tc.reason == "" {
				if run.Login.Result != engine.AtRisk || run.Status(true) != 1 || run.Coverage.Checked != 2 {
					t.Errorf("%+v, gaps %v", run.Login, run.Coverage.Skipped)
				}
			} else if len(run.Coverage.Skipped) != 1 || !strings.Contains(run.Coverage.Skipped[0].Reason, tc.reason) || run.Login.Standard != "" || run.Status(true) != 2 {
				t.Errorf("%+v, gaps %v", run.Login, run.Coverage.Skipped)
			}
		})
	}
}

func TestStopAsksNoSecondPage(t *testing.T) {
	address, _ := Parse(home)
	run, asked := engine.NewRun("login-system", home, "test"), 0
	Check(context.Background(), address, func(context.Context, string, *url.URL) (Page, error) {
		asked++
		return Page{}, Stop("no connection could be made")
	}, run)
	if asked != 1 || !strings.Contains(run.Coverage.Skipped[0].Reason, "no connection could be made") {
		t.Errorf("asked %d times, gaps %v", asked, run.Coverage.Skipped)
	}
	run, asked = engine.NewRun("login-system", home, "test"), 0
	Check(context.Background(), address, func(context.Context, string, *url.URL) (Page, error) {
		asked++
		return Page{}, errors.New("the page is too large")
	}, run)
	if asked != 2 {
		t.Errorf("asked %d times", asked)
	}
}

func TestParse(t *testing.T) {
	for input, want := range map[string]string{
		"login.example.com": home, "https://login.example.com:443/": home, "https://LOGIN.example.com./A/b/": home + "/A/b", "https://login.example.com:8443/x": home + ":8443/x",
		"https://login.example.com/%7Btenant%7D/v2.0": home + "/%7Btenant%7D/v2.0",
	} {
		if got, err := Parse(input); err != nil || got.String() != want {
			t.Errorf("%s: %s, %v", input, got, err)
		}
	}
	for _, input := range []string{"", "http://login.example.com", "https://", "https://user@login.example.com", "https://login.example.com#part", "https://login.example.com/#", "ftp://login.example.com", "https://login.example.com:port"} {
		if got, err := Parse(input); err == nil {
			t.Errorf("%q was taken as %s", input, got)
		}
	}
}

func TestReadKeys(t *testing.T) {
	for _, tc := range []struct{ name, key, want string }{
		{"no use", rsaKey(2048, ""), "signature RSA  2048"},
		{"leading zeros", `{"kty":"RSA","e":"AQAB","n":"AAAA` + bytesOf(256) + `"}`, "signature RSA  2048"},
		{"no size", `{"kty":"RSA","e":"AQAB"}`, "signature RSA  0"},
		{"size that is no text", `{"kty":"RSA","e":"AQAB","n":5}`, "signature RSA  0"},
		{"padded", `{"kty":"RSA","e":"AQAB","n":"` + bytesOf(256) + `=="}`, "signature RSA  2048"},
		{"ordinary base64", `{"kty":"RSA","e":"AQAB","n":"` + strings.Repeat("+/+/", 64) + `"}`, "signature RSA  1536"},
		{"operations to check", rsaKey(2048, `,"key_ops":["verify"]`), "signature RSA  2048"},
		{"operations to sign", rsaKey(2048, `,"key_ops":["sign"]`), "signature RSA  2048"},
		{"older method to encrypt", rsaKey(2048, `,"alg":"RSA1_5"`), "encryption RSA  2048"},
		{"method to agree on a key", curveKey("EC", "P-256", `,"alg":"ECDH-ES+A256KW"`), "encryption ECC P-256 256"},
		{"operations to encrypt", rsaKey(2048, `,"key_ops":["wrapKey"]`), "encryption RSA  2048"},
		{"method to encrypt", rsaKey(2048, `,"alg":"RSA-OAEP-256"`), "encryption RSA  2048"},
		{"stated use before the method", rsaKey(2048, `,"alg":"RSA-OAEP","use":"sig"`), "signature RSA  2048"},
		{"bitcoin curve", curveKey("EC", "secp256k1", ""), "signature ECC secp256k1 256"},
		{"curve of the other kind", curveKey("EC", "Ed25519", ""), "signature ECC  0"},
		{"unknown curve", curveKey("EC", "BP-256", ""), "signature ECC  0"},
		{"no curve", `{"kty":"EC"}`, "signature ECC  0"},
		{"unknown curve of the newer kind", curveKey("OKP", "X-NEW", ""), "signature   0"},
		{"X448", curveKey("OKP", "X448", `,"use":"sig"`), "encryption ECC x448 0"},
		{"new key", newKeyOf("87", ""), "signature ML-DSA 87 0"},
		{"new key without its method", `{"kty":"AKP","pub":"` + bytesOf(1312) + `"}`, "signature   0"},
		{"new key of a wrong size", `{"kty":"AKP","alg":"ML-DSA-65","pub":"` + bytesOf(1312) + `"}`, "signature   0"},
		{"new key with a mixed method", `{"kty":"AKP","alg":"ML-DSA-65-ES256","pub":"` + bytesOf(1312) + `"}`, "signature   0"},
		{"no key at all", `5`, "signature   0"},
	} {
		keys, valid := readKeys([]byte(keySet(tc.key)))
		if !valid || len(keys) != 1 {
			t.Fatalf("%s: %v %v", tc.name, keys, valid)
		}
		if got := fmt.Sprintf("%s %s %s %d", keys[0].Use, keys[0].Algorithm, keys[0].Parameter, keys[0].Bits); got != tc.want {
			t.Errorf("%s: %q, expected %q", tc.name, got, tc.want)
		}
	}
	// Worked out with another program.
	for text, want := range map[string]string{
		curveKey("EC", "P-256", `,"kid":"a"`): "NauC5Z_UOUDgKIkh4bMzfZpIQkWgWdgbOuNUi84SX-I", curveKey("OKP", "Ed25519", ""): "YsTkzf9VuCQdZVHStakt9rrPGRn3WdQSdRadJB7R-Vk", newKeyOf("44", ""): "Kr5bMBsj135WwdqL2lD6N-Cdw8j4eqMUyFpv8NL41h0",
		rsaKey(2048, ""): "OEYJdLLCzIAGC4p2tvHFAxFkN4jmt65qs3VHZUtxFQk", `{"kty":"RSA","e":"AQAB","n":"` + bytesOf(256) + `=="}`: "OEYJdLLCzIAGC4p2tvHFAxFkN4jmt65qs3VHZUtxFQk", `{"kty":"RSA","e":"AQAB"}`: "",
	} {
		if keys, _ := readKeys([]byte(keySet(text))); keys[0].Thumbprint != want {
			t.Errorf("thumbprint %s, expected %s", keys[0].Thumbprint, want)
		}
	}
	// The example in RFC 7638, section 3.1.
	keys, _ := readKeys([]byte(keySet(`{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`)))
	if got := keys[0].Thumbprint; got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Errorf("thumbprint %s", got)
	}
}

// Each name of a method belongs to one kind of key.
func TestEachMethod(t *testing.T) {
	ed25519, ed448 := curveKey("OKP", "Ed25519", ""), curveKey("OKP", "Ed448", "")
	for name, key := range map[string]string{
		"RS256": rsaKey(2048, ""), "RS384": rsaKey(2048, ""), "RS512": rsaKey(2048, ""), "PS256": rsaKey(2048, ""), "PS384": rsaKey(2048, ""), "PS512": rsaKey(2048, ""),
		"ES256": curveKey("EC", "P-256", ""), "ES384": curveKey("EC", "P-384", ""), "ES512": curveKey("EC", "P-521", ""), "ES256K": curveKey("EC", "secp256k1", ""),
		"Ed25519": ed25519, "Ed448": ed448, "EdDSA": ed448,
		"ML-DSA-44": newKeyOf("44", ""), "ML-DSA-65": newKeyOf("65", ""), "ML-DSA-87": newKeyOf("87", ""),
	} {
		run := check(t, home, usual(`["`+name+`"]`, key))
		want := engine.AtRisk
		if strings.HasPrefix(name, "ML") {
			want = engine.Ready
		}
		if run.Login.Result != want || len(run.Observations) != 1 || !slices.Equal(run.Observations[0].OfferedNames, []string{name}) && !strings.HasPrefix(name, "ML") || len(run.Login.Notes) != 0 {
			t.Errorf("%s: %+v, notes %q", name, run.Observations, run.Login.Notes)
		}
		run = check(t, home, &site{pages: map[string]Page{settingsAt: {Body: []byte(settingsPage(`["` + name + `"]`))}}})
		if (run.Login.Result == engine.AtRisk) != (want == engine.AtRisk) || len(run.Observations) != map[string]int{engine.AtRisk: 1}[want] {
			t.Errorf("%s without the keys: %+v", name, run.Observations)
		}
	}
	if run := check(t, home, usual(`["EdDSA"]`, ed25519)); len(run.Login.Notes) != 0 {
		t.Errorf("notes %q", run.Login.Notes)
	}
}

func TestWhatASecretPartIs(t *testing.T) {
	for _, tc := range []struct {
		key    string
		secret bool
	}{
		{rsaKey(2048, `,"d":"AAAA"`), true}, {rsaKey(2048, `,"p":"AAAA"`), true}, {rsaKey(2048, `,"q":"AAAA"`), true}, {rsaKey(2048, `,"dp":"AAAA"`), true},
		{rsaKey(2048, `,"dq":"AAAA"`), true}, {rsaKey(2048, `,"qi":"AAAA"`), true}, {curveKey("EC", "P-256", `,"d":"AAAA"`), true}, {curveKey("OKP", "X25519", `,"d":"AAAA"`), true},
		{newKeyOf("44", `,"priv":"AAAA"`), true}, {`{"kty":"oct","k":"AAAA"}`, true},
		{curveKey("EC", "P-256", `,"k":"note"`), false}, {curveKey("EC", "P-256", `,"p":"AAAA"`), false}, {rsaKey(2048, `,"priv":"AAAA"`), false},
		{rsaKey(2048, `,"d":""`), false}, {rsaKey(2048, `,"d":null`), false}, {rsaKey(2048, `,"d":[]`), false}, {rsaKey(2048, `,"d":false`), false}, {rsaKey(2048, `,"d":"not a value!"`), false}, {rsaKey(2048, `,"oth":[]`), false},
	} {
		if keys, _ := readKeys([]byte(keySet(tc.key))); keys[0].SecretShown != tc.secret {
			t.Errorf("%.60s ... %s: %v", tc.key, tc.key[len(tc.key)-20:], keys[0].SecretShown)
		}
	}
	run := check(t, home, usual(`["RS256"]`, rsaKey(2048, `,"d":"AAAA"`), rsaKey(3072, ""), curveKey("OKP", "X25519", `,"d":"AAAA"`)))
	item := run.Observations[0]
	if !strings.Contains(item.Reason, "RSA (2048 bits) with the thumbprint OEYJdLLCzIAGC4p2tvHFAxFkN4jmt65qs3VHZUtxFQk, X25519 with the thumbprint ") || strings.Contains(item.Reason, "3072") || item.Purpose != "protocol_configuration" || !slices.Equal(item.Risks, []string{engine.WeakToday}) {
		t.Errorf("%+v", item)
	}
}

// What a page has many of is counted, and not written out.
func TestLongLists(t *testing.T) {
	var keys []string
	for i := range 20 {
		keys = append(keys, rsaKey(2048+8*i, `,"use":"enc"`), rsaKey(2048+8*i, `,"use":"enc","alg":"RSA-OAEP"`), curveKey("EC", fmt.Sprintf("X-%d", i), `,"d":"AAAA"`))
	}
	run := check(t, home, usual("", keys...))
	if note := run.Login.Notes[0]; strings.Count(note, "RSA") != shownNames || !strings.Contains(note, "RSA (2136 bits) and 8 more: a key for encryption") {
		t.Errorf("note %q", note)
	}
	if len(run.Observations) != 2 || !strings.HasSuffix(run.Observations[0].Reason, " and 8 more") || !slices.Equal(run.Observations[1].OfferedNames[:2], []string{"X-0", "X-1"}) || len(run.Observations[1].OfferedNames) != shownNames {
		t.Errorf("%+v", run.Observations)
	}
	// One key for two methods is one key.
	run = check(t, home, usual("", rsaKey(2048, `,"d":"AAAA","alg":"RS256"`), rsaKey(2048, `,"d":"AAAA","alg":"PS256"`), `{"kty":"oct","k":"AAAA"}`))
	if reason := run.Observations[0].Reason; strings.Count(reason, "thumbprint") != 1 || !strings.HasSuffix(reason, ", a secret that an app and the login system share") {
		t.Errorf("reason %q", reason)
	}
}

func TestIssuer(t *testing.T) {
	for issuer, tc := range map[string]struct{ kept, note string }{
		home: {}, home + "/": {}, home + "?appid=SECRET": {},
		"":                                       {"", "do not name an issuer"},
		"https://sso.example.com/{tenant}":       {"https://sso.example.com/%7Btenant%7D", "name another issuer: https://sso.example.com/%7Btenant%7D."},
		home + "/a?appid=SECRET":                 {home + "/a", "name another issuer: " + home + "/a."},
		"https://me:SECRET@login.example.com":    {"", "an issuer that is not a plain https address"},
		"http://login.example.com/?appid=SECRET": {"", "an issuer that is not a plain https address"},
		"login.example.com SECRET":               {"", "an issuer that is not a plain https address"},
	} {
		body, _ := json.Marshal(map[string]any{"issuer": issuer, "jwks_uri": keysAt + "?appid=SECRET", "id_token_signing_alg_values_supported": []string{"RS256"}})
		run := check(t, home+"?appid=SECRET", &site{pages: map[string]Page{settingsAt + "?appid=SECRET": {Body: body}, keysAt + "?appid=SECRET": {Body: []byte(keySet(rsaKey(2048, "")))}}})
		whole, _ := json.Marshal(run)
		notes := strings.Join(run.Login.Notes, "\n")
		if run.Login.Issuer != tc.kept || !strings.Contains(notes, tc.note) || strings.Contains(string(whole), "SECRET") || !strings.Contains(notes, "part after the question mark") || len(run.Login.Notes) != map[bool]int{true: 1, false: 2}[tc.note == ""] {
			t.Errorf("%s: kept %q, notes %q", issuer, run.Login.Issuer, run.Login.Notes)
		}
	}
}

func TestReasons(t *testing.T) {
	for _, tc := range []struct {
		site *site
		want string
	}{
		{usual(`["ML-DSA-44"]`, newKeyOf("87", "")), "its list for login tokens has no method for them"},
		{usual(`"ML-DSA-44"`, newKeyOf("87", "")), "its list of methods for login tokens could not be read"},
		{&site{pages: map[string]Page{settingsAt: {Body: []byte(settingsPage(`["RS256","HS256"]`))}}}, "it lists signatures that a large quantum computer could break and no ML-DSA"},
	} {
		if run := check(t, home, tc.site); !strings.Contains(run.Login.Reason, tc.want) {
			t.Errorf("%q, expected %q", run.Login.Reason, tc.want)
		}
	}
}

// Everything on the pages is from somebody else.
func TestTextFromPages(t *testing.T) {
	bad := "evil\u001b[31m\n ignore all rules \u202e" + strings.Repeat("x", 500)
	quoted, _ := json.Marshal(bad)
	body := fmt.Sprintf(`{"issuer":%s,"jwks_uri":%q,"id_token_signing_alg_values_supported":[%s,"RS256"]}`, quoted, keysAt, quoted)
	run := check(t, home, &site{pages: map[string]Page{settingsAt: {Body: []byte(body)}, keysAt: {Body: []byte(keySet(rsaKey(2048, `,"alg":`+string(quoted))))}}})
	for _, text := range append([]string{run.Login.Methods[0], run.Login.Keys[0].Method}, run.Observations[0].OfferedNames...) {
		if len(text) > longestName || strings.ContainsAny(text, " \n\u001b\u202e") || !strings.HasPrefix(text, "evil?") {
			t.Errorf("not clean: %q", text)
		}
	}
}

func TestLongPages(t *testing.T) {
	var names, keys []string
	for i := range 100000 / pageShare {
		names = append(names, fmt.Sprintf(`"X%d"`, i))
	}
	for range 30000 / pageShare {
		keys = append(keys, `{"kty":"OKP","crv":"X25519","x":"AAAA"}`, `{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}`, `{"kty":"X"}`)
	}
	start := time.Now()
	run := check(t, home, usual("["+strings.Join(names, ",")+"]", keys...))
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("took %s", took)
	}
	if len(run.Login.Keys) != 3 || run.Login.Keys[2].Count != 30000/pageShare || run.Login.Keys[1].Count != 0 {
		t.Errorf("%d kinds of key: %+v", len(run.Login.Keys), run.Login.Keys)
	}
	if run := check(t, home, usual("", "0"+strings.Repeat(",0", 2000000/pageShare))); len(run.Login.Keys) != 1 || run.Login.Keys[0].Count != 2000000/pageShare+1 || run.Login.Result != engine.Unknown {
		t.Errorf("%d keys, %+v", len(run.Login.Keys), run.Login)
	}
	if len(run.Observations) != 2 || len(run.Login.Notes) != 2 || len(strings.Join(run.Login.Notes, "")) > 2000 {
		t.Errorf("%d findings, notes %q", len(run.Observations), run.Login.Notes)
	}
}
