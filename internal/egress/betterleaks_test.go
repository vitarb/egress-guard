package egress

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Construct synthetic calls at runtime so the repository itself stays clean.
func loginFixture(function, principal, argument string) string {
	return fmt.Sprintf("%s(%s,%q)", function, principal, argument)
}

func TestLoginObjectPath(t *testing.T) {
	login := func(value string) string {
		return "manager=Login(name,\"" + value + "\")"
	}
	for _, tc := range []struct {
		input string
		want  int
	}{
		{login("/org/freedesktop/login1"), 0},
		{login("/org/freedesktop/login1-more"), 1},
		{login("F8k6GmwZ42tP1cJq"), 1},
		{login("/org/freedesktop/login1") + "\n" + login("F8k6GmwZ42tP1cJq"), 1},
	} {
		findings, err := scanBetterleaks(tc.input, "tests/wayland.py", "", ProfileCloudSession)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != tc.want || (tc.want == 1 && findings[0].RuleID != "secret.generic-password") {
			t.Errorf("expected %d password findings, got %+v", tc.want, findings)
		}
	}
}

func TestLoginObjectPathVariantsAndNearMisses(t *testing.T) {
	tok := "F8k6" + "GmwZ" + "42tP" + "1cJq"
	for _, tc := range []struct {
		name      string
		input     string
		wantCount int
		wantAmbig bool
	}{
		{"single-quoted exact", `manager=Login` + `(name,'/org/freedesktop/login1')`, 0, false},
		{"space before paren", `manager=Login ` + `(name,"/org/freedesktop/login1")`, 0, false},
		{"backtick exact", "manager=Login(name,`/org/freedesktop/login1`)", 0, false},
		{"valid seat subpath", loginFixture("Login", "name", "/org/freedesktop/login1/seat/seat0"), 0, false},
		{"valid session subpath", loginFixture("Login", "name", "/org/freedesktop/login1/session/_31"), 0, false},
		{"hyphen suffix near miss", loginFixture("Login", "name", "/org/freedesktop/login1-more"), 1, true},
		{"underscore suffix near miss", loginFixture("Login", "name", "/org/freedesktop/login1_more"), 1, true},
		{"trailing slash invalid", loginFixture("Login", "name", "/org/freedesktop/login1/"), 1, true},
		{"double slash invalid", loginFixture("Login", "name", "/org/freedesktop/login1//seat0"), 1, true},
		{"hyphen segment invalid", loginFixture("Login", "name", "/org/freedesktop/login1/seat-0"), 1, true},
		{"other dbus prefix", loginFixture("Login", "name", "/org/freedesktop/NetworkManager"), 1, true},
		{"lowercase login call", loginFixture("login", "name", "/org/freedesktop/login1"), 1, true},
		{"log_in call", loginFixture("log_in", "name", "/org/freedesktop/login1"), 1, true},
		{"authenticate call", loginFixture("authenticate", "user", "/org/freedesktop/login1"), 1, false},
		{"password assignment path", `password = ` + `"/org/freedesktop/login1"`, 1, false},
		{"uncorroborated token arg", loginFixture("Login", `name`, tok), 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanBetterleaks(tc.input, "tests/wayland.py", "", ProfileCloudSession)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != tc.wantCount {
				t.Fatalf("got %d findings (%+v), want %d", len(findings), findings, tc.wantCount)
			}
			if tc.wantCount == 1 {
				if findings[0].Action != ActionBlock {
					t.Errorf("got Action=%q, want %q", findings[0].Action, ActionBlock)
				}
				if findings[0].ambiguous != tc.wantAmbig {
					t.Errorf("got ambiguous=%v, want %v (rule=%s)", findings[0].ambiguous, tc.wantAmbig, findings[0].RuleID)
				}
			}
		})
	}
}

func TestCurlAuthHeaderPlaceholder(t *testing.T) {
	header := func(value string) string {
		return "curl -X POST https://example.test -H 'Authorization: Bearer " + value + "'"
	}
	for _, tc := range []struct {
		name, input string
		want        int
	}{
		{"Cloudflare Pages example", header("YOUR_API_TOKEN"), 0},
		{"lowercase example", header("your_api_token"), 0},
		{"literal token", header("F8k6GmwZ42tP1cJq"), 1},
		{"placeholder prefix", header("YOUR_API_TOKEN_F8k6GmwZ42tP1cJq"), 1},
		{"separate headers", header("YOUR_API_TOKEN") + "\n" + header("F8k6GmwZ42tP1cJq"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanBetterleaks(tc.input, "tool-output", "", ProfileCloudSession)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != tc.want || (tc.want == 1 && findings[0].RuleID != "secret.curl-auth-header") {
				t.Fatalf("expected %d curl header findings, got %+v", tc.want, findings)
			}
		})
	}
}

func TestCurlAuthHeaderTemplateFamilyAndNearMisses(t *testing.T) {
	tok := "F8k6" + "GmwZ" + "42tP" + "1cJq"
	header := func(value string) string {
		return "curl -X POST https://example.test -H 'Authorization: Bearer " + value + "'"
	}
	xapi := func(value string) string {
		return "curl -X POST https://example.test -H 'X-API-Key: " + value + "'"
	}
	for _, tc := range []struct {
		name  string
		input string
		want  int
	}{
		{"dashed api token", header("YOUR-API-TOKEN"), 0},
		{"your api key", header("YOUR_API_KEY"), 0},
		{"x-api-key template", xapi("YOUR_API_KEY"), 0},
		{"your access token", header("YOUR_ACCESS_TOKEN"), 0},
		{"your auth token", header("YOUR_AUTH_TOKEN"), 0},
		{"your bearer token", header("YOUR_BEARER_TOKEN"), 0},
		{"your personal access token", header("YOUR_PERSONAL_ACCESS_TOKEN"), 0},
		{"your secret key", header("YOUR_SECRET_KEY"), 0},
		{"your api token here", header("YOUR_API_TOKEN_HERE"), 0},
		{"replace with token", header("REPLACE_WITH_TOKEN"), 0},
		{"insert api key here", header("INSERT_API_KEY_HERE"), 0},
		{"placeholder token", header("PLACEHOLDER_TOKEN"), 0},
		{"token placeholder", header("TOKEN_PLACEHOLDER"), 0},
		{"example api token", header("EXAMPLE_API_TOKEN"), 0},
		{"replace me", header("REPLACE_ME"), 0},
		{"change me", header("CHANGE_ME"), 0},
		{"suffix token near miss", header("YOUR_API_TOKEN_" + tok), 1},
		{"suffix word near miss", header("YOUR_API_TOKEN_prod"), 1},
		{"suffix digit near miss", header("YOUR_API_TOKEN2"), 1},
		{"prefix substring near miss", header("prod_YOUR_API_TOKEN"), 1},
		{"dot suffix near miss", header("YOUR_API_TOKEN.extra"), 1},
		{"here with extra suffix", header("YOUR_API_TOKEN_HERE_1"), 1},
		{"x-api-key suffix near miss", xapi("YOUR_API_KEY_" + tok), 1},
		{"my token not exempt", header("MY_REAL_TOKEN"), 1},
		{"real token", header(tok), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanBetterleaks(tc.input, "tool-output", "", ProfileCloudSession)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != tc.want {
				t.Fatalf("got %d findings (%+v), want %d", len(findings), findings, tc.want)
			}
			if tc.want == 1 {
				if findings[0].RuleID != "secret.curl-auth-header" || findings[0].Action != ActionBlock || findings[0].ambiguous {
					t.Errorf("expected strong curl-auth-header block, got %+v", findings[0])
				}
			}
		})
	}
}

func TestCurlAuthHeaderServiceTemplateGrammar(t *testing.T) {
	tok := "F8k6" + "GmwZ" + "42tP" + "1cJq"
	header := func(value string) string {
		return "curl -X POST https://example.test -H 'Authorization: Bearer " + value + "'"
	}
	for _, tc := range []struct {
		name  string
		input string
		want  int
	}{
		// Exempt: bounded marker + <=3 alphabetic service words + noun.
		{"cloudflare token", header("YOUR_CLOUDFLARE_TOKEN"), 0},
		{"lowercase cloudflare token", header("your_cloudflare_token"), 0},
		{"dashed cloudflare token", header("YOUR-CLOUDFLARE-TOKEN"), 0},
		{"cloudflare api token", header("YOUR_CLOUDFLARE_API_TOKEN"), 0},
		{"generic service api key", header("YOUR_SERVICE_API_KEY"), 0},
		{"dashed service api key", header("YOUR-SERVICE-API-KEY"), 0},
		{"unlisted service api key", header("YOUR_STRIPE_API_KEY"), 0},
		{"three-word service token", header("YOUR_GITHUB_PERSONAL_ACCESS_TOKEN"), 0},
		{"three-word cloud api key", header("YOUR_GOOGLE_CLOUD_API_KEY"), 0},
		{"example marker service", header("EXAMPLE_CLOUDFLARE_TOKEN"), 0},
		{"replace-with service", header("REPLACE_WITH_CLOUDFLARE_TOKEN"), 0},
		{"service token here", header("YOUR_CLOUDFLARE_TOKEN_HERE"), 0},
		{"service api key here", header("YOUR_SERVICE_API_KEY_HERE"), 0},
		{"unmarked service here", header("CLOUDFLARE_TOKEN_HERE"), 0},
		{"unmarked service placeholder", header("SERVICE_API_KEY_PLACEHOLDER"), 0},
		// Blocked: real tokens, arbitrary prefix/suffix, digit or over-long segments.
		{"service token real suffix", header("YOUR_CLOUDFLARE_TOKEN_" + tok), 1},
		{"service token word suffix", header("YOUR_CLOUDFLARE_TOKEN_prod"), 1},
		{"service token digit suffix", header("YOUR_CLOUDFLARE_TOKEN2"), 1},
		{"service token prefix", header("prod_YOUR_CLOUDFLARE_TOKEN"), 1},
		{"service token dot suffix", header("YOUR_CLOUDFLARE_TOKEN.extra"), 1},
		{"real token as service segment", header("YOUR_" + tok + "_TOKEN"), 1},
		{"real token after service", header("YOUR_CLOUDFLARE_" + tok), 1},
		{"four intermediate words", header("YOUR_FOO_BAR_BAZ_QUX_TOKEN"), 1},
		{"overlong alphabetic service word", header("YOUR_ABCDEFGHIJKLMNOPQ_TOKEN"), 1},
		{"template-looking noun suffix key", header("YOUR_API_TOKEN_KEY"), 1},
		{"template-looking noun suffix secret", header("YOUR_API_TOKEN_SECRET"), 1},
		{"template-looking suffix after complete template", header("YOUR_CLOUDFLARE_TOKEN_PLACEHOLDER"), 1},
		{"template-looking suffix after here", header("YOUR_API_TOKEN_HERE_TOKEN"), 1},
		{"example with here suffix", header("EXAMPLE_API_TOKEN_HERE"), 1},
		{"service api key real suffix", header("YOUR_SERVICE_API_KEY_" + tok), 1},
		{"mixed template and real", header("YOUR_CLOUDFLARE_TOKEN") + "\n" + header(tok), 1},
		{"real token", header(tok), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanBetterleaks(tc.input, "tool-output", "", ProfileCloudSession)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != tc.want {
				t.Fatalf("got %d findings (%+v), want %d", len(findings), findings, tc.want)
			}
			if tc.want == 1 && (findings[0].RuleID != "secret.curl-auth-header" || findings[0].Action != ActionBlock || findings[0].ambiguous) {
				t.Errorf("expected strong curl-auth-header block, got %+v", findings[0])
			}
		})
	}
}

func TestBetterleaksAmbiguousClassification(t *testing.T) {
	tok := "F8k6" + "GmwZ" + "42tP" + "1cJq"
	apiKey := "xK9m" + "P2qR" + "7vL4" + "nW8t" + "Z3bC" + "6fH1" + "jD5s" + "A0yE"
	ghTok := "ghp_" + "9X7kM2pQ" + "4wL8nV1r" + "T6yB3cF5" + "hJ0dS9aZ" + "2uE4"

	for _, tc := range []struct {
		name      string
		input     string
		wantRule  string
		wantAmbig bool
	}{
		{"ambiguous Login(name, tok)", loginFixture("Login", `name`, tok), "secret.generic-password", true},
		{"ambiguous Login single quote", `manager=Login` + `(name,'` + tok + `')`, "secret.generic-password", true},
		{"ambiguous Login space", `manager=Login ` + `(name,"` + tok + `")`, "secret.generic-password", true},
		{"ambiguous Login backtick", "manager=Login" + "(name,`" + tok + "`)", "secret.generic-password", true},
		{"ambiguous login lowercase", loginFixture("login", `bus_name`, tok), "secret.generic-password", true},
		{"ambiguous log_in call", loginFixture("log_in", `dest`, tok), "secret.generic-password", true},
		{"ambiguous authenticate non-user", loginFixture("authenticate", `a`, tok), "secret.generic-password", true},
		{"ambiguous Login dbus bus literal", loginFixture("Login", `"org.freedesktop.login1"`, tok), "secret.generic-password", true},
		{"strong Login username arg", loginFixture("Login", `username`, tok), "secret.generic-password", false},
		{"strong Login userName camel arg", loginFixture("Login", `userName`, tok), "secret.generic-password", false},
		{"strong Login email literal arg", loginFixture("Login", `"alice@corp.test"`, tok), "secret.generic-password", false},
		{"strong authenticate user arg", loginFixture("authenticate", `user`, tok), "secret.generic-password", false},
		{"strong Login with nearby username", "username = \"alice\"\nLogin(name, \"" + tok + "\")", "secret.generic-password", false},
		{"strong password assignment", `password = "` + tok + `"`, "secret.generic-password", false},
		{"strong password json", fmt.Sprintf(`{"%s": %q}`, "password", tok), "secret.generic-password", false},
		{"strong password xml", fmt.Sprintf("<%[1]s>%[2]s</%[1]s>", "password", tok), "secret.generic-password", false},
		{"strong db_pw assignment", `db_pw = "` + tok + `"`, "secret.generic-password", false},
		{"strong generic api key", `api_key = "` + apiKey + `"`, "secret.generic-api-key", false},
		{"strong generic api token", `api_token = "` + apiKey + `"`, "secret.generic-api-key", false},
		{"strong credential uri", `postgres://appuser:` + tok + `@db.internal.test:5432/app`, "secret.generic-credential-uri", false},
		{"strong provider token in Login", loginFixture("Login", `name`, ghTok), "secret.github-pat", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanBetterleaks(tc.input, "app.py", "", ProfileCloudSession)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 {
				t.Fatalf("got %d findings (%+v), want 1", len(findings), findings)
			}
			f := findings[0]
			if f.RuleID != tc.wantRule || f.Action != ActionBlock || f.ambiguous != tc.wantAmbig {
				t.Errorf("got rule=%s action=%s ambiguous=%v, want rule=%s action=%s ambiguous=%v",
					f.RuleID, f.Action, f.ambiguous, tc.wantRule, ActionBlock, tc.wantAmbig)
			}
			// Wire contract check: unexported ambiguous field must never appear in JSON.
			raw, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "ambiguous") {
				t.Errorf("unexported ambiguous field leaked into JSON: %s", raw)
			}
		})
	}
}
