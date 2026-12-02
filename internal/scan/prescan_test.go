package scan

import (
	"strings"
	"testing"
)

// gateSamples adds spacing / separator edge cases on top of the parity corpus,
// because the prescan gates are only safe if they are true necessary
// conditions of the regexes they replace.
func gateSamples(t testing.TB) []string {
	samples := parityCorpus(t)
	return append(samples,
		"token   :   hunter2secretvalue",
		"token\n\n\t: hunter2secretvalue",
		"API_KEY = AbCdEfGh12345678",
		"api key: AbCdEfGh12345678",
		"api-key:AbCdEfGh12345678",
		"apikey=AbCdEfGh12345678",
		"我的口令为：hunter2secretvalue",
		"密钥 = AbCdEfGh12345678",
		"ip 1.2.3.4 and 255.255.255.255 and 1.2.3 and 12.881",
		"版本 1.2.3.4 后面",
		"a"+strings.Repeat("b", 19),
		strings.Repeat("c", 20),
		strings.Repeat("d", 25)+"!"+strings.Repeat("e", 30),
	)
}

// TestPrescanTokenRunsMatchRegex proves the prescan reproduces
// reEntropyToken.FindAllStringIndex exactly, which is why the regex is gone.
func TestPrescanTokenRunsMatchRegex(t *testing.T) {
	s := newTestScanner(t)
	patHit := make([]bool, s.patterns)
	for _, sample := range gateSamples(t) {
		clear(patHit)
		sig := s.prescan(sample, patHit, nil)
		want := reEntropyToken.FindAllStringIndex(sample, -1)
		if len(want) != len(sig.tokenRuns) {
			t.Fatalf("run count %d != regex %d for %q", len(sig.tokenRuns), len(want), sample)
		}
		for i, m := range want {
			if sig.tokenRuns[i].start != m[0] || sig.tokenRuns[i].end != m[1] {
				t.Fatalf("run %d = [%d,%d), regex = [%d,%d) for %q",
					i, sig.tokenRuns[i].start, sig.tokenRuns[i].end, m[0], m[1], sample)
			}
		}
	}
}

// TestPrescanGatesAreNecessaryConditions checks that a closed gate always
// means the gated regex has nothing to find.
func TestPrescanGatesAreNecessaryConditions(t *testing.T) {
	s := newTestScanner(t)
	patHit := make([]bool, s.patterns)
	for _, sample := range gateSamples(t) {
		clear(patHit)
		sig := s.prescan(sample, patHit, nil)

		if !sig.hasAt && reEmail.MatchString(sample) {
			t.Fatalf("email gate closed but regex matches: %q", sample)
		}
		if !sig.hasIPv4 && reIPv4.MatchString(sample) {
			t.Fatalf("ipv4 gate closed but regex matches: %q", sample)
		}
		if !sig.hasContext && reContextSecret.MatchString(sample) {
			t.Fatalf("context gate closed but regex matches: %q", sample)
		}
		if sig.maxDigitRun < 11 && rePhoneCN.MatchString(sample) {
			t.Fatalf("phone gate closed but regex matches: %q", sample)
		}
		if sig.maxDigitRun < 13 && reBankCard.MatchString(sample) {
			t.Fatalf("bank card gate closed but regex matches: %q", sample)
		}
		if sig.maxDigitRun < 17 && reIDCard.MatchString(sample) {
			t.Fatalf("id card gate closed but regex matches: %q", sample)
		}
		for i := range s.rules {
			if s.ruleApplies(i, patHit) {
				continue
			}
			if s.rules[i].Re.MatchString(sample) {
				t.Fatalf("rule %s gated off but matches: %q", s.rules[i].ID, sample)
			}
		}
	}
}

// TestStrongSecretContextStraddlingKeyword is the regression test for the
// 2026-10-22 production crash (slice bounds out of range [33:30]).
//
// reSecretContext alternatives like "api[_\s-]?key" may contain a byte that is
// not part of the entropy-token charset. Such a keyword can start in the
// lookback window and end inside the candidate: here "api key" spans [0,7)
// while the candidate starts at 4, on the "k" of "key". The old code sliced
// region[7:4] and panicked. The keyword ends at or past the candidate start,
// so nothing separates the two; that is the empty-gap case, which the existing
// logic treats as strong context.
func TestStrongSecretContextStraddlingKeyword(t *testing.T) {
	const value = "Xk9Qm2Lp7Rt4Vw8Bn6Zc3"

	cases := []struct {
		name string
		text string
	}{
		{"api key", "api key" + value},
		{"access key", "access key" + value},
		{"api\ttab\tkey", "api\tkey" + value},
	}
	for _, c := range cases {
		start := strings.Index(c.text, "key")
		if start < 0 {
			t.Fatalf("%s: no candidate in %q", c.name, c.text)
		}
		if got := hasStrongSecretContext(c.text, start, len(c.text)); !got {
			t.Fatalf("%s: hasStrongSecretContext(%q, %d, %d) = false, want true",
				c.name, c.text, start, len(c.text))
		}
	}

	// The straddling keyword must also survive the full scanner path that
	// crashed in production, and still redact the value.
	scanner := newTestScanner(t)
	body := "config: api key" + value + "\n"
	got := scanner.Redact(body)
	if !got.Hit || got.Labels["[密钥]"] != 1 {
		t.Fatalf("straddling keyword body not redacted: hit=%v labels=%v (%q)",
			got.Hit, got.Labels, got.Redacted)
	}

	// A keyword far from the candidate, with letters in between, is still
	// weak context: the fix must not widen the strong-context rule.
	weak := "api key here now " + value
	start := strings.Index(weak, value)
	if hasStrongSecretContext(weak, start, len(weak)) {
		t.Fatalf("weak context misclassified as strong: %q", weak)
	}
}

func TestKeepFullValueForNamedAndRepeatedSubgroups(t *testing.T) {
	scanner := newTestScanner(t)
	// Base64-encoded JWT starting with ZXlKaGJHY2lPaU (named group (?P<alg>...)).
	b64JWT := "ZXlK" + "aGJHY2lPaU" + strings.Repeat("pXVCJ9LmV5S", 6) + "=="
	spans := scanner.Detect("payload=" + b64JWT + " end")
	found := false
	for _, sp := range spans {
		if sp.Rule == "jwt-base64" {
			found = true
			if got := ("payload=" + b64JWT + " end")[sp.ValueStart:sp.ValueEnd]; got != b64JWT {
				t.Fatalf("jwt-base64 narrowed to %q, want full token %q", got, b64JWT)
			}
		}
	}
	if !found {
		t.Fatalf("expected jwt-base64 span, got %+v", spans)
	}
}

func TestEnclosingLineSplitsEscapedNewlinesAndSingularRuleAllowlist(t *testing.T) {
	// Literal \n inside JSON-escaped text must separate lines so an import on
	// an earlier line does not allowlist a secret on a later line.
	secret := "Z9x8C7v6" + "B5n4M3k2" + "J1h0P4q5"
	escaped := `import { foo } from "bar"\nconst api_key = "` + secret + `"`
	start := strings.Index(escaped, secret)
	line := enclosingLine(escaped, start, start+len(secret))
	if strings.Contains(line, "import") {
		t.Fatalf("enclosingLine crossed escaped newline: %q", line)
	}

	// Custom TOML using singular [rules.allowlist] must be honoured.
	doc := `
[[rules]]
id = "custom-token"
regex = 'ctok_[A-Za-z0-9]{12}'
keywords = ["ctok_"]
[rules.allowlist]
stopwords = ["allowme"]
`
	rules, skipped, err := LoadRules([]byte(doc), nil)
	if err != nil || skipped != 0 || len(rules) != 1 {
		t.Fatalf("LoadRules failed: rules=%d skipped=%d err=%v", len(rules), skipped, err)
	}
	sc := New(rules, skipped)
	allowed := "ctok_" + "allowme12345"
	blocked := "ctok_" + "x9K2mP7qR4vW"
	for _, tc := range []struct {
		text string
		want bool
	}{
		{allowed, true},
		{blocked, false},
	} {
		spans := sc.Detect(tc.text)
		if len(spans) != 1 {
			t.Fatalf("expected 1 span for %q, got %+v", tc.text, spans)
		}
		if got := sc.Allowlisted(tc.text, spans[0], spans[0].ValueStart, spans[0].ValueEnd); got != tc.want {
			t.Fatalf("Allowlisted(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}

func TestDetectFilteredAndLargeWindowParity(t *testing.T) {
	scanner := newTestScanner(t)
	sample := "mail a@example.com tel 13800138000 ip 10.20.30.40 key " + "ghp_" + "016C7869C1AE4A4EBFDEE0A1CBF9C8B0EF37"
	noPII := scanner.DetectFiltered(sample, SkipAllPII)
	for _, sp := range noPII {
		if sp.Source == SourcePII {
			t.Fatalf("SkipAllPII still returned PII span: %+v", sp)
		}
	}
	noKeys := scanner.DetectFiltered(sample, SkipKeys)
	for _, sp := range noKeys {
		if sp.Source != SourcePII {
			t.Fatalf("SkipKeys still returned non-PII span: %+v", sp)
		}
	}
	if allSkipped := scanner.DetectFiltered(sample, SkipKeys|SkipAllPII); len(allSkipped) != 0 {
		t.Fatalf("expected empty result when everything skipped, got %+v", allSkipped)
	}

	// Sparse keyword hits in a >64KB payload must match upstream Redact byte-for-byte.
	var b strings.Builder
	filler := strings.Repeat("ordinary log line without secrets or markers here 012345\n", 1500)
	b.WriteString(filler)
	b.WriteString("export GITHUB_TOKEN=" + "ghp_" + "016C7869C1AE4A4EBFDEE0A1CBF9C8B0EF37\n")
	b.WriteString(filler)
	b.WriteString("export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE\n")
	large := b.String()
	ref := newUpstream(t)
	want := ref.Redact(large)
	got := scanner.Redact(large)
	if got.Redacted != want.Redacted || got.Count != want.Count {
		t.Fatalf("large sparse payload diverged: want count=%d got count=%d", want.Count, got.Count)
	}
}
