package scan

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"

	"github.com/BurntSushi/toml"
)

// Rule is one compiled gitleaks-style detection rule.
type Rule struct {
	ID          string
	Re          *regexp.Regexp
	Keywords    []string // lower-cased; empty means the rule always runs
	Entropy     float64
	SecretGroup int

	allowlists       []allowlist
	globalAllowlists []allowlist

	hasSubexp     bool
	keepFullValue bool
	// windowable marks rules whose matches are bounded around a keyword hit so
	// large texts can run the regex only on merged windows around AC matches.
	windowable bool
}

// tomlConfig is the subset of gitleaks.toml this scanner understands.
type tomlConfig struct {
	Allowlist  tomlAllowlist   `toml:"allowlist"`
	Allowlists []tomlAllowlist `toml:"allowlists"`
	Rules      []struct {
		ID          string          `toml:"id"`
		Regex       string          `toml:"regex"`
		Keywords    []string        `toml:"keywords"`
		Entropy     float64         `toml:"entropy"`
		SecretGroup int             `toml:"secretGroup"`
		Allowlist   *tomlAllowlist  `toml:"allowlist"`
		Allowlists  []tomlAllowlist `toml:"allowlists"`
	} `toml:"rules"`
}

// builtinRules mirror the fallback set used when no gitleaks.toml is supplied.
var builtinRules = []struct {
	id, pattern string
	keywords    []string
}{
	{"openai-key", `sk-(?:proj-)?[A-Za-z0-9_-]{20,}`, []string{"sk-"}},
	{"aws-access-key", `AKIA[0-9A-Z]{16}`, []string{"akia"}},
	{"github-token", `gh[pousr]_[A-Za-z0-9]{36,}`, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}},
	{"google-api-key", `AIza[0-9A-Za-z_-]{35}`, []string{"aiza"}},
	{"slack-token", `xox[baprs]-[0-9A-Za-z-]{10,}`, []string{"xox"}},
	{"jwt", `eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, []string{"eyj"}},
	{"private-key", `-----BEGIN[A-Z ]*PRIVATE KEY-----`, []string{"private key"}},
}

// nonWindowableRuleIDs lists rules whose keywords may sit far from the match
// or whose matches can span thousands of bytes across many lines.
var nonWindowableRuleIDs = map[string]bool{
	"airtable-personnal-access-token": true,
	"cloudflare-origin-ca-key":        true,
	"curl-auth-header":                true,
	"curl-auth-user":                  true,
	"facebook-access-token":           true,
	"facebook-page-access-token":      true,
	"flyio-access-token":              true,
	"jwt":                             true,
	"jwt-base64":                      true,
	"kubernetes-secret-yaml":          true,
	"nuget-config-password":           true,
	"private-key":                     true,
	"sourcegraph-access-token":        true,
	"1password-service-account-token": true,
}

// LoadRules compiles a gitleaks rule document. An empty document (or one whose
// rules all fail to compile) falls back to the built-in rule set, matching the
// behaviour of the upstream privacy-filter library. skipped counts rules whose
// regex is not valid RE2.
func LoadRules(document []byte, disabled []string) (rules []Rule, skipped int, err error) {
	if len(strings.TrimSpace(string(document))) == 0 {
		return builtins(disabled), 0, nil
	}
	var cfg tomlConfig
	if _, errDecode := toml.Decode(string(document), &cfg); errDecode != nil {
		return nil, 0, fmt.Errorf("parse gitleaks rules: %w", errDecode)
	}
	globalRaw := append([]tomlAllowlist{cfg.Allowlist}, cfg.Allowlists...)
	globalAllow := compileAllowlists(globalRaw)
	drop := disabledSet(disabled)
	for _, raw := range cfg.Rules {
		if raw.Regex == "" {
			continue
		}
		if drop[strings.ToLower(strings.TrimSpace(raw.ID))] {
			continue
		}
		re, errCompile := regexp.Compile(raw.Regex)
		if errCompile != nil {
			skipped++
			continue
		}
		keywords := make([]string, 0, len(raw.Keywords))
		for _, keyword := range raw.Keywords {
			if keyword == "" {
				continue
			}
			keywords = append(keywords, strings.ToLower(keyword))
		}
		var ruleAllow []allowlist
		if !strings.EqualFold(raw.ID, "aws-access-token") {
			rawAllow := raw.Allowlists
			if raw.Allowlist != nil {
				rawAllow = append([]tomlAllowlist{*raw.Allowlist}, rawAllow...)
			}
			ruleAllow = compileAllowlists(rawAllow)
		}
		keepFull, canWindow := analyzeRulePattern(raw.ID, raw.Regex, raw.SecretGroup, keywords)
		rules = append(rules, Rule{
			ID:               raw.ID,
			Re:               re,
			Keywords:         keywords,
			Entropy:          raw.Entropy,
			SecretGroup:      raw.SecretGroup,
			allowlists:       ruleAllow,
			globalAllowlists: globalAllow,
			hasSubexp:        re.NumSubexp() > 0,
			keepFullValue:    keepFull,
			windowable:       canWindow,
		})
	}
	if len(rules) == 0 {
		return builtins(disabled), skipped, nil
	}
	return rules, skipped, nil
}

// analyzeRulePattern inspects the parsed regex AST to determine whether:
//   - keepFullValue: sub-groups are named or repeated sub-patterns rather than
//     the full secret value (e.g. jwt-base64, microsoft-teams-webhook), so
//     ValueStart/ValueEnd must keep the full match.
//   - windowable: matches are bounded near keyword hits and contain no anchors
//     or dot-all constructs that break on sub-slices of large inputs.
func analyzeRulePattern(id, pattern string, secretGroup int, keywords []string) (keepFullValue, windowable bool) {
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false, false
	}
	hasNamedOrRepeatedCap := false
	hasBeginText := false
	hasDotAll := false
	var walk func(n *syntax.Regexp, inRepeat bool)
	walk = func(n *syntax.Regexp, inRepeat bool) {
		switch n.Op {
		case syntax.OpCapture:
			if n.Name != "" || inRepeat {
				hasNamedOrRepeatedCap = true
			}
		case syntax.OpBeginText:
			hasBeginText = true
		case syntax.OpAnyChar:
			hasDotAll = true
		case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
			for _, sub := range n.Sub {
				walk(sub, true)
			}
			return
		}
		for _, sub := range n.Sub {
			walk(sub, inRepeat)
		}
	}
	walk(ast, false)

	keepFullValue = secretGroup == 0 && hasNamedOrRepeatedCap
	windowable = len(keywords) > 0 && !nonWindowableRuleIDs[strings.ToLower(strings.TrimSpace(id))] &&
		!hasBeginText && !hasDotAll
	return keepFullValue, windowable
}

func builtins(disabled []string) []Rule {
	drop := disabledSet(disabled)
	out := make([]Rule, 0, len(builtinRules))
	for _, b := range builtinRules {
		if drop[b.id] {
			continue
		}
		re := regexp.MustCompile(b.pattern)
		keepFull, canWindow := analyzeRulePattern(b.id, b.pattern, 0, b.keywords)
		out = append(out, Rule{
			ID:            b.id,
			Re:            re,
			Keywords:      b.keywords,
			hasSubexp:     re.NumSubexp() > 0,
			keepFullValue: keepFull,
			windowable:    canWindow,
		})
	}
	return out
}

func disabledSet(disabled []string) map[string]bool {
	if len(disabled) == 0 {
		return nil
	}
	set := make(map[string]bool, len(disabled))
	for _, id := range disabled {
		if trimmed := strings.ToLower(strings.TrimSpace(id)); trimmed != "" {
			set[trimmed] = true
		}
	}
	return set
}
