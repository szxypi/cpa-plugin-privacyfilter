package main

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"github.com/rheodev/cpa-plugin-privacyfilter/internal/scan"
)

// Extra detectors covering Microsoft Security Utilities identifiable keys
// (CASK, Entra ID, Azure services, NuGet, SAS, connection strings), modern AI
// gateway keys, webhook URLs, prefixed cloud tokens with punctuation-safe
// boundaries, URI authority credentials, curl/database/cache CLI flags,
// quoted JSON/YAML secret fields, full PEM private key blocks, and allocated
// IPv6 host addresses.
//
// A single Aho-Corasick pass over the text gates every regex below, so clean
// fields pay no regex execution cost.

const (
	kwCASK = iota
	kwAAD7
	kwAAD8
	kwAzFu
	kwAzSe
	kwACR
	kwARm
	kwAEh
	kwASb
	kwAIoT
	kwAzCa
	kwAZEG
	kwASt
	kwACDb
	kwABa
	kwAMC
	kwAPIM
	kwNuGet
	kwAccountKey
	kwStorageKey
	kwSharedAccessKey
	kwSigEq
	kwDsasSecret
	kwSK
	kwXAI
	kwGSK
	kwAIza
	kwDapi
	kwLTAI
	kwHVS
	kwATATT3
	kwSlackWebhook
	kwTeamsWebhook
	kwSidekiq
	kwCurl
	kwSchemeSep
	kwMySQL
	kwMariaDB
	kwLongPass
	kwRedisCLI
	kwPassword
	kwPasswd
	kwPwd
	kwSecret
	kwAPIKey
	kwAPIKeyDash
	kwAPIKeyFlat
	kwToken
	kwPrivateKey
	kwPrivateKeyUnder
	kwPrivateKeyDash
	kwTotal
)

var extraKeywords = [kwTotal]string{
	kwCASK:            "jqqj9",
	kwAAD7:            "7q~",
	kwAAD8:            "8q~",
	kwAzFu:            "azfu",
	kwAzSe:            "azse",
	kwACR:             "+acr",
	kwARm:             "+arm",
	kwAEh:             "+aeh",
	kwASb:             "+asb",
	kwAIoT:            "aiot",
	kwAzCa:            "azca",
	kwAZEG:            "azeg",
	kwASt:             "+ast",
	kwACDb:            "acdb",
	kwABa:             "+aba",
	kwAMC:             "+amc",
	kwAPIM:            "apim",
	kwNuGet:           "oy2",
	kwAccountKey:      "accountkey",
	kwStorageKey:      "storagekey",
	kwSharedAccessKey: "sharedaccesskey",
	kwSigEq:           "sig=",
	kwDsasSecret:      "dsas_secret=",
	kwSK:              "sk-",
	kwXAI:             "xai-",
	kwGSK:             "gsk_",
	kwAIza:            "aiza",
	kwDapi:            "dapi",
	kwLTAI:            "ltai",
	kwHVS:             "hvs.",
	kwATATT3:          "atatt3",
	kwSlackWebhook:    "hooks.slack.com/",
	kwTeamsWebhook:    ".webhook.office.com/webhookb2/",
	kwSidekiq:         "contribsys.com",
	kwCurl:            "curl",
	kwSchemeSep:       "://",
	kwMySQL:           "mysql",
	kwMariaDB:         "mariadb",
	kwLongPass:        "--pass",
	kwRedisCLI:        "redis-cli",
	kwPassword:        "password",
	kwPasswd:          "passwd",
	kwPwd:             "pwd",
	kwSecret:          "secret",
	kwAPIKey:          "api_key",
	kwAPIKeyDash:      "api-key",
	kwAPIKeyFlat:      "apikey",
	kwToken:           "token",
	kwPrivateKey:      "private key",
	kwPrivateKeyUnder: "private_key",
	kwPrivateKeyDash:  "private-key",
}

var (
	extraMatcher = scan.NewKeywordMatcher(extraKeywords[:])
	extraHitPool = sync.Pool{
		New: func() any {
			buf := make([]bool, kwTotal)
			return &buf
		},
	}

	// Microsoft Security Utilities: Common Annotated Security Key (SEC101/200)
	// and Azure / Entra ID / NuGet identifiable secrets.
	reMSCASK    = regexp.MustCompile(`[A-Za-z0-9]{52}JQQJ9(?:9|D|H)[A-Za-z0-9][A-L][A-Za-z0-9]{16}[A-Za-z][A-Za-z0-9]{7}(?:[A-Za-z0-9]{2}==)?`)
	reMSAAD     = regexp.MustCompile(`[~.A-Za-z0-9_\-]{3}[78]Q~[~.A-Za-z0-9_\-]{31,34}`)
	reMSAzFu    = regexp.MustCompile(`[A-Za-z0-9_\-]{44}AzFu[A-Za-z0-9_\-]{5}[AQgw]==`)
	reMSAz52    = regexp.MustCompile(`[A-Za-z0-9+/]{42}(?:AzSe|\+ACR)[A-P][A-Za-z0-9+/]{5}`)
	reMSAz44    = regexp.MustCompile(`[A-Za-z0-9+/]{33}(?:\+ARm|\+AEh|\+ASb|AIoT|AzCa|AZEG)[A-P][A-Za-z0-9+/]{5}=`)
	reMSAz88    = regexp.MustCompile(`[A-Za-z0-9+/]{76}(?:\+ASt|ACDb|\+ABa|\+AMC|APIM)[A-Za-z0-9+/]{5}[AQgw]==`)
	reMSNuGet   = regexp.MustCompile(`(?i)\boy2[a-z2-7]{43}\b`)
	reMSConnKey = regexp.MustCompile(`(?i)\b(?:AccountKey|StorageKey|SharedAccessKey)\s*=\s*([A-Za-z0-9+/]{43,86}={1,2})`)
	reMSSASSig  = regexp.MustCompile(`(?i)(?:[?&;])(?:sig|dsas_secret)=([A-Za-z0-9%+/]{43,129}(?:=|%3d))`)

	// AI and LLM gateway API keys not covered by upstream Gitleaks rules.
	reAISKKey   = regexp.MustCompile(`\b(sk-(?:or-v1-[0-9a-f]{64}|[A-Za-z0-9_\-]{16,256}))\b`)
	reAIXAIKey  = regexp.MustCompile(`\b(xai-[A-Za-z0-9_\-]{32,128})\b`)
	reAIGroqKey = regexp.MustCompile(`\b(gsk_[A-Za-z0-9]{32,128})\b`)

	// High-value prefixed cloud/platform tokens with charset boundaries so URL
	// query params (?key=AIza...&foo=bar) and punctuation delimiters still match.
	reGCPKey         = regexp.MustCompile(`AIza[A-Za-z0-9_\-]{35}`)
	reDatabricksKey  = regexp.MustCompile(`dapi[0-9a-f]{32}(?:-\d)?`)
	reAlibabaAK      = regexp.MustCompile(`LTAI[A-Za-z0-9]{12,24}`)
	reVaultHVS       = regexp.MustCompile(`hvs\.[A-Za-z0-9_\-]{24,120}`)
	reAtlassianATATT = regexp.MustCompile(`ATATT3[A-Za-z0-9_\-=]{20,256}`)

	// Webhook and credentialed URL patterns narrowed to their secret segment.
	reSlackWebhook = regexp.MustCompile(`https?://hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9+/]{24,64})`)
	reTeamsWebhook = regexp.MustCompile(`https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/([a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12})`)
	reSidekiqURL   = regexp.MustCompile(`(?i)\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems|enterprise)\.contribsys\.com\b`)

	// curl authentication headers and basic-auth user flags regardless of flag
	// ordering relative to URLs or JSON -d payloads.
	reCurlAuthHeader = regexp.MustCompile(`\bcurl\b(?:[^\n]*?(?:\r?\n[^\n]*?){0,5})[ \t\n\r](?:-H|--header)(?:=|[ \t]{1,5})(?:\\?["'])(?i)(?:Authorization:[ \t]{0,5}(?:(?:Basic|Bearer|(?:Api-)?Token)[ \t]+)?|(?:X-(?:[a-z0-9]+-)?)?(?:Api-?)?(?:Key|Token):[ \t]{0,5})([^\s'"\\]{8,256})(?:\\?["'])`)
	reCurlAuthUser   = regexp.MustCompile(`\bcurl\b(?:[^\n]*?(?:\r?\n[^\n]*?){0,5})[ \t\n\r](?:-u|--user)(?:=|[ \t]{1,5})(?:"([^"\n]{3,256})"|'([^'\n]{3,256})'|\\"([^"\\\n]{3,256})\\"|([^\s'"\\;|&` + "`" + `]{3,256}))`)

	// URI authority (SEC101/127), database/cache CLI passwords, and quoted
	// JSON/YAML secret fields.
	reURIAuthority    = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9+.\-]{1,31}://([^/\s?'"<>()\[\],;]+)`)
	rePortQuery       = regexp.MustCompile(`^[0-9]{1,5}[?#]`)
	reMySQLCLI        = regexp.MustCompile(`\b(?:mysql(?:dump|admin|check|import|show)?|mariadb(?:-dump|-admin)?)\b[^\n;|&]*?\s-p(?:'([^'\n]{4,128})'|"([^"\n]{4,128})"|\\"([^"\\\n]{4,128})\\"|([^\s'"\\;|&)` + "`" + `]{4,128}))`)
	reLongPass        = regexp.MustCompile(`(?:^|\s)--pass(?:word)?(?:=|\s+)(?:'([^'\n]{4,128})'|"([^"\n]{4,128})"|\\"([^"\\\n]{4,128})\\"|([^\s'"\\;|&` + "`" + `\-][^\s'"\\;|&)` + "`" + `]{3,127}))`)
	reRedisCLI        = regexp.MustCompile(`\bredis-cli\b[^\n;|&]*?\s-a\s+(?:'([^'\n]{4,128})'|"([^"\n]{4,128})"|\\"([^"\\\n]{4,128})\\"|([^\s'"\\;|&` + "`" + `\-][^\s'"\\;|&)` + "`" + `]{3,127}))`)
	reConnPass        = regexp.MustCompile(`(?i)(?:^|[;&?])(?:password|pwd)\s*=\s*(?:'([^'\n]{4,128})'|"([^"\n]{4,128})"|([^;&\s'"\\)` + "`" + `]{4,128}))`)
	reQuotedKeySecret = regexp.MustCompile(`(?i)["'](?:[a-z0-9_.-]{0,32}[_.-])?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)["']\s*:\s*["']([^\s"'\n\\]{6,128})["']`)

	skKnownSubprefixes = []string{
		"proj-", "svcacct-", "admin-", "ant-api03-", "ant-admin01-", "ant-sid01-", "or-v1-", "live-",
	}
	dummyPasswords = map[string]bool{
		"password": true, "pass": true, "passwd": true, "secret": true,
		"changeme": true, "changeit": true, "example": true, "placeholder": true,
		"your_password": true, "your-password": true, "xxxx": true, "****": true,
		"true": true, "false": true, "null": true, "none": true,
	}
	gcpExampleKeys = map[string]bool{
		"AIzaSyabcdefghijklmnopqrstuvwxyz1234567": true,
		"AIzaSyAnLA7NfeLquW1tJFpx_eQCxoX-oo6YyIs": true,
		"AIzaSyCkEhVjf3pduRDt6d1yKOMitrUEke8agEM": true,
		"AIzaSyDMAScliyLx7F0NPDEJi1QmyCgHIAODrlU": true,
		"AIzaSyD3asb-2pEZVqMkmL6M9N6nHZRR_znhrh0": true,
		"AIzayDNSXIbFmlXbIE6mCzDLQAqITYefhixbX4A": true,
		"AIzaSyAdOS2zB6NCsk1pCdZ4-P6GBdi_UUPwX7c": true,
		"AIzaSyASWm6HmTMdYWpgMnjRBjxcQ9CKctWmLd4": true,
		"AIzaSyANUvH9H9BsUccjsu2pCmEkOPjjaXeDQgY": true,
		"AIzaSyA5_iVawFQ8ABuTZNUdcwERLJv_a_p4wtM": true,
		"AIzaSyA4UrcGxgwQFTfaI3no3t7Lt1sjmdnP5sQ": true,
		"AIzaSyDSb51JiIcB6OJpwwMicseKRhhrOq1cS7g": true,
		"AIzaSyBF2RrAIm4a0mO64EShQfqfd2AFnzAvvuU": true,
		"AIzaSyBcE-OOIbhjyR83gm4r2MFCu4MJmprNXsw": true,
		"AIzaSyB8qGxt4ec15vitgn44duC5ucxaOi4FmqE": true,
		"AIzaSyA8vmApnrHNFE0bApF4hoZ11srVL_n0nvY": true,
	}
)

func detectExtra(text string, skipTypes map[string]bool) []scan.Span {
	if len(text) < 6 {
		return nil
	}
	hitBuf := extraHitPool.Get().(*[]bool)
	hit := *hitBuf
	clear(hit)
	defer extraHitPool.Put(hitBuf)

	extraMatcher.Scan(text, hit)

	var spans []scan.Span
	if !skipTypes[typeKey] {
		spans = detectExtraKeys(text, hit, spans)
	}
	if !skipTypes[typeIP] && hasAtLeastTwoColons(text) {
		spans = detectIPv6(text, spans)
	}
	return spans
}

func detectExtraKeys(text string, hit []bool, spans []scan.Span) []scan.Span {
	addBounded := func(re *regexp.Regexp, leftCharset, rightCharset func(byte) bool, check func(string) bool) {
		for _, m := range re.FindAllStringIndex(text, -1) {
			if m[0] > 0 && leftCharset(text[m[0]-1]) {
				continue
			}
			if m[1] < len(text) && rightCharset(text[m[1]]) {
				continue
			}
			if check != nil && !check(text[m[0]:m[1]]) {
				continue
			}
			spans = append(spans, scan.Span{
				Start: m[0], End: m[1], ValueStart: m[0], ValueEnd: m[1],
				Label: "[密钥]", Source: scan.SourceRule, RuleIndex: -1,
			})
		}
	}
	addGroup := func(re *regexp.Regexp, check func(string) bool) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			start, end := firstMatchedGroup(m)
			if start < 0 || start >= end {
				continue
			}
			val := text[start:end]
			if check != nil && !check(val) {
				continue
			}
			spans = append(spans, scan.Span{
				Start: start, End: end, ValueStart: start, ValueEnd: end,
				Label: "[密钥]", Source: scan.SourceRule, RuleIndex: -1,
			})
		}
	}

	if hit[kwCASK] {
		addBounded(reMSCASK, isBase62Byte, isBase62Byte, nil)
	}
	if hit[kwAAD7] || hit[kwAAD8] {
		addBounded(reMSAAD, isAADLeftByte, isAADSecretByte, nil)
	}
	if hit[kwAzFu] {
		addBounded(reMSAzFu, isBase64URLByte, isBase64TokenByte, nil)
	}
	if hit[kwAzSe] || hit[kwACR] {
		addBounded(reMSAz52, isBase64BodyByte, isBase64TokenByte, nil)
	}
	if hit[kwARm] || hit[kwAEh] || hit[kwASb] || hit[kwAIoT] || hit[kwAzCa] || hit[kwAZEG] {
		addBounded(reMSAz44, isBase64BodyByte, isBase64TokenByte, nil)
	}
	if hit[kwASt] || hit[kwACDb] || hit[kwABa] || hit[kwAMC] || hit[kwAPIM] {
		addBounded(reMSAz88, isBase64BodyByte, isBase64TokenByte, nil)
	}
	if hit[kwNuGet] {
		addBounded(reMSNuGet, isBase62Byte, isBase62Byte, nil)
	}
	if hit[kwAccountKey] || hit[kwStorageKey] || hit[kwSharedAccessKey] {
		addGroup(reMSConnKey, plausibleSecretValue)
	}
	if hit[kwSigEq] || hit[kwDsasSecret] {
		addGroup(reMSSASSig, plausibleSecretValue)
	}
	if hit[kwSK] {
		addGroup(reAISKKey, plausibleSKKey)
	}
	if hit[kwXAI] {
		addGroup(reAIXAIKey, plausiblePrefixedKey)
	}
	if hit[kwGSK] {
		addGroup(reAIGroqKey, plausiblePrefixedKey)
	}
	if hit[kwAIza] {
		addBounded(reGCPKey, isBase64URLByte, isBase64URLByte, plausibleGCPKey)
	}
	if hit[kwDapi] {
		addBounded(reDatabricksKey, isBase62Byte, isBase62Byte, plausibleDatabricksKey)
	}
	if hit[kwLTAI] {
		addBounded(reAlibabaAK, isBase62Byte, isBase62Byte, plausibleAlibabaAK)
	}
	if hit[kwHVS] {
		addBounded(reVaultHVS, isBase64URLByte, isBase64URLByte, plausibleSecretValue)
	}
	if hit[kwATATT3] {
		addBounded(reAtlassianATATT, isBase64TokenByte, isBase64TokenByte, plausibleSecretValue)
	}
	if hit[kwSlackWebhook] {
		addGroup(reSlackWebhook, plausibleSecretValue)
	}
	if hit[kwTeamsWebhook] {
		addGroup(reTeamsWebhook, nil)
	}
	if hit[kwSidekiq] {
		addGroup(reSidekiqURL, nil)
	}
	if hit[kwCurl] {
		addGroup(reCurlAuthHeader, plausibleCurlHeaderToken)
		spans = detectCurlAuthUsers(text, spans)
	}
	if hit[kwSchemeSep] && strings.IndexByte(text, '@') >= 0 {
		spans = detectURICreds(text, spans)
	}
	if hit[kwMySQL] || hit[kwMariaDB] {
		addGroup(reMySQLCLI, plausiblePasswordArg)
	}
	if hit[kwLongPass] {
		addGroup(reLongPass, func(s string) bool { return plausiblePasswordArg(s) && !looksLikeCode(s) })
	}
	if hit[kwRedisCLI] {
		addGroup(reRedisCLI, plausiblePasswordArg)
	}
	if (hit[kwPassword] || hit[kwPwd]) && strings.IndexByte(text, '=') >= 0 {
		addGroup(reConnPass, func(s string) bool { return plausiblePasswordArg(s) && !looksLikeCode(s) })
	}
	if (hit[kwPassword] || hit[kwPasswd] || hit[kwPwd] || hit[kwSecret] ||
		hit[kwAPIKey] || hit[kwAPIKeyDash] || hit[kwAPIKeyFlat] || hit[kwToken] ||
		hit[kwPrivateKeyUnder] || hit[kwPrivateKeyDash]) &&
		strings.IndexByte(text, ':') >= 0 &&
		(strings.IndexByte(text, '"') >= 0 || strings.IndexByte(text, '\'') >= 0) {
		addGroup(reQuotedKeySecret, plausibleQuotedSecret)
	}
	if hit[kwPrivateKey] {
		spans = detectPEMPrivateKeys(text, spans)
	}
	return spans
}

// detectURICreds extracts the password segment from URI authority userinfo
// ("scheme://user:pass@host"). Bounding to the authority segment prevents a
// later '@' in a query string from swallowing the host and query, while taking
// the last '@' inside the authority keeps passwords containing '@' intact.
func detectURICreds(text string, spans []scan.Span) []scan.Span {
	for _, m := range reURIAuthority.FindAllStringSubmatchIndex(text, -1) {
		if len(m) < 4 || m[2] < 0 || m[2] >= m[3] {
			continue
		}
		authStart, authEnd := m[2], m[3]
		auth := text[authStart:authEnd]
		// Trim a URI fragment starting at '#' only when the text before '#'
		// already ends with "@<host>" (e.g. "@db.internal:5432#ops@corp.com"),
		// preserving passwords that contain both '@' and '#' such as "p@ss#123".
		for off := 0; off < len(auth); {
			rel := strings.IndexByte(auth[off:], '#')
			if rel < 0 {
				break
			}
			hash := off + rel
			before := auth[:hash]
			if prevAt := strings.LastIndexByte(before, '@'); prevAt >= 0 {
				host := before[prevAt+1:]
				if looksLikeURIHost(host) {
					auth = before
					break
				}
			}
			off = hash + 1
		}
		at := strings.LastIndexByte(auth, '@')
		if at < 0 {
			continue
		}
		userinfo := auth[:at]
		colon := strings.IndexByte(userinfo, ':')
		if colon < 0 {
			continue
		}
		if strings.IndexByte(userinfo[:colon], '=') >= 0 {
			continue
		}
		passStart := authStart + colon + 1
		passEnd := authStart + at
		if passEnd-passStart < 3 || passEnd-passStart > 128 {
			continue
		}
		if !plausiblePasswordArg(text[passStart:passEnd]) {
			continue
		}
		spans = append(spans, scan.Span{
			Start: passStart, End: passEnd, ValueStart: passStart, ValueEnd: passEnd,
			Label: "[密钥]", Source: scan.SourceRule, RuleIndex: -1,
		})
	}
	return spans
}

func detectCurlAuthUsers(text string, spans []scan.Span) []scan.Span {
	for _, m := range reCurlAuthUser.FindAllStringSubmatchIndex(text, -1) {
		start, end := firstMatchedGroup(m)
		if start < 0 || start >= end {
			continue
		}
		raw := text[start:end]
		colon := strings.IndexByte(raw, ':')
		if colon < 0 {
			continue
		}
		var secStart, secEnd int
		var ok bool
		if pass := raw[colon+1:]; len(pass) >= 3 {
			secStart, secEnd = start+colon+1, end
			ok = plausiblePasswordArg(pass) && !looksLikeCode(pass)
		} else if colon >= 8 {
			// Token-as-username form such as "curl -u ghp_xxx:".
			user := raw[:colon]
			secStart, secEnd = start, start+colon
			ok = plausibleSecretValue(user) && !looksLikeCode(user)
		}
		if !ok {
			continue
		}
		spans = append(spans, scan.Span{
			Start: secStart, End: secEnd, ValueStart: secStart, ValueEnd: secEnd,
			Label: "[密钥]", Source: scan.SourceRule, RuleIndex: -1,
		})
	}
	return spans
}

// detectPEMPrivateKeys locates full "-----BEGIN ... PRIVATE KEY-----" through
// "-----END ... PRIVATE KEY-----" blocks, including encrypted blocks whose
// header lines carry commas ("Proc-Type: 4,ENCRYPTED") and JSON-escaped blocks
// carrying literal "\n" line separators.
func detectPEMPrivateKeys(text string, spans []scan.Span) []scan.Span {
	const (
		beginPrefix = "-----BEGIN "
		endPrefix   = "-----END "
		dashes      = "-----"
		maxBlockLen = 32768
	)
	offset := 0
	for offset < len(text) {
		rel := strings.Index(text[offset:], beginPrefix)
		if rel < 0 {
			break
		}
		start := offset + rel
		headerAfter := start + len(beginPrefix)
		headerEnd := strings.Index(text[headerAfter:], dashes)
		if headerEnd < 0 || headerEnd > 64 {
			offset = headerAfter
			continue
		}
		label := text[headerAfter : headerAfter+headerEnd]
		if !strings.Contains(strings.ToUpper(label), "PRIVATE KEY") {
			offset = headerAfter + headerEnd + len(dashes)
			continue
		}
		bodyStart := headerAfter + headerEnd + len(dashes)
		limit := min(len(text), start+maxBlockLen)
		footerMarker := endPrefix + label + dashes
		footerRel := strings.Index(text[bodyStart:limit], footerMarker)
		if footerRel < 0 {
			offset = bodyStart
			continue
		}
		inner := text[bodyStart : bodyStart+footerRel]
		if strings.Contains(inner, beginPrefix) || len(inner) < 64 || !isValidPEMBody(inner) {
			offset = bodyStart
			continue
		}
		end := bodyStart + footerRel + len(footerMarker)
		spans = append(spans, scan.Span{
			Start: start, End: end, ValueStart: start, ValueEnd: end,
			Label: "[密钥]", Source: scan.SourceRule, RuleIndex: -1,
		})
		offset = end
	}
	return spans
}

// isValidPEMBody checks that a PEM/PGP block body consists of optional RFC 1421
// header lines ("Key: Value") followed by base64 payload lines, rejecting code
// snippets that merely mention BEGIN and END marker constants on the same page.
func isValidPEMBody(inner string) bool {
	if !strings.Contains(inner, "\n") && strings.Contains(inner, `\n`) {
		inner = strings.ReplaceAll(inner, `\r\n`, "\n")
		inner = strings.ReplaceAll(inner, `\n`, "\n")
	}
	inner = strings.Trim(inner, "\r\n")
	inHeaders := true
	base64Bytes := 0
	for _, rawLine := range strings.Split(inner, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			inHeaders = false
			continue
		}
		if inHeaders && strings.Contains(line, ":") {
			// RFC 1421 / OpenPGP armor header line ("Proc-Type: 4,ENCRYPTED").
			if strings.ContainsAny(line, `"'(){};<>`) {
				return false
			}
			continue
		}
		inHeaders = false
		for i := 0; i < len(line); i++ {
			if !isBase64TokenByte(line[i]) {
				return false
			}
			base64Bytes++
		}
	}
	return base64Bytes >= 48
}

func firstMatchedGroup(m []int) (int, int) {
	for g := 1; 2*g+1 < len(m); g++ {
		if m[2*g] >= 0 && m[2*g] < m[2*g+1] {
			return m[2*g], m[2*g+1]
		}
	}
	return -1, -1
}

func isBase62Byte(c byte) bool    { return isASCIILetter(c) || isDigit(c) }
func isBase64URLByte(c byte) bool { return isBase62Byte(c) || c == '_' || c == '-' }
func isBase64BodyByte(c byte) bool {
	return isBase62Byte(c) || c == '+' || c == '/' || c == '_' || c == '-'
}
func isBase64TokenByte(c byte) bool {
	return isBase64BodyByte(c) || c == '='
}
func isAADLeftByte(c byte) bool {
	return isBase64BodyByte(c) || c == '~' || c == '.'
}
func isAADSecretByte(c byte) bool {
	return isBase64TokenByte(c) || c == '~' || c == '.'
}

func plausiblePrefixedKey(s string) bool {
	if len(s) < 20 || isPlaceholderWord(s) || isRepeatedChar(s[4:]) {
		return false
	}
	hasLetter, hasDigit := false, false
	for i := 4; i < len(s); i++ {
		if isASCIILetter(s[i]) {
			hasLetter = true
		} else if isDigit(s[i]) {
			hasDigit = true
		}
	}
	return hasLetter && hasDigit && scan.Entropy(s[4:]) >= 2.8
}

func plausibleGCPKey(s string) bool {
	if gcpExampleKeys[s] || isPlaceholderWord(s) || isRepeatedChar(s[4:]) {
		return false
	}
	return scan.Entropy(s) >= 3.5
}

func plausibleDatabricksKey(s string) bool {
	if isPlaceholderWord(s) || isRepeatedChar(s[4:]) {
		return false
	}
	return scan.Entropy(s) >= 3.0
}

func plausibleAlibabaAK(s string) bool {
	if len(s) < 16 || isPlaceholderWord(s) || isRepeatedChar(s[4:]) {
		return false
	}
	hasLetter, hasDigit := false, false
	for i := 4; i < len(s); i++ {
		if isASCIILetter(s[i]) {
			hasLetter = true
		} else if isDigit(s[i]) {
			hasDigit = true
		}
	}
	return hasLetter && hasDigit && scan.Entropy(s) >= 2.5
}

func plausibleSecretValue(s string) bool {
	if len(s) < 8 || isPlaceholderWord(s) {
		return false
	}
	return scan.Entropy(s) >= 3.2
}

func plausibleCurlHeaderToken(s string) bool {
	if len(s) < 8 || isPlaceholderWord(s) || looksLikeCode(s) {
		return false
	}
	return scan.Entropy(s) >= 2.75
}

var secretRefPrefixes = []string{
	"arn:", "env:", "vault:", "ssm:", "file:", "ref:", "secret:", "classpath:",
	"kms:", "gcp:", "azure:", "op:", "s3:", "gs:",
}

func hasSecretRefPrefix(s string) bool {
	lower := strings.ToLower(s)
	for _, p := range secretRefPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func looksLikeURIHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	return strings.IndexByte(host, '.') > 0 || strings.IndexByte(host, ':') > 0
}

func plausibleQuotedSecret(s string) bool {
	if strings.Contains(s, "://") || hasSecretRefPrefix(s) ||
		looksLikeRelativePath(s) || looksLikeKebabIdent(s) {
		return false
	}
	if !plausiblePasswordArg(s) || looksLikeIdentifier(s) || looksLikeCode(s) {
		return false
	}
	return scan.Entropy(s) >= 2.5
}

func plausiblePasswordArg(s string) bool {
	if len(s) < 3 || isPlaceholderWord(s) {
		return false
	}
	if s[0] == '$' || strings.HasPrefix(s, "{{") || strings.HasPrefix(s, "%{") ||
		(s[0] == '<' && s[len(s)-1] == '>') ||
		(s[0] == '{' && s[len(s)-1] == '}') ||
		(s[0] == '%' && s[len(s)-1] == '%') {
		return false
	}
	if strings.IndexByte(s, '{') >= 0 && strings.IndexByte(s, '}') > strings.IndexByte(s, '{') {
		return false
	}
	if rePortQuery.MatchString(s) {
		return false
	}
	lower := strings.ToLower(s)
	if dummyPasswords[lower] {
		return false
	}
	// Reject repeated mask characters such as "********" or "xxxxxxxx".
	allSame := true
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			allSame = false
			break
		}
	}
	return !allSame
}

func plausibleSKKey(s string) bool {
	if !strings.HasPrefix(s, "sk-") || isPlaceholderWord(s) {
		return false
	}
	tail := s[3:]
	for _, sub := range skKnownSubprefixes {
		if strings.HasPrefix(tail, sub) {
			tail = tail[len(sub):]
			break
		}
	}
	if len(tail) < 16 {
		return false
	}
	hasUpper, hasLower, hasDigit, hasSep := false, false, false, false
	allHex := true
	for i := 0; i < len(tail); i++ {
		c := tail[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			if c > 'F' {
				allHex = false
			}
		case c >= 'a' && c <= 'z':
			hasLower = true
			if c > 'f' {
				allHex = false
			}
		case isDigit(c):
			hasDigit = true
		case c == '-' || c == '_':
			hasSep = true
			allHex = false
		default:
			allHex = false
		}
	}
	// 32+ hex keys (DeepSeek, DashScope, OpenRouter) have lower theoretical
	// max entropy (4.0 bits/byte) than base62 keys.
	if allHex && len(tail) >= 32 && hasDigit && (hasLower || hasUpper) {
		return scan.Entropy(tail) >= 3.0
	}
	// Reject CSS / UI class names such as "sk-fading-circle-dot" or "sk-item-1".
	if !hasUpper && hasSep {
		return false
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	return classes >= 2 && hasDigit && scan.Entropy(tail) >= 3.4
}

func isPlaceholderWord(s string) bool {
	upper := strings.ToUpper(s)
	for _, p := range []string{"REPLACE", "YOUR_", "YOUR-", "EXAMPLE", "PLACEHOLDER", "INSERT_", "XXXX", "TODO", "FIXME"} {
		if strings.Contains(upper, p) {
			return true
		}
	}
	return false
}

func hasAtLeastTwoColons(s string) bool {
	first := strings.IndexByte(s, ':')
	if first < 0 || first+1 >= len(s) {
		return false
	}
	return strings.IndexByte(s[first+1:], ':') >= 0
}

func isIPv6TokenByte(c byte) bool {
	return isHexByte(c) || c == ':' || c == '.'
}

// detectIPv6 finds allocated unicast IPv6 host addresses (global unicast
// 2000::/3 excluding RFC 3849 2001:db8::/32 documentation, unique-local
// fc00::/7, and link-local fe80::/10), validated with net/netip. Requiring an
// allocated scope avoids false positives on C++/Rust "::" identifiers and MAC
// addresses.
func detectIPv6(text string, spans []scan.Span) []scan.Span {
	i := 0
	for i < len(text) {
		if !isHexByte(text[i]) {
			i++
			continue
		}
		start := i
		colons := 0
		for i < len(text) && isIPv6TokenByte(text[i]) {
			if text[i] == ':' {
				colons++
			}
			i++
		}
		end := i
		// Trim a trailing sentence period or lone trailing colon ("fe80::1:").
		for end > start && (text[end-1] == '.') {
			end--
		}
		if end > start+2 && text[end-1] == ':' && text[end-2] != ':' {
			end--
			colons--
		}
		if colons < 2 || end-start < 6 {
			continue
		}
		cand := text[start:end]
		firstColon := strings.IndexByte(cand, ':')
		leftIdent := start > 0 && (isASCIILetter(text[start-1]) || isDigit(text[start-1]) || text[start-1] == '_')
		doubleColonPrefix := start >= 2 && text[start-1] == ':' && text[start-2] == ':'
		if leftIdent || firstColon != 4 {
			// Step past at most one "label:" prefix (e.g. "src:2001:...",
			// "ipv6:2001:...", "ca:2001:...") so an unspaced key name ending in
			// a hex letter does not hide the IPv6 address after the colon.
			if firstColon >= 0 && (start == 0 || text[start-1] != ':') {
				i = start + firstColon + 1
			}
			continue
		}
		if doubleColonPrefix {
			continue
		}
		if end < len(text) && (isASCIILetter(text[end]) || isDigit(text[end]) || text[end] == '_') {
			continue
		}
		addr, err := netip.ParseAddr(cand)
		if err != nil || !addr.Is6() || addr.Is4In6() || !isRedactedIPv6Scope(addr) {
			continue
		}
		spans = append(spans, scan.Span{
			Start: start, End: end, ValueStart: start, ValueEnd: end,
			Label: "[IP]", Source: scan.SourcePII, RuleIndex: -1,
		})
	}
	return spans
}

func isRedactedIPv6Scope(addr netip.Addr) bool {
	b := addr.As16()
	// Global unicast 2000::/3, excluding RFC 3849 documentation 2001:db8::/32.
	if (b[0] & 0xe0) == 0x20 {
		if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 {
			return false
		}
		return true
	}
	// Unique local fc00::/7.
	if (b[0] & 0xfe) == 0xfc {
		return true
	}
	// Link-local fe80::/10.
	if b[0] == 0xfe && (b[1]&0xc0) == 0x80 {
		return true
	}
	return false
}
