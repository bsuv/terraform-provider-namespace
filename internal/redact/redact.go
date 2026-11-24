package redact

import (
	"math/bits"
	"regexp"
	"strings"
)

const (
	tokenKeyPattern       = `(?:token|(?:bearer|id|session|access|refresh|partner|client|auth|tenant|workload|(?:nsc[_-]?)?oidc)[_-]?token|(?:nsc[_-]?)?token[_-]?spec(?:[_-]?file)?|trusted[_-]?jwt|jwt)`
	keyFieldKeyPattern    = `(?:(?:api|client|private|signing|secret|access)[_-]?key(?:[_-]?pem)?)`
	certFieldKeyPattern   = `(?:(?:client[_-]?)?cert(?:ificate)?(?:[_-]?pem)?)`
	secretFieldKeyPattern = `(?:client[_-]?secret|credentials?|secret|value[_-]?wo|new[_-]?value)`
	passFieldKeyPattern   = `(?:password|passphrase)`
)

var (
	privateKeyRegex                 = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9_-]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	certRegex                       = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9_-]+ )*CERTIFICATE-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )*CERTIFICATE-----`)
	beginPrivateKeyRegex            = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9_-]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	beginCertRegex                  = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9_-]+ )*CERTIFICATE-----`)
	pemBodyLineRegex                = regexp.MustCompile(`^(?:[A-Za-z0-9+/_\-]+={0,2}|(?:Version|Comment|Proc-Type|DEK-Info):.*)$`)
	pemBodyPrefixWithSuffixRegex    = regexp.MustCompile(`^([A-Za-z0-9+/_\-]{2,}={0,2})(?:[.,;!?)\]]+(?:\s|$)|\.\.\.)`)
	urlUserinfoRegex                = regexp.MustCompile(`(?i)((?:https?|grpcs?|ftp|wss?|socks5h?)://)([^\s/@?#"'<>]+)@`)
	tokenSpecObjectPrefixRegex      = compileDelimitedContainerPrefix(`(?:TF_VAR_)?(?:nsc[_-]?)?token[_-]?spec(?:[_-]?file)?`, `[ \t]*([:=])[ \t]*`, `\{`)
	redactedPlaceholderRegex        = regexp.MustCompile(`^\[REDACTED(?:[ _][A-Z_]+)*\]$`)
	redactedPlaceholderPrefixRegex  = regexp.MustCompile(`^\[REDACTED(?:[ _][A-Z_]+)*\]`)
	envVarObjectPrefixRegex         = regexp.MustCompile(`(?i)(NSC_TOKEN|NSC_OIDC_TOKEN|NSC_TOKEN_SPEC_FILE|NSC_TOKEN_SPEC|NSC_PARTNER_TOKEN|NSC_TRUSTED_JWT|NSC_TOKEN_FILE|CACHE_PASSWORD|GPG_PRIVATE_KEY|PASSPHRASE|TF_VAR_nsc_[A-Za-z0-9_]+)=\{`)
	envVarObjectPrefixAnchoredRegex = regexp.MustCompile(`^(?i)(?:NSC_TOKEN|NSC_OIDC_TOKEN|NSC_TOKEN_SPEC_FILE|NSC_TOKEN_SPEC|NSC_PARTNER_TOKEN|NSC_TRUSTED_JWT|NSC_TOKEN_FILE|CACHE_PASSWORD|GPG_PRIVATE_KEY|PASSPHRASE|TF_VAR_nsc_[A-Za-z0-9_]+)=\{`)
	envVarPrefixRegex               = regexp.MustCompile(`(?i)(NSC_TOKEN|NSC_OIDC_TOKEN|NSC_TOKEN_SPEC_FILE|NSC_TOKEN_SPEC|NSC_PARTNER_TOKEN|NSC_TRUSTED_JWT|NSC_TOKEN_FILE|CACHE_PASSWORD|GPG_PRIVATE_KEY|PASSPHRASE|TF_VAR_nsc_[A-Za-z0-9_]+)=`)

	mdAuthHeaderPrefixRegex            = regexp.MustCompile(`(?i)(authorization:\s*\[)(bearer|basic)([ \t]+)`)
	mdAuthNextKeyRegex                 = regexp.MustCompile(`^[ \t]+[A-Za-z0-9._-]+:\[`)
	authArrayPrefixRegex               = compileDelimitedContainerPrefix(`authorization`, `[ \t]*(:)[ \t]*`, `\[`)
	authHeaderRegex                    = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)(?:\[REDACTED(?:[ _][A-Z_]+)*\](?:[A-Za-z0-9_./+=-][^\s,;{}'"\\&\]]*)?|[^\s,;{}'"\\&\]]+)`)
	basicAuthorizationRegex            = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*basic\s+)(?:\[REDACTED(?:[ _][A-Z_]+)*\](?:[A-Za-z0-9_./+=-][^\r\n,;{}'"\\&\]]*)?|[^\r\n,;{}'"\\&\]]+)`)
	authBearerPrefixRegex              = regexp.MustCompile(`(?i)((authorization)\s*[:=]\s*bearer\s+)(\\*)(["'])`)
	authBasicPrefixRegex               = regexp.MustCompile(`(?i)((authorization)\s*[:=]\s*basic\s+)(\\*)(["'])`)
	quotedAuthPrefixRegex              = compileQuotedFieldPrefix(`authorization`, true)
	quotedAuthSchemePrefixRegex        = compileQuotedFieldPrefix(`authorization`, false)
	bearerValueRegex                   = regexp.MustCompile(`(?i)^(bearer\s+)`)
	basicValueRegex                    = regexp.MustCompile(`(?i)^(basic\s+)`)
	bearerTokenRegex                   = regexp.MustCompile(`(?i)(bearer\s+)(?:\[REDACTED(?:[ _][A-Z_]+)*\]|[a-zA-Z0-9_\-\.+/=]{20,})`)
	nsTokenRegex                       = regexp.MustCompile(`(?:nsct_|nscw_|nscu_|nsrt_|tok_|st_)(?:eyJ[a-zA-Z0-9_\-]+={0,2}\.[a-zA-Z0-9_\-]+={0,2}\.[a-zA-Z0-9_\-]+={0,2}|[a-zA-Z0-9_\-\.\+/]+={0,2})`)
	valueFromObjectPrefixRegex         = compileDelimitedContainerPrefix(`value_from|valueFrom`, `(?:[ \t]*(:)[ \t]*|[ \t]+)`, `\{`)
	injectObjectPrefixRegex            = compileDelimitedContainerPrefix(`inject`, `(?:[ \t]*(:)[ \t]*|[ \t]+)`, `\{`)
	headersArrayPrefixRegex            = compileDelimitedContainerPrefix(`headers`, `[ \t]*(:)[ \t]*`, `\[`)
	headersObjectPrefixRegex           = compileDelimitedContainerPrefix(`headers`, `(?:[ \t]*(:)[ \t]*|[ \t]+)`, `\{`)
	nonSecretContainerAnchoredRegex    = compileAnchoredDelimitedContainerPrefix(`labels|resource_attributes|resourceAttributes`, `(?:[ \t]*(:)[ \t]*|[ \t]+)`, `[\{\[]`)
	nonSecretSiblingPrefixRegex        = regexp.MustCompile(`(?i)^(?:(\\*)"(labels|resource_attributes|resourceAttributes)(\\*)"|(\\*)'(labels|resource_attributes|resourceAttributes)(\\*)'|(labels|resource_attributes|resourceAttributes))(?:[ \t]*:|[ \t]+\{)`)
	quotedValuePrefixRegex             = compileQuotedFieldPrefix(`value`, false)
	quotedStaticPrefixRegex            = compileQuotedFieldPrefix(`static`, false)
	jwtRegex                           = regexp.MustCompile(`(?:[A-Za-z0-9_-]+_)?eyJ[a-zA-Z0-9_\-]+={0,2}\.[a-zA-Z0-9_\-]+={0,2}\.[a-zA-Z0-9_\-]+={0,2}`)
	unquotedFieldValPattern            = `(?:\[REDACTED(?:[ _][A-Z_]+)*\](?:[A-Za-z0-9_./+=-][^\s,;{}'"\\&]*)?|\{[^\s,;{}'"\\&]*|[^\s,;{}'"\\&]+)`
	tokenSpecKeyOnlyRegex              = regexp.MustCompile(`(?i)^(?:nsc[_-]?)?token[_-]?spec(?:[_-]?file)?$`)
	tokenSpecObjectPrefixAnchoredRe    = regexp.MustCompile(`^(?i)(?:TF_VAR_)?(?:nsc[_-]?)?token[_-]?spec(?:[_-]?file)?[ \t]*[:=][ \t]*\{`)
	tokenSpecRedactedAnchoredRe        = regexp.MustCompile(`^(?i)(?:TF_VAR_)?(?:nsc[_-]?)?token[_-]?spec(?:[_-]?file)?[ \t]*[:=][ \t]*(?:\\*["'])?\[REDACTED(?:[ _][A-Z_]+)*\](?:\\*["'])?[ \t]*$`)
	tokenSpecRedactedItemPrefixRe      = regexp.MustCompile(`^(?i)(?:TF_VAR_)?(?:nsc[_-]?)?token[_-]?spec(?:[_-]?file)?[ \t]*[:=][ \t]*(?:\\*["'])?\[REDACTED(?:[ _][A-Z_]+)*\](?:\\*["'])?`)
	quotedPassPrefixRegex              = compileQuotedFieldPrefix(passFieldKeyPattern, false)
	unquotedPassRegex                  = regexp.MustCompile(`(?i)(` + passFieldKeyPattern + `[ \t]*[:=][ \t]*)` + unquotedFieldValPattern)
	quotedTokenPrefixRegex             = compileQuotedFieldPrefix(tokenKeyPattern, false)
	unquotedTokenFieldRegex            = regexp.MustCompile(`(?i)(` + tokenKeyPattern + `[ \t]*[:=][ \t]*)` + unquotedFieldValPattern)
	quotedKeyPrefixRegex               = compileQuotedFieldPrefix(keyFieldKeyPattern, false)
	unquotedKeyFieldRegex              = regexp.MustCompile(`(?i)(` + keyFieldKeyPattern + `[ \t]*[:=][ \t]*)` + unquotedFieldValPattern)
	quotedCertPrefixRegex              = compileQuotedFieldPrefix(certFieldKeyPattern, false)
	unquotedCertFieldRegex             = regexp.MustCompile(`(?i)(` + certFieldKeyPattern + `[ \t]*[:=][ \t]*)` + unquotedFieldValPattern)
	quotedSecretPrefixRegex            = compileQuotedFieldPrefix(secretFieldKeyPattern, false)
	unquotedSecretFieldRegex           = regexp.MustCompile(`(?i)(` + secretFieldKeyPattern + `[ \t]*[:=][ \t]*)` + unquotedFieldValPattern)
	logfmtQuotedSecretKeyNameRegex     = regexp.MustCompile(`(?i)^(?:authorization|` + passFieldKeyPattern + `|` + tokenKeyPattern + `|` + keyFieldKeyPattern + `|` + certFieldKeyPattern + `|` + secretFieldKeyPattern + `)$`)
	logfmtUnquotedSecretScalarKeyRegex = regexp.MustCompile(`(?i)^(?:` + passFieldKeyPattern + `|` + tokenKeyPattern + `|` + keyFieldKeyPattern + `|` + certFieldKeyPattern + `|` + secretFieldKeyPattern + `)$`)
	envVarOnlyKeyNameRegex             = regexp.MustCompile(`(?i)^(?:NSC_TOKEN|NSC_OIDC_TOKEN|NSC_TOKEN_SPEC_FILE|NSC_TOKEN_SPEC|NSC_PARTNER_TOKEN|NSC_TRUSTED_JWT|NSC_TOKEN_FILE|CACHE_PASSWORD|GPG_PRIVATE_KEY|TF_VAR_nsc_[A-Za-z0-9_]+)$`)
	quotedUsernamePrefixRegex          = compileQuotedFieldPrefix(`username`, false)
	unquotedUsernameRegex              = regexp.MustCompile(`(?i)(username[ \t]*[:=][ \t]*)(?:\[REDACTED(?:[ _][A-Z_]+)*\](?:[A-Za-z0-9_./+=-][^\s,;{}'"\\&]*)?|[^\s,;{}'"\\&]+)`)
)

func compileQuotedFieldPrefix(keyPattern string, requireQuotedKey bool) *regexp.Regexp {
	if requireQuotedKey {
		return regexp.MustCompile(`(?i)((?:\\*["'])(` + keyPattern + `)(?:\\*["'])[ \t]*[:=][ \t]*)(\\*)(["'])`)
	}
	return regexp.MustCompile(`(?i)((?:\\*["'])?(` + keyPattern + `)(?:\\*["'])?[ \t]*[:=][ \t]*)(\\*)(["'])`)
}

func compileDelimitedContainerPrefix(keyPattern, sepExpr, openDelim string) *regexp.Regexp {
	return regexp.MustCompile(
		`(?i)((?:(\\*)"(` + keyPattern + `)(\\*)"|(\\*)'(` + keyPattern + `)(\\*)'|(` + keyPattern + `))` + sepExpr + `)` + openDelim,
	)
}

func compileAnchoredDelimitedContainerPrefix(keyPattern, sepExpr, openDelim string) *regexp.Regexp {
	return regexp.MustCompile(
		`^(?i)((?:(\\*)"(` + keyPattern + `)(\\*)"|(\\*)'(` + keyPattern + `)(\\*)'|(` + keyPattern + `))` + sepExpr + `)` + openDelim,
	)
}

func symmetricQuoteBackslashes(openLen, closeLen int) (int, bool) {
	if openLen == closeLen {
		return openLen, true
	}
	if openLen > closeLen && (openLen-closeLen)%2 == 0 {
		return closeLen, true
	}
	minLen, maxLen := openLen, closeLen
	if closeLen < openLen {
		minLen, maxLen = closeLen, openLen
	}
	step := 2 * (minLen + 1)
	if (maxLen-minLen)%step == 0 {
		return minLen, true
	}
	return 0, false
}

type delimitedPrefixMatch struct {
	prefixStart int
	prefixEnd   int
	keyStart    int
	openIdx     int
	bs          string
	bsLen       int
	quote       string
	sep         string
	validQuotes bool
}

func extractDelimitedPrefixMatch(msg string, pos int, loc []int) delimitedPrefixMatch {
	var sep string
	if len(loc) > 19 && loc[18] != -1 && loc[19] != -1 {
		sep = msg[pos+loc[18] : pos+loc[19]]
	}
	m := delimitedPrefixMatch{
		prefixStart: pos + loc[2],
		prefixEnd:   pos + loc[3],
		openIdx:     pos + loc[1] - 1,
		sep:         sep,
		validQuotes: true,
	}
	switch {
	case loc[6] != -1:
		m.keyStart = pos + loc[6]
		m.quote = `"`
		openBS := msg[pos+loc[4] : pos+loc[5]]
		closeBS := msg[pos+loc[8] : pos+loc[9]]
		bsLen, ok := symmetricQuoteBackslashes(len(openBS), len(closeBS))
		m.validQuotes = ok
		m.bsLen = bsLen
		if ok && bsLen > 0 {
			m.bs = openBS[len(openBS)-bsLen:]
		}
	case loc[12] != -1:
		m.keyStart = pos + loc[12]
		m.quote = `'`
		openBS := msg[pos+loc[10] : pos+loc[11]]
		closeBS := msg[pos+loc[14] : pos+loc[15]]
		bsLen, ok := symmetricQuoteBackslashes(len(openBS), len(closeBS))
		m.validQuotes = ok
		m.bsLen = bsLen
		if ok && bsLen > 0 {
			m.bs = openBS[len(openBS)-bsLen:]
		}
	default:
		m.keyStart = pos + loc[16]
	}
	return m
}

// Secrets removes sensitive data (tokens, JWTs, private keys, certificates, passwords,
// URL credentials, and credential-like structured fields) from error strings, logs, and diagnostics.
func Secrets(msg string) string {
	msg = privateKeyRegex.ReplaceAllString(msg, "[REDACTED PRIVATE KEY]")
	msg = certRegex.ReplaceAllString(msg, "[REDACTED CERTIFICATE]")
	msg = redactTruncatedPEM(msg, beginPrivateKeyRegex, "[REDACTED PRIVATE KEY]")
	msg = redactTruncatedPEM(msg, beginCertRegex, "[REDACTED CERTIFICATE]")
	msg = urlUserinfoRegex.ReplaceAllString(msg, "${1}[REDACTED CREDENTIALS]@")
	msg = redactTokenSpecObjects(msg)
	msg = redactEnvVars(msg)
	msg = redactAuthArrays(msg)
	msg = redactMDAuthHeaders(msg)
	msg = redactQuotedFields(msg, authBearerPrefixRegex, constantRedaction("[REDACTED TOKEN]"))
	msg = redactQuotedFields(msg, authBasicPrefixRegex, constantRedaction("[REDACTED SECRET]"))
	msg = replacePrefixWithBoundary(msg, authHeaderRegex, "[REDACTED TOKEN]")
	msg = replacePrefixWithBoundary(msg, basicAuthorizationRegex, "[REDACTED SECRET]")
	msg = redactQuotedFields(msg, quotedAuthPrefixRegex, redactAuthValue)
	msg = redactQuotedFields(msg, quotedAuthSchemePrefixRegex, redactAuthSchemeValue)
	msg = replacePrefixWithBoundary(msg, bearerTokenRegex, "[REDACTED TOKEN]")
	msg = replaceConstantWithBoundary(msg, nsTokenRegex, "[REDACTED TOKEN]")
	msg = replaceConstantWithBoundary(msg, jwtRegex, "[REDACTED JWT]")
	msg = redactJSONSecretContainers(msg)
	msg = redactQuotedFields(msg, quotedPassPrefixRegex, constantRedaction("[REDACTED PASSWORD]"))
	msg = redactUnquotedContainerOrScalarFields(msg, unquotedPassRegex, "[REDACTED PASSWORD]", false)
	msg = redactQuotedFields(msg, quotedTokenPrefixRegex, redactQuotedTokenValue)
	msg = redactUnquotedContainerOrScalarFields(msg, unquotedTokenFieldRegex, "[REDACTED TOKEN]", true)
	msg = redactQuotedFields(msg, quotedKeyPrefixRegex, constantRedaction("[REDACTED PRIVATE KEY]"))
	msg = redactUnquotedContainerOrScalarFields(msg, unquotedKeyFieldRegex, "[REDACTED PRIVATE KEY]", false)
	msg = redactQuotedFields(msg, quotedCertPrefixRegex, constantRedaction("[REDACTED CERTIFICATE]"))
	msg = redactUnquotedContainerOrScalarFields(msg, unquotedCertFieldRegex, "[REDACTED CERTIFICATE]", false)
	msg = redactQuotedFields(msg, quotedSecretPrefixRegex, constantRedaction("[REDACTED SECRET]"))
	msg = redactUnquotedContainerOrScalarFields(msg, unquotedSecretFieldRegex, "[REDACTED SECRET]", false)
	return msg
}

// CredentialUsernames redacts structured username fields in credential-issuing RPC
// payloads (such as cache credential responses where username is schema-sensitive).
func CredentialUsernames(msg string) string {
	msg = redactQuotedFields(msg, quotedUsernamePrefixRegex, constantRedaction("[REDACTED SECRET]"))
	msg = replacePrefixWithBoundary(msg, unquotedUsernameRegex, "[REDACTED SECRET]")
	return msg
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func precedingBackslashCount(s string, idx int) int {
	count := 0
	for i := idx - 1; i >= 0 && s[i] == '\\'; i-- {
		count++
	}
	return count
}

func hexVal(b byte) (int, bool) {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0'), true
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10, true
	default:
		return 0, false
	}
}

func parseHex4(s string) (uint16, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var val uint16
	for i := 0; i < 4; i++ {
		d, ok := hexVal(s[i])
		if !ok {
			return 0, false
		}
		val = (val << 4) | uint16(d)
	}
	return val, true
}

func isJSONEscapeStartAt(s string, idx int) bool {
	if idx < 1 || idx >= len(s) {
		return false
	}
	switch s[idx] {
	case 'n', 'r', 't', 'b', 'f':
		return precedingBackslashCount(s, idx)%2 == 1
	case 'u':
		if idx+4 >= len(s) || precedingBackslashCount(s, idx)%2 != 1 {
			return false
		}
		_, ok := parseHex4(s[idx+1 : idx+5])
		return ok
	default:
		return false
	}
}

func isJSONEscapeEndAt(s string, idx int) bool {
	if idx < 1 || idx >= len(s) {
		return false
	}
	switch s[idx] {
	case 'n', 'r', 't', 'b', 'f':
		if precedingBackslashCount(s, idx)%2 == 1 {
			return true
		}
	}
	if idx >= 5 && s[idx-4] == 'u' && precedingBackslashCount(s, idx-4)%2 == 1 {
		if cp, ok := parseHex4(s[idx-3 : idx+1]); ok {
			if cp < 128 {
				return !isWordByte(byte(cp))
			}
			return true
		}
	}
	return false
}

// isJSONEscapeWordBoundary reports whether idx in s is a valid leading word boundary,
// treating JSON escape sequences (\n, \r, \t, \b, \f, and non-word \uXXXX) as
// boundaries while never treating the escape letter itself as a leading word character.
func isJSONEscapeWordBoundary(s string, idx int) bool {
	if idx < 0 || idx > len(s) {
		return false
	}
	if idx < len(s) && isJSONEscapeStartAt(s, idx) {
		return false
	}
	if idx == 0 {
		return true
	}
	if !isWordByte(s[idx-1]) {
		return true
	}
	return isJSONEscapeEndAt(s, idx-1)
}

func replaceAllWithBoundary(msg string, re *regexp.Regexp, fn func(msg string, pos int, loc []int) string) string {
	var out strings.Builder
	pos := 0
	for pos < len(msg) {
		loc := re.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		matchStart := pos + loc[0]
		matchEnd := pos + loc[1]
		if !isJSONEscapeWordBoundary(msg, matchStart) {
			nextPos := matchStart + 1
			if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		out.WriteString(msg[pos:matchStart])
		out.WriteString(fn(msg, pos, loc))
		if matchEnd <= pos {
			pos++
		} else {
			pos = matchEnd
		}
	}
	return out.String()
}

func replacePrefixWithBoundary(msg string, re *regexp.Regexp, marker string) string {
	return replaceAllWithBoundary(msg, re, func(s string, pos int, loc []int) string {
		if len(loc) < 4 || loc[2] == -1 || loc[3] == -1 {
			return marker
		}
		return s[pos+loc[2]:pos+loc[3]] + marker
	})
}

func replaceConstantWithBoundary(msg string, re *regexp.Regexp, marker string) string {
	return replaceAllWithBoundary(msg, re, func(string, int, []int) string {
		return marker
	})
}

func scanPEMLineEnd(msg string, start int) int {
	i := start
	for i < len(msg) {
		ch := msg[i]
		if ch == '\r' || ch == '\n' || ch == '"' || ch == '\'' {
			break
		}
		if ch == '\\' {
			j := i
			for j < len(msg) && msg[j] == '\\' {
				j++
			}
			if j < len(msg) && (msg[j] == '"' || msg[j] == '\'' || msg[j] == 'n' || msg[j] == 'r') {
				break
			}
			i = j
			continue
		}
		i++
	}
	return i
}

func pemLineSeparatorLen(msg string, idx int) int {
	if idx >= len(msg) {
		return 0
	}
	if msg[idx] == '\r' && idx+1 < len(msg) && msg[idx+1] == '\n' {
		return 2
	}
	if msg[idx] == '\n' {
		return 1
	}
	if msg[idx] != '\\' {
		return 0
	}
	k := 0
	for idx+k < len(msg) && msg[idx+k] == '\\' {
		k++
	}
	if idx+k >= len(msg) {
		return 0
	}
	switch msg[idx+k] {
	case 'n':
		return k + 1
	case 'r':
		next := idx + k + 1
		if next+k < len(msg) && msg[next+k] == 'n' {
			for m := 0; m < k; m++ {
				if msg[next+m] != '\\' {
					return 0
				}
			}
			return 2*k + 2
		}
	}
	return 0
}

func redactTruncatedPEM(msg string, beginRe *regexp.Regexp, marker string) string {
	var out strings.Builder
	pos := 0
	for pos < len(msg) {
		loc := beginRe.FindStringIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		matchStart := pos + loc[0]
		end := pos + loc[1]
		out.WriteString(msg[pos:matchStart])

		// Consume any trailing characters on the BEGIN line itself (stopping before quote, escaped quote, or newline).
		end = scanPEMLineEnd(msg, end)

		// Consume subsequent whole PEM body lines (base64/armor headers) without eating
		// unrelated lines such as KEY=value assignments or surrounding JSON framing.
		for end < len(msg) {
			sepLen := pemLineSeparatorLen(msg, end)
			if sepLen == 0 {
				break
			}
			lineStart := end + sepLen
			lineEnd := scanPEMLineEnd(msg, lineStart)
			trimmed := strings.TrimSpace(msg[lineStart:lineEnd])
			if trimmed == "" {
				break
			}
			if !pemBodyLineRegex.MatchString(trimmed) {
				if loc := pemBodyPrefixWithSuffixRegex.FindStringSubmatchIndex(trimmed); loc != nil && !isAllDigits(strings.TrimRight(trimmed[loc[2]:loc[3]], "=")) {
					wsOffset := len(msg[lineStart:lineEnd]) - len(strings.TrimLeft(msg[lineStart:lineEnd], " \t"))
					end = lineStart + wsOffset + loc[3]
				}
				break
			}
			end = lineEnd
		}

		out.WriteString(marker)
		pos = end
	}
	return out.String()
}

func constantRedaction(marker string) func(string) string {
	return func(string) string {
		return marker
	}
}

func redactAuthValue(val string) string {
	if scheme := bearerValueRegex.FindStringSubmatch(val); len(scheme) == 2 {
		return scheme[1] + "[REDACTED TOKEN]"
	}
	if scheme := basicValueRegex.FindStringSubmatch(val); len(scheme) == 2 {
		return scheme[1] + "[REDACTED SECRET]"
	}
	return "[REDACTED TOKEN]"
}

func redactAuthSchemeValue(val string) string {
	if scheme := bearerValueRegex.FindStringSubmatch(val); len(scheme) == 2 {
		return scheme[1] + "[REDACTED TOKEN]"
	}
	if scheme := basicValueRegex.FindStringSubmatch(val); len(scheme) == 2 {
		return scheme[1] + "[REDACTED SECRET]"
	}
	return val
}

func redactQuotedTokenValue(val string) string {
	trimmed := strings.TrimSpace(val)
	if redactedPlaceholderRegex.MatchString(trimmed) {
		return val
	}
	return "[REDACTED TOKEN]"
}

func findMDAuthHeaderEnd(s string, valStart int) (int, bool) {
	firstBracket := -1
	depth := 0
	scanStart := valStart
	if loc := redactedPlaceholderPrefixRegex.FindStringIndex(s[valStart:]); loc != nil {
		scanStart = valStart + loc[1]
	}
	for i := scanStart; i < len(s); i++ {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			break
		}
		if ch == '[' {
			if loc := redactedPlaceholderPrefixRegex.FindStringIndex(s[i:]); loc != nil {
				i += loc[1] - 1
				continue
			}
			depth++
			continue
		}
		if ch != ']' {
			continue
		}
		if depth > 0 {
			depth--
			continue
		}
		if i == valStart {
			if i+1 >= len(s) || s[i+1] == '\r' || s[i+1] == '\n' || s[i+1] == ']' || mdAuthNextKeyRegex.MatchString(s[i+1:]) {
				return 0, false
			}
			switch s[i+1] {
			case ' ', '\t', '"', '\'', '\\', ',', ';', ')', '}':
				return 0, false
			}
			continue
		}
		if firstBracket == -1 {
			firstBracket = i
		}
		if i+1 >= len(s) || s[i+1] == '\r' || s[i+1] == '\n' {
			return i, true
		}
		if s[i+1] == ']' {
			if i+2 < len(s) && mdAuthNextKeyRegex.MatchString(s[i+2:]) {
				continue
			}
			return i, true
		}
		if mdAuthNextKeyRegex.MatchString(s[i+1:]) {
			return i, true
		}
		switch s[i+1] {
		case ' ', '\t', '"', '\'', '\\', ',', ';', ')', '}':
			return i, true
		}
	}
	if firstBracket != -1 {
		return firstBracket, true
	}
	return 0, false
}

type openFrameContext uint8

const (
	openCtxOther openFrameContext = iota
	openCtxProseStart
	openCtxListElem
	openCtxDictKey
	openCtxDictVal
	openCtxLogfmtEq
)

type containerStackEntry struct {
	frameDepth  int
	openCh      byte
	openIdx     int
	inQuotedVal bool
	valQuote    byte
	valEff      int
}

type quoteStackFrame struct {
	quote        byte
	bsLen        int
	openPos      int
	ctx          openFrameContext
	containerIdx int
}

type elemTailKey struct {
	pos   int
	end   int
	flags uint8
	quote byte
	bsLen int
}

type outerTailKey struct {
	pos      int
	boundEnd int
	quote    byte
	bsLen    int
}

type logfmtTailKey struct {
	pos        int
	boundEnd   int
	quote      byte
	bsLen      int
	framesMask uint64
}

type quoteFrameKey struct {
	quote byte
	bsLen int
}

type closeCacheEntry struct {
	scanStart int
	closeIdx  int
	valid     bool
}

type closeCachePair struct {
	cur    closeCacheEntry
	ahead  closeCacheEntry
	ahead2 closeCacheEntry
}

type colonCacheKey struct {
	qIdx     int
	openPos  int
	boundEnd int
	quote    byte
	bsLen    int
}

type simpleContainerCache struct {
	lastScanEnd     int
	overlapCount    int
	precomputed     bool
	precomputedFrom int
	matchEnd        map[int]int
}

type colonKeyContext uint8

const (
	colonKeyOther colonKeyContext = iota
	colonKeyDict
	colonKeyProseStart
)

type lineQuoteParityTracker struct {
	scanIdx                        int
	bsCount                        int
	lineStart                      int
	cachedLineEnd                  int
	frames                         []quoteStackFrame
	containers                     []containerStackEntry
	closeCache                     map[quoteFrameKey]closeCachePair
	colonCache                     map[colonCacheKey]bool
	bsEndCache                     map[int]int
	containerCache                 map[byte]*simpleContainerCache
	noQuoteCloseCache              map[unclosedQuoteKey]int
	lineQuoteCount                 map[quoteFrameKey][]int32
	lineQuoteMaskComputed          bool
	lineQuoteAnyMask               uint64
	lineQuoteDupMask               uint64
	elemTailCache                  map[elemTailKey]bool
	outerTailCache                 map[outerTailKey]bool
	logfmtTailCache                map[logfmtTailKey]bool
	allowTruncatedContainerSibling bool
	implicitOpenBrace              bool
	allowLeadingComma              bool
	strippedDictCursor             int
	strippedDictFailed             bool
	strippedOuterQuote             byte
	strippedOuterBsLen             int
}

func isApostropheTokenDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '\v', '\f',
		'"', '\\',
		',', ';', ':', '(', ')', '[', ']', '{', '}', '<', '>':
		return true
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isValidApostropheSuffix(left, right string) bool {
	switch right {
	case "s", "t", "d", "m", "re", "ve", "ll":
		return true
	case "S", "T", "D", "M", "RE", "VE", "LL":
		for i := 0; i < len(left); i++ {
			if left[i] >= 'a' && left[i] <= 'z' {
				return false
			}
		}
		return true
	}
	// Surname apostrophes such as O'Brien, D'Angelo, L'Enfant.
	if (left == "O" || left == "D" || left == "L") && len(right) >= 3 &&
		right[0] >= 'A' && right[0] <= 'Z' {
		for i := 1; i < len(right); i++ {
			if right[i] < 'a' || right[i] > 'z' {
				return false
			}
		}
		return true
	}
	return false
}

func isIntraWordApostrophe(s string, i int) bool {
	if i <= 0 || i+1 >= len(s) || s[i] != '\'' {
		return false
	}
	if (!isASCIIAlpha(s[i-1]) && (s[i-1] < '0' || s[i-1] > '9')) || !isASCIIAlpha(s[i+1]) {
		return false
	}
	lWordStart := i
	for lWordStart > 0 && isWordByte(s[lWordStart-1]) {
		if !isASCIIAlpha(s[lWordStart-1]) {
			// Allow digits in contractions like 1990's, reject '_' (e.g. foo_bar'baz).
			if s[lWordStart-1] < '0' || s[lWordStart-1] > '9' {
				return false
			}
		}
		lWordStart--
	}
	rWordEnd := i + 1
	for rWordEnd < len(s) && isWordByte(s[rWordEnd]) {
		if !isASCIIAlpha(s[rWordEnd]) {
			return false
		}
		rWordEnd++
	}
	if !isValidApostropheSuffix(s[lWordStart:i], s[i+1:rWordEnd]) {
		return false
	}
	// Scan remainder of non-whitespace/non-delimiter token for any other '\'' or trailing operators.
	for l := lWordStart - 1; l >= 0 && !isApostropheTokenDelim(s[l]); l-- {
		if s[l] == '\'' {
			return false
		}
	}
	for r := rWordEnd; r < len(s) && !isApostropheTokenDelim(s[r]); r++ {
		if s[r] == '\'' {
			return false
		}
		// Allow trailing sentence punctuation ('.', '!', '?') only at token end.
		if (s[r] == '.' || s[r] == '!' || s[r] == '?') &&
			(r+1 >= len(s) || isApostropheTokenDelim(s[r+1])) {
			continue
		}
		return false
	}
	return true
}

func isValidListElemEnd(s string, minIdx, endIdx int) bool {
	if endIdx < minIdx {
		return false
	}
	ch := s[endIdx]
	if ch == '"' || ch == '\'' || ch == '}' || ch == ']' || (ch >= '0' && ch <= '9') {
		return true
	}
	for _, kw := range []string{"true", "false", "null"} {
		kStart := endIdx - len(kw) + 1
		if kStart >= minIdx && s[kStart:endIdx+1] == kw {
			if kStart == minIdx || !isWordByte(s[kStart-1]) {
				return true
			}
		}
	}
	return false
}

func hasQuotedKeyBeforeColon(s string, floor, colonIdx int) bool {
	k := colonIdx - 1
	for k >= floor && (s[k] == ' ' || s[k] == '\t') {
		k--
	}
	if k < floor || (s[k] != '"' && s[k] != '\'') {
		return false
	}
	q := s[k]
	closeB := 0
	for k-1-closeB >= floor && s[k-1-closeB] == '\\' {
		closeB++
	}
	closeEff := effectiveQuoteBSLen(closeB)
	if closeEff != closeB {
		return false
	}
	for i := k - closeB - 1; i >= floor; i-- {
		if s[i] == '\r' || s[i] == '\n' {
			return false
		}
		if s[i] != q {
			continue
		}
		openB := 0
		for i-1-openB >= floor && s[i-1-openB] == '\\' {
			openB++
		}
		if effectiveQuoteBSLen(openB) != closeEff {
			continue
		}
		if q == '\'' && openB == 0 && i > floor && i+1 < k && isIntraWordApostrophe(s, i) {
			continue
		}
		m := i - openB - 1
		for m >= floor && (s[m] == ' ' || s[m] == '\t') {
			m--
		}
		return m < floor || s[m] == '{' || s[m] == ','
	}
	return false
}

func hasQuotedKeyBeforeEq(s string, floor, k int) bool {
	if k < floor || (s[k] != '"' && s[k] != '\'') {
		return false
	}
	q := s[k]
	closeB := 0
	for k-1-closeB >= floor && s[k-1-closeB] == '\\' {
		closeB++
	}
	closeEff := effectiveQuoteBSLen(closeB)
	if closeEff != closeB {
		return false
	}
	keyEnd := k - closeB
	for i := keyEnd - 1; i >= floor; i-- {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			return false
		}
		if ch == q {
			openB := 0
			for i-1-openB >= floor && s[i-1-openB] == '\\' {
				openB++
			}
			if effectiveQuoteBSLen(openB) != closeEff {
				continue
			}
			if q == '\'' && openB == 0 && i > floor && i+1 < k && isIntraWordApostrophe(s, i) {
				continue
			}
			return i+1 < keyEnd
		}
		if !isWordByte(ch) && ch != '-' && ch != '.' {
			return false
		}
	}
	return false
}

func (t *lineQuoteParityTracker) classifyNewFrameContext(msg string, effBS, openPos int) (openFrameContext, int) {
	frameIdx := len(t.frames)
	openDelimStart := openPos - effBS
	if openDelimStart < t.lineStart || precedingBackslashCount(msg, openPos) != effBS {
		return openCtxOther, -1
	}
	outerFloor := t.lineStart
	if frameIdx > 0 && t.frames[frameIdx-1].openPos+1 > outerFloor {
		outerFloor = t.frames[frameIdx-1].openPos + 1
	}

	cStackIdx := -1
	if n := len(t.containers); n > 0 && t.containers[n-1].frameDepth == frameIdx {
		cStackIdx = n - 1
	}

	j := openDelimStart - 1
	for j >= outerFloor && (msg[j] == ' ' || msg[j] == '\t') {
		j--
	}
	if j < outerFloor || msg[j] == '\r' || msg[j] == '\n' {
		return openCtxProseStart, cStackIdx
	}

	switch msg[j] {
	case '[':
		if cStackIdx != -1 && t.containers[cStackIdx].openCh == '[' && t.containers[cStackIdx].openIdx == j {
			return openCtxListElem, cStackIdx
		}
	case '{':
		if cStackIdx != -1 && t.containers[cStackIdx].openCh == '{' && t.containers[cStackIdx].openIdx == j {
			return openCtxDictKey, cStackIdx
		}
	case ',':
		if cStackIdx != -1 {
			c := t.containers[cStackIdx]
			switch c.openCh {
			case '[':
				k := j - 1
				for k > c.openIdx && (msg[k] == ' ' || msg[k] == '\t') {
					k--
				}
				if k > c.openIdx && isValidListElemEnd(msg, c.openIdx+1, k) {
					return openCtxListElem, cStackIdx
				}
			case '{':
				return openCtxDictKey, cStackIdx
			}
		}
	case ':':
		if cStackIdx != -1 && t.containers[cStackIdx].openCh == '{' {
			if hasQuotedKeyBeforeColon(msg, outerFloor, j) {
				return openCtxDictVal, cStackIdx
			}
			c := t.containers[cStackIdx]
			k := j - 1
			for k > c.openIdx && (msg[k] == ' ' || msg[k] == '\t') {
				k--
			}
			if k > c.openIdx && isWordByte(msg[k]) {
				m := k
				for m > c.openIdx && (isWordByte(msg[m]) || msg[m] == '-' || msg[m] == '.') {
					m--
				}
				for m > c.openIdx && (msg[m] == ' ' || msg[m] == '\t') {
					m--
				}
				if m == c.openIdx || msg[m] == ',' {
					return openCtxDictVal, cStackIdx
				}
			}
		}
	case '=':
		k := j - 1
		for k >= outerFloor && (msg[k] == ' ' || msg[k] == '\t') {
			k--
		}
		if k >= outerFloor && (isWordByte(msg[k]) || hasQuotedKeyBeforeEq(msg, outerFloor, k)) {
			return openCtxLogfmtEq, cStackIdx
		}
	}
	return openCtxOther, cStackIdx
}

func (t *lineQuoteParityTracker) pushOrPopQuote(msg string, ch byte, effBS, openPos int) {
	for i := len(t.frames) - 1; i >= 0; i-- {
		if t.frames[i].quote == ch && t.frames[i].bsLen == effBS {
			t.frames = t.frames[:i]
			poppedContainer := false
			for len(t.containers) > 0 && t.containers[len(t.containers)-1].frameDepth > len(t.frames) {
				t.containers = t.containers[:len(t.containers)-1]
				poppedContainer = true
			}
			if poppedContainer && len(t.containers) > 0 {
				top := &t.containers[len(t.containers)-1]
				if top.inQuotedVal && top.valQuote == ch && top.valEff == effBS {
					top.inQuotedVal = false
					top.valQuote = 0
					top.valEff = 0
				}
			}
			return
		}
	}
	ctx, cStackIdx := t.classifyNewFrameContext(msg, effBS, openPos)
	t.frames = append(t.frames, quoteStackFrame{
		quote:        ch,
		bsLen:        effBS,
		openPos:      openPos,
		ctx:          ctx,
		containerIdx: cStackIdx,
	})
}

func (t *lineQuoteParityTracker) updateContainerQuotedValState(msg string, ch byte, bCount, effBS, qPos int) {
	n := len(t.containers)
	if n == 0 {
		return
	}
	c := &t.containers[n-1]
	if c.openCh != '{' {
		return
	}
	if c.inQuotedVal {
		if ch == c.valQuote && effBS == c.valEff {
			c.inQuotedVal = false
			c.valQuote = 0
			c.valEff = 0
		}
		return
	}
	if bCount != effBS {
		return
	}
	if len(t.frames) != c.frameDepth && len(t.frames) != c.frameDepth+1 {
		return
	}
	delimStart := qPos - bCount
	if delimStart <= c.openIdx {
		return
	}
	colonPos := delimStart - 1
	for colonPos > c.openIdx && (msg[colonPos] == ' ' || msg[colonPos] == '\t') {
		colonPos--
	}
	if colonPos > c.openIdx && msg[colonPos] == ':' && hasQuotedKeyBeforeColon(msg, c.openIdx+1, colonPos) {
		c.inQuotedVal = true
		c.valQuote = ch
		c.valEff = effBS
	}
}

func hasOpenQuoteFrame(frames []quoteStackFrame, quote byte, effBS int) bool {
	for i := len(frames) - 1; i >= 0; i-- {
		if frames[i].quote == quote && frames[i].bsLen == effBS {
			return true
		}
	}
	return false
}

func effectiveQuoteBSLen(bCount int) int {
	return ((bCount + 1) & -(bCount + 1)) - 1
}

func (t *lineQuoteParityTracker) advanceTo(msg string, targetIdx int) {
	for t.scanIdx < targetIdx {
		ch := msg[t.scanIdx]
		if ch == '\r' || ch == '\n' {
			t.frames = t.frames[:0]
			t.containers = t.containers[:0]
			t.bsCount = 0
			clear(t.closeCache)
			clear(t.colonCache)
			clear(t.bsEndCache)
			clear(t.containerCache)
			clear(t.noQuoteCloseCache)
			clear(t.lineQuoteCount)
			t.lineQuoteMaskComputed = false
			t.lineQuoteAnyMask = 0
			t.lineQuoteDupMask = 0
			clear(t.elemTailCache)
			clear(t.outerTailCache)
			clear(t.logfmtTailCache)
			t.lineStart = t.scanIdx + 1
			t.cachedLineEnd = 0
			t.scanIdx++
			continue
		}
		if ch == '\\' {
			t.bsCount++
			t.scanIdx++
			continue
		}
		bCount := t.bsCount
		t.bsCount = 0
		if ch == '"' {
			effBS := effectiveQuoteBSLen(bCount)
			t.updateContainerQuotedValState(msg, '"', bCount, effBS, t.scanIdx)
			t.pushOrPopQuote(msg, '"', effBS, t.scanIdx)
		} else if ch == '\'' {
			if bCount == 0 {
				if isIntraWordApostrophe(msg, t.scanIdx) {
					t.scanIdx++
					continue
				}
				if !hasOpenQuoteFrame(t.frames, '\'', 0) && t.scanIdx >= 2 &&
					(msg[t.scanIdx-1] == 's' || msg[t.scanIdx-1] == 'S') &&
					isWordByte(msg[t.scanIdx-2]) &&
					(t.scanIdx+1 >= len(msg) || isHorizontalOrNewlineWS(msg[t.scanIdx+1])) {
					t.scanIdx++
					continue
				}
			}
			effBS := effectiveQuoteBSLen(bCount)
			t.updateContainerQuotedValState(msg, '\'', bCount, effBS, t.scanIdx)
			t.pushOrPopQuote(msg, '\'', effBS, t.scanIdx)
		} else if bCount%2 == 0 {
			switch ch {
			case '[', '{':
				t.containers = append(t.containers, containerStackEntry{
					frameDepth: len(t.frames),
					openCh:     ch,
					openIdx:    t.scanIdx,
				})
			case ']', '}':
				wantOpen := byte('[')
				if ch == '}' {
					wantOpen = '{'
				}
				if n := len(t.containers); n > 0 && t.containers[n-1].frameDepth == len(t.frames) && t.containers[n-1].openCh == wantOpen {
					t.containers = t.containers[:n-1]
				}
			}
		}
		t.scanIdx++
	}
}

func skipHorizontalWS(s string, idx, limit int) int {
	for idx < limit && (s[idx] == ' ' || s[idx] == '\t') {
		idx++
	}
	return idx
}

func startsWithQuoteAt(s string, idx, limit int, quote byte, effBS int) bool {
	b := 0
	for idx+b < limit && s[idx+b] == '\\' {
		b++
	}
	if idx+b >= limit || s[idx+b] != quote {
		return false
	}
	return effectiveQuoteBSLen(b) == effBS
}

func (t *lineQuoteParityTracker) startsShallowOuterOpenQuote(s string, idx, limit int, quote byte, effBS int) bool {
	b := 0
	for idx+b < limit && s[idx+b] == '\\' {
		b++
	}
	if idx+b >= limit || (s[idx+b] != '"' && s[idx+b] != '\'') {
		return false
	}
	eff := effectiveQuoteBSLen(b)
	if s[idx+b] == quote && eff >= effBS {
		return false
	}
	if hasOpenQuoteFrame(t.frames, s[idx+b], eff) {
		return true
	}
	if t.strippedOuterBsLen > 0 && s[idx+b] == t.strippedOuterQuote && eff < t.strippedOuterBsLen {
		return true
	}
	if effBS > 0 && s[idx+b] == quote && eff < effBS &&
		(idx+b+1 >= limit || s[idx+b+1] == '\r' || s[idx+b+1] == '\n') {
		return true
	}
	if eff > 0 && eff < effBS && s[idx+b] == quote &&
		len(t.frames) > 0 && t.frames[len(t.frames)-1].quote == quote &&
		eff == 2*t.frames[len(t.frames)-1].bsLen+1 &&
		len(t.containers) > 0 &&
		t.containers[len(t.containers)-1].frameDepth == len(t.frames) &&
		t.containers[len(t.containers)-1].openCh == '{' &&
		t.containers[len(t.containers)-1].inQuotedVal &&
		t.containers[len(t.containers)-1].valQuote == quote &&
		t.containers[len(t.containers)-1].valEff == eff &&
		idx+b+1 < limit {
		next := s[idx+b+1]
		if next == '}' {
			return t.validateAfterOutermostContainer(s, idx+b+2, eff, quote, limit)
		}
		if next == ',' {
			after := skipHorizontalWS(s, idx+b+2, limit)
			if after < limit && startsWithQuoteAt(s, after, limit, quote, eff) &&
				t.validateDictPairsInRange(s, after, limit, false, true, quote, eff) {
				return true
			}
		}
	}
	return false
}

func looksLikeJSONValuePrefix(s string, idx, limit int) bool {
	if idx >= limit {
		return false
	}
	ch := s[idx]
	switch {
	case ch == '{' || ch == '[' || ch == '"' || ch == '\'' || ch == '-' || (ch >= '0' && ch <= '9'):
		return true
	case ch == '\\':
		b := 0
		for idx+b < limit && s[idx+b] == '\\' {
			b++
		}
		return idx+b < limit && (s[idx+b] == '"' || s[idx+b] == '\'')
	}
	for _, kw := range []string{"true", "false", "null"} {
		if strings.HasPrefix(s[idx:limit], kw) {
			end := idx + len(kw)
			if end >= limit || !isWordByte(s[end]) {
				return true
			}
		}
	}
	return false
}

func scanJSONNumberEnd(s string, idx, limit int) (int, bool) {
	i := idx
	if i < limit && s[i] == '-' {
		i++
	}
	digitStart := i
	for i < limit && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == digitStart {
		return 0, false
	}
	if i < limit && s[i] == '.' {
		i++
		fracStart := i
		for i < limit && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return 0, false
		}
	}
	if i < limit && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < limit && (s[i] == '+' || s[i] == '-') {
			i++
		}
		expStart := i
		for i < limit && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return 0, false
		}
	}
	// Reject 0day_secret, 127.0.0.1, 1.2.3
	if i < limit && (isWordByte(s[i]) || s[i] == '.') {
		return 0, false
	}
	return i, true
}

func scanJSONKeywordEnd(s string, idx, limit int) (int, bool) {
	for _, kw := range []string{"true", "false", "null"} {
		if strings.HasPrefix(s[idx:limit], kw) {
			end := idx + len(kw)
			if end >= limit || !isWordByte(s[end]) {
				return end, true
			}
			return 0, false
		}
	}
	return 0, false
}

func scanBalancedSimpleContainerEnd(s string, openIdx, limit int) (int, bool) {
	openCh := s[openIdx]
	var closeCh byte = '}'
	if openCh == '[' {
		closeCh = ']'
	}
	depth := 1
	for i := openIdx + 1; i < limit; {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			return 0, false
		}
		if ch == '\\' {
			bStart := i
			for i < limit && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < limit && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				eff := effectiveQuoteBSLen(bCount)
				if _, clEnd, ok := scanQuotedValueEndExt(s[:limit], i+1, eff, q, false); ok {
					i = clEnd
					continue
				}
				return 0, false
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if _, clEnd, ok := scanQuotedValueEndExt(s[:limit], i+1, 0, ch, false); ok {
				i = clEnd
				continue
			}
			return 0, false
		}
		switch ch {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
		i++
	}
	return 0, false
}

func (t *lineQuoteParityTracker) skipBackslashesCached(msg string, idx int) int {
	if idx >= len(msg) || msg[idx] != '\\' {
		return idx
	}
	if end, ok := t.bsEndCache[idx]; ok {
		return end
	}
	end := idx
	for end < len(msg) && msg[end] == '\\' {
		end++
	}
	if t.bsEndCache == nil {
		t.bsEndCache = make(map[int]int)
	}
	t.bsEndCache[idx] = end
	return end
}

func (t *lineQuoteParityTracker) lineEndAt(msg string, idx int) int {
	if t.cachedLineEnd > idx && idx >= t.lineStart {
		return t.cachedLineEnd
	}
	eol := idx
	for eol < len(msg) && msg[eol] != '\r' && msg[eol] != '\n' {
		eol++
	}
	t.cachedLineEnd = eol
	return eol
}

func buildLineQuoteCountPrefix(msg string, lineStart, eol int, quote byte, effBS int) []int32 {
	n := eol - lineStart
	prefix := make([]int32, n+1)
	var count int32
	bsCount := 0
	for i := lineStart; i < eol; i++ {
		prefix[i-lineStart] = count
		ch := msg[i]
		if ch == '\\' {
			bsCount++
			continue
		}
		b := bsCount
		bsCount = 0
		if ch == quote && effectiveQuoteBSLen(b) == effBS {
			if quote == '\'' && b == 0 && isIntraWordApostrophe(msg, i) {
				continue
			}
			count++
		}
	}
	prefix[n] = count
	return prefix
}

func quoteDepthBit(quote byte, effBS int) (uint64, bool) {
	k := bits.Len(uint(effBS+1)) - 1
	if k < 0 || k >= 32 {
		return 0, false
	}
	bitIdx := 2 * k
	if quote == '\'' {
		bitIdx++
	}
	return uint64(1) << bitIdx, true
}

func (t *lineQuoteParityTracker) ensureLineQuoteMasks(msg string, idx int) {
	if t.lineQuoteMaskComputed && idx >= t.lineStart {
		return
	}
	eol := t.lineEndAt(msg, idx)
	var anyMask, dupMask uint64
	bsCount := 0
	for i := t.lineStart; i < eol; i++ {
		ch := msg[i]
		if ch == '\\' {
			bsCount++
			continue
		}
		b := bsCount
		bsCount = 0
		if ch == '"' || ch == '\'' {
			if ch == '\'' && b == 0 && isIntraWordApostrophe(msg, i) {
				continue
			}
			if bit, ok := quoteDepthBit(ch, effectiveQuoteBSLen(b)); ok {
				if anyMask&bit != 0 {
					dupMask |= bit
				} else {
					anyMask |= bit
				}
			}
		}
	}
	t.lineQuoteAnyMask = anyMask
	t.lineQuoteDupMask = dupMask
	t.lineQuoteMaskComputed = true
}

func (t *lineQuoteParityTracker) quoteCountAfter(msg string, idx int, quote byte, effBS int, boundEnd int) int32 {
	eol := t.lineEndAt(msg, idx)
	limit := boundEnd
	if limit > eol {
		limit = eol
	}
	if idx >= limit || idx < t.lineStart {
		return 0
	}
	t.ensureLineQuoteMasks(msg, idx)
	if bit, ok := quoteDepthBit(quote, effBS); ok && t.lineQuoteAnyMask&bit == 0 {
		return 0
	}
	key := quoteFrameKey{quote: quote, bsLen: effBS}
	counts := t.lineQuoteCount[key]
	if counts == nil {
		counts = buildLineQuoteCountPrefix(msg, t.lineStart, eol, quote, effBS)
		if t.lineQuoteCount == nil {
			t.lineQuoteCount = make(map[quoteFrameKey][]int32)
		}
		t.lineQuoteCount[key] = counts
	}
	return counts[limit-t.lineStart] - counts[idx-t.lineStart]
}

func (t *lineQuoteParityTracker) hasAnyQuoteAfter(msg string, idx int, boundEnd int) bool {
	eol := t.lineEndAt(msg, idx)
	limit := boundEnd
	if limit > eol {
		limit = eol
	}
	if idx >= limit || idx < t.lineStart {
		return false
	}
	t.ensureLineQuoteMasks(msg, idx)
	mask := t.lineQuoteAnyMask
	for mask != 0 {
		bitIdx := bits.TrailingZeros64(mask)
		mask &= mask - 1
		k := bitIdx / 2
		q := byte('"')
		if bitIdx%2 == 1 {
			q = '\''
		}
		eff := (1 << k) - 1
		if t.quoteCountAfter(msg, idx, q, eff, limit) > 0 {
			return true
		}
	}
	return false
}

func (t *lineQuoteParityTracker) hasClosedQuoteAfter(msg string, idx int, boundEnd int) bool {
	eol := t.lineEndAt(msg, idx)
	limit := boundEnd
	if limit > eol {
		limit = eol
	}
	if idx >= limit || idx < t.lineStart {
		return false
	}
	t.ensureLineQuoteMasks(msg, idx)
	mask := t.lineQuoteDupMask
	for mask != 0 {
		bitIdx := bits.TrailingZeros64(mask)
		mask &= mask - 1
		k := bitIdx / 2
		q := byte('"')
		if bitIdx%2 == 1 {
			q = '\''
		}
		eff := (1 << k) - 1
		if t.quoteCountAfter(msg, idx, q, eff, limit) >= 2 {
			return true
		}
	}
	return false
}

func (t *lineQuoteParityTracker) singleQuoteIdxAfter(msg string, idx int, quote byte, effBS int, boundEnd int) (int, bool) {
	eol := t.lineEndAt(msg, idx)
	limit := boundEnd
	if limit > eol {
		limit = eol
	}
	if idx >= limit || idx < t.lineStart {
		return 0, false
	}
	if t.quoteCountAfter(msg, idx, quote, effBS, limit) != 1 {
		return 0, false
	}
	counts := t.lineQuoteCount[quoteFrameKey{quote: quote, bsLen: effBS}]
	base := counts[idx-t.lineStart]
	lo := idx - t.lineStart
	hi := limit - t.lineStart - 1
	for lo < hi {
		mid := lo + (hi-lo)/2
		if counts[mid+1] > base {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	if counts[lo+1] > base {
		return t.lineStart + lo, true
	}
	return 0, false
}

func (t *lineQuoteParityTracker) hasTrailingUnmatchedQuote(msg string, idx int, boundEnd int) bool {
	return t.hasAnyQuoteAfter(msg, idx, boundEnd)
}

func precomputeSimpleContainerEnds(s string, startIdx, eol int, openCh byte, noQuoteClose map[unclosedQuoteKey]int) map[int]int {
	var closeCh byte = '}'
	if openCh == '[' {
		closeCh = ']'
	}
	matchEnd := make(map[int]int)
	var stack []int
	for i := startIdx; i < eol; {
		ch := s[i]
		if ch == '\\' {
			bStart := i
			for i < eol && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < eol && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				eff := effectiveQuoteBSLen(bCount)
				key := unclosedQuoteKey{bsLen: eff, quote: q, scanLimit: eol}
				var clEnd int
				var ok bool
				if minFail, hit := noQuoteClose[key]; hit && i+1 >= minFail {
					ok = false
				} else {
					_, clEnd, ok = scanQuotedValueEndExt(s[:eol], i+1, eff, q, false)
					if !ok && (!hit || i+1 < minFail) {
						noQuoteClose[key] = i + 1
					}
				}
				if ok {
					i = clEnd
					continue
				}
				stack = stack[:0]
				i++
				continue
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if ch == '\'' && isIntraWordApostrophe(s[:eol], i) {
				i++
				continue
			}
			key := unclosedQuoteKey{bsLen: 0, quote: ch, scanLimit: eol}
			var clEnd int
			var ok bool
			if minFail, hit := noQuoteClose[key]; hit && i+1 >= minFail {
				ok = false
			} else {
				_, clEnd, ok = scanQuotedValueEndExt(s[:eol], i+1, 0, ch, false)
				if !ok && (!hit || i+1 < minFail) {
					noQuoteClose[key] = i + 1
				}
			}
			if ok {
				i = clEnd
				continue
			}
			stack = stack[:0]
			i++
			continue
		}
		switch ch {
		case openCh:
			stack = append(stack, i)
		case closeCh:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				matchEnd[top] = i + 1
			}
		}
		i++
	}
	return matchEnd
}

func (t *lineQuoteParityTracker) scanSimpleContainerEndCached(msg string, openIdx, boundEnd int) (int, bool) {
	openCh := msg[openIdx]
	cache := t.containerCache[openCh]
	if cache != nil && cache.precomputed && openIdx >= cache.precomputedFrom {
		if valEnd, ok := cache.matchEnd[openIdx]; ok && valEnd <= boundEnd {
			return valEnd, true
		}
		return 0, false
	}
	if cache != nil && openIdx < cache.lastScanEnd {
		cache.overlapCount++
		if cache.overlapCount >= 2 {
			eol := t.lineEndAt(msg, openIdx)
			if t.noQuoteCloseCache == nil {
				t.noQuoteCloseCache = make(map[unclosedQuoteKey]int)
			}
			cache.matchEnd = precomputeSimpleContainerEnds(msg, openIdx, eol, openCh, t.noQuoteCloseCache)
			cache.precomputed = true
			cache.precomputedFrom = openIdx
			if valEnd, ok := cache.matchEnd[openIdx]; ok && valEnd <= boundEnd {
				return valEnd, true
			}
			return 0, false
		}
	}
	valEnd, ok := scanBalancedSimpleContainerEnd(msg, openIdx, boundEnd)
	if t.containerCache == nil {
		t.containerCache = make(map[byte]*simpleContainerCache)
	}
	if cache == nil {
		cache = &simpleContainerCache{}
		t.containerCache[openCh] = cache
	}
	scanTo := boundEnd
	if ok {
		scanTo = valEnd
	}
	if scanTo > cache.lastScanEnd {
		cache.lastScanEnd = scanTo
	}
	return valEnd, ok
}

func (t *lineQuoteParityTracker) scanQuotedEndCached(msg string, quoteStart, boundEnd int) (int, bool) {
	b := 0
	for quoteStart+b < boundEnd && msg[quoteStart+b] == '\\' {
		b++
	}
	if quoteStart+b >= boundEnd || (msg[quoteStart+b] != '"' && msg[quoteStart+b] != '\'') {
		return 0, false
	}
	q := msg[quoteStart+b]
	eff := effectiveQuoteBSLen(b)
	if eff != b {
		return 0, false
	}
	valStart := quoteStart + b + 1
	if eff == 0 {
		clIdx := t.findEnclosingCloseCachedExt(msg, valStart, q, 0, true)
		if clIdx >= boundEnd || msg[clIdx] == '\r' || msg[clIdx] == '\n' {
			return 0, false
		}
		return clIdx + 1, true
	}
	eol := t.lineEndAt(msg, valStart)
	limit := boundEnd
	if limit > eol {
		limit = eol
	}
	key := unclosedQuoteKey{bsLen: eff, quote: q, scanLimit: eol}
	if minFail, hit := t.noQuoteCloseCache[key]; hit && valStart >= minFail {
		return 0, false
	}
	_, clEnd, ok := scanQuotedValueEndExt(msg[:eol], valStart, eff, q, false)
	if !ok {
		if t.noQuoteCloseCache == nil {
			t.noQuoteCloseCache = make(map[unclosedQuoteKey]int)
		}
		if prev, hit := t.noQuoteCloseCache[key]; !hit || valStart < prev {
			t.noQuoteCloseCache[key] = valStart
		}
		return 0, false
	}
	if clEnd > limit {
		return 0, false
	}
	return clEnd, true
}

func (t *lineQuoteParityTracker) scanJSONValueEndCached(msg string, idx, boundEnd int) (int, bool) {
	if idx >= boundEnd {
		return 0, false
	}
	switch ch := msg[idx]; {
	case ch == '{' || ch == '[':
		return t.scanSimpleContainerEndCached(msg, idx, boundEnd)
	case ch == '"' || ch == '\'' || ch == '\\':
		return t.scanQuotedEndCached(msg, idx, boundEnd)
	case ch == '-' || (ch >= '0' && ch <= '9'):
		return scanJSONNumberEnd(msg, idx, boundEnd)
	default:
		return scanJSONKeywordEnd(msg, idx, boundEnd)
	}
}

func (t *lineQuoteParityTracker) openQuoteFramePos(quote byte, effBS int) int {
	for i := len(t.frames) - 1; i >= 0; i-- {
		if t.frames[i].quote == quote && t.frames[i].bsLen == effBS {
			return t.frames[i].openPos
		}
	}
	return -1
}

func (t *lineQuoteParityTracker) classifyColonKeyContextWithFrame(msg string, effBS int, quote byte) (colonKeyContext, int, int) {
	frameIdx := -1
	for i := len(t.frames) - 1; i >= 0; i-- {
		if t.frames[i].quote == quote && t.frames[i].bsLen == effBS {
			frameIdx = i
			break
		}
	}
	if frameIdx == -1 {
		return colonKeyOther, -1, -1
	}
	openPos := t.frames[frameIdx].openPos
	cStackIdx := t.frames[frameIdx].containerIdx
	openDelimStart := openPos - effBS
	if openDelimStart < 0 || precedingBackslashCount(msg, openPos) != effBS {
		return colonKeyOther, frameIdx, cStackIdx
	}
	outerFloor := t.lineStart
	if frameIdx > 0 && t.frames[frameIdx-1].openPos+1 > outerFloor {
		outerFloor = t.frames[frameIdx-1].openPos + 1
	}
	j := openDelimStart - 1
	for j >= outerFloor && (msg[j] == ' ' || msg[j] == '\t') {
		j--
	}
	if j < outerFloor || msg[j] == '\r' || msg[j] == '\n' {
		return colonKeyProseStart, frameIdx, cStackIdx
	}
	if msg[j] == '{' {
		if cStackIdx != -1 && t.containers[cStackIdx].openCh == '{' && t.containers[cStackIdx].openIdx == j {
			return colonKeyDict, frameIdx, cStackIdx
		}
		return colonKeyOther, frameIdx, cStackIdx
	}
	if msg[j] == ',' {
		if cStackIdx != -1 && t.containers[cStackIdx].openCh == '{' {
			return colonKeyDict, frameIdx, cStackIdx
		}
		return colonKeyOther, frameIdx, cStackIdx
	}
	return colonKeyOther, frameIdx, cStackIdx
}

func (t *lineQuoteParityTracker) classifyColonKeyContext(msg string, effBS int, quote byte) colonKeyContext {
	ctx, _, _ := t.classifyColonKeyContextWithFrame(msg, effBS, quote)
	return ctx
}

func hasHorizontalWSInRange(s string, start, end int) bool {
	for i := start; i < end; i++ {
		if s[i] == ' ' || s[i] == '\t' {
			return true
		}
		if s[i] == '\r' || s[i] == '\n' {
			return false
		}
	}
	return false
}

func (t *lineQuoteParityTracker) isLikelyClosingColonAt(msg string, p, k, effBS int, quote byte, boundEnd int) bool {
	keyCtx, frameIdx, cStackIdx := t.classifyColonKeyContextWithFrame(msg, effBS, quote)
	switch keyCtx {
	case colonKeyOther:
		return false

	case colonKeyProseStart:
		if k == p+1 {
			return false
		}
		if looksLikeJSONValuePrefix(msg, k, boundEnd) {
			return false
		}
		if !hasHorizontalWSInRange(msg, k, boundEnd) {
			return false
		}
		return !t.hasAnyQuoteAfter(msg, k, boundEnd)

	case colonKeyDict:
		valEnd, ok := t.scanJSONValueEndCached(msg, k, boundEnd)
		if !ok || !t.validateStructuredValueEnd(msg, k, valEnd, quote, effBS) {
			return false
		}
		afterVal := skipHorizontalWS(msg, valEnd, boundEnd)
		if afterVal >= boundEnd || msg[afterVal] == '\r' || msg[afterVal] == '\n' ||
			t.startsShallowOuterOpenQuote(msg, afterVal, boundEnd, quote, effBS) {
			return k > p+1
		}
		hasOpenBrace := cStackIdx != -1 && t.containers[cStackIdx].openCh == '{'
		switch msg[afterVal] {
		case ',':
			if hasOpenBrace {
				c := t.containers[cStackIdx]
				if cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, boundEnd); ok {
					if cEnd <= afterVal+1 {
						return false
					}
					if !t.validateDictPairsInRange(msg, afterVal+1, cEnd-1, false, false, quote, effBS) {
						return false
					}
					baseDepth := t.baseContainerDepth(cStackIdx, frameIdx)
					return t.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, boundEnd)
				}
			}
			return t.validateDictPairsInRange(msg, afterVal+1, boundEnd, true, hasOpenBrace, quote, effBS)

		case '}':
			if !hasOpenBrace {
				return false
			}
			c := t.containers[cStackIdx]
			cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, boundEnd)
			if !ok || cEnd != afterVal+1 {
				return false
			}
			baseDepth := t.baseContainerDepth(cStackIdx, frameIdx)
			return t.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, boundEnd)

		default:
			return false
		}
	}
	return false
}

func (t *lineQuoteParityTracker) baseContainerDepth(cStackIdx, frameIdx int) int {
	base := cStackIdx
	for base > 0 && t.containers[base-1].frameDepth == frameIdx {
		base--
	}
	return base
}

func (t *lineQuoteParityTracker) validateStructuredValueEnd(msg string, valPos, valEnd int, quote byte, effBS int) bool {
	if valPos >= valEnd {
		return true
	}
	switch msg[valPos] {
	case '{':
		return t.validateDictPairsInRange(msg, valPos+1, valEnd-1, false, false, quote, effBS)
	case '[':
		return t.validateListElemsInRange(msg, valPos+1, valEnd-1, quote, effBS)
	default:
		return true
	}
}

func (t *lineQuoteParityTracker) validateAfterOutermostContainer(msg string, containerEnd, effBS int, quote byte, boundEnd int) bool {
	var visited []int
	cur := containerEnd
	res := false

doneLoop:
	for {
		key := outerTailKey{pos: cur, boundEnd: boundEnd, quote: quote, bsLen: effBS}
		if cached, ok := t.outerTailCache[key]; ok {
			res = cached
			break doneLoop
		}
		visited = append(visited, cur)

		tail := skipHorizontalWS(msg, cur, boundEnd)
		if tail >= boundEnd || msg[tail] == '\r' || msg[tail] == '\n' ||
			t.startsShallowOuterOpenQuote(msg, tail, boundEnd, quote, effBS) {
			res = true
			break doneLoop
		}
		switch msg[tail] {
		case ',':
			afterComma := skipHorizontalWS(msg, tail+1, boundEnd)
			if afterComma >= boundEnd || msg[afterComma] == '\r' || msg[afterComma] == '\n' ||
				t.startsShallowOuterOpenQuote(msg, afterComma, boundEnd, quote, effBS) {
				res = true
				break doneLoop
			}
			if msg[afterComma] == '{' || msg[afterComma] == '[' {
				valEnd, ok := t.scanJSONValueEndCached(msg, afterComma, boundEnd)
				validVal := ok
				if ok {
					if t.allowTruncatedContainerSibling {
						if msg[afterComma] == '{' {
							validVal = t.validateSafeHeaderJSONDictInRange(msg, afterComma+1, valEnd-1, false, false, quote, effBS)
						} else {
							validVal = t.validateSafeHeaderJSONList(msg, afterComma+1, valEnd-1, false, quote, effBS)
						}
					} else {
						validVal = t.validateStructuredValueEnd(msg, afterComma, valEnd, quote, effBS)
					}
				}
				if !validVal {
					if !ok && msg[afterComma] == '{' && t.allowTruncatedContainerSibling {
						dictLimit := boundEnd
						if effBS > 0 && dictLimit > afterComma+1 && msg[dictLimit-1] == quote {
							b := 0
							for dictLimit-1-b > afterComma+1 && msg[dictLimit-2-b] == '\\' {
								b++
							}
							if effectiveQuoteBSLen(b) < effBS {
								dictLimit -= 1 + b
							}
						}
						if t.validateSafeHeaderJSONDictInRange(msg, afterComma+1, dictLimit, true, true, quote, effBS) {
							res = true
							break doneLoop
						}
					}
					res = false
					break doneLoop
				}
				cur = valEnd
				continue
			}
			if startsWithQuoteAt(msg, afterComma, boundEnd, quote, effBS) {
				res = false
				break doneLoop
			}
			res = !t.hasTrailingUnmatchedQuote(msg, afterComma, boundEnd)
			break doneLoop

		case ';', ')', '.':
			afterDelim := skipHorizontalWS(msg, tail+1, boundEnd)
			if t.hasTrailingUnmatchedQuote(msg, afterDelim, boundEnd) {
				res = false
				break doneLoop
			}
			if msg[tail] == ';' {
				res = afterDelim > tail+1 || afterDelim >= boundEnd || msg[afterDelim] == '\r' || msg[afterDelim] == '\n' ||
					t.startsShallowOuterOpenQuote(msg, afterDelim, boundEnd, quote, effBS)
				break doneLoop
			}
			res = tail == cur && (afterDelim > tail+1 || afterDelim >= boundEnd || msg[afterDelim] == '\r' || msg[afterDelim] == '\n' ||
				msg[afterDelim] == ',' || msg[afterDelim] == ';' ||
				t.startsShallowOuterOpenQuote(msg, afterDelim, boundEnd, quote, effBS))
			break doneLoop

		case '}', ']':
			if tail != cur {
				res = !t.hasTrailingUnmatchedQuote(msg, tail, boundEnd)
				break doneLoop
			}
			j := tail
			for j < boundEnd && (msg[j] == '}' || msg[j] == ']') {
				j = skipHorizontalWS(msg, j+1, boundEnd)
			}
			if j >= boundEnd || msg[j] == '\r' || msg[j] == '\n' ||
				t.startsShallowOuterOpenQuote(msg, j, boundEnd, quote, effBS) {
				res = true
				break doneLoop
			}
			if (msg[j-1] == ' ' || msg[j-1] == '\t') && !t.hasTrailingUnmatchedQuote(msg, j, boundEnd) {
				res = true
				break doneLoop
			}
			if t.allowTruncatedContainerSibling && (msg[j-1] == ' ' || msg[j-1] == '\t') {
				pCur := j
				pOK := false
				var pVisited []int
				for pCur < boundEnd {
					pCur = skipHorizontalWS(msg, pCur, boundEnd)
					if pCur >= boundEnd || msg[pCur] == '\r' || msg[pCur] == '\n' ||
						t.startsShallowOuterOpenQuote(msg, pCur, boundEnd, quote, effBS) {
						pOK = true
						break
					}
					pKey := elemTailKey{pos: pCur, end: boundEnd, flags: 16, quote: quote, bsLen: effBS}
					if cached, ok := t.elemTailCache[pKey]; ok {
						pOK = cached
						break
					}
					pVisited = append(pVisited, pCur)
					if msg[pCur] == '}' {
						for pCur < boundEnd && msg[pCur] == '}' {
							pCur = skipHorizontalWS(msg, pCur+1, boundEnd)
						}
						pOK = pCur >= boundEnd || msg[pCur] == '\r' || msg[pCur] == '\n' ||
							t.startsShallowOuterOpenQuote(msg, pCur, boundEnd, quote, effBS) ||
							!t.hasTrailingUnmatchedQuote(msg, pCur, boundEnd)
						break
					}
					kEnd := pCur
					for kEnd < boundEnd && (isWordByte(msg[kEnd]) || msg[kEnd] == '-' || msg[kEnd] == '.') {
						kEnd++
					}
					if kEnd == pCur {
						break
					}
					kName := msg[pCur:kEnd]
					if !strings.EqualFold(kName, "headers") && !strings.EqualFold(kName, "value_from") &&
						!strings.EqualFold(kName, "valueFrom") && !strings.EqualFold(kName, "from_endpoint") &&
						!strings.EqualFold(kName, "inject") && !strings.EqualFold(kName, "labels") &&
						!strings.EqualFold(kName, "resource_attributes") && !strings.EqualFold(kName, "resourceAttributes") {
						break
					}
					sep := skipHorizontalWS(msg, kEnd, boundEnd)
					if sep >= boundEnd || msg[sep] != ':' {
						break
					}
					vPos := skipHorizontalWS(msg, sep+1, boundEnd)
					if vPos >= boundEnd || msg[vPos] != '{' {
						break
					}
					vEnd, okObj := t.scanSimpleContainerEndCached(msg, vPos, boundEnd)
					if !okObj {
						break
					}
					if strings.EqualFold(kName, "labels") || strings.EqualFold(kName, "resource_attributes") || strings.EqualFold(kName, "resourceAttributes") {
						if !t.validateDictPairsInRange(msg, vPos+1, vEnd-1, false, false, quote, effBS) &&
							!t.validatePrototextPairsInRange(msg, vPos+1, vEnd-1, quote, effBS) {
							break
						}
					} else if !t.validateSafeProtoContainerPairs(msg, vPos+1, vEnd-1, quote, effBS) {
						break
					}
					pCur = vEnd
				}
				if len(pVisited) > 0 {
					if t.elemTailCache == nil {
						t.elemTailCache = make(map[elemTailKey]bool)
					}
					for _, pv := range pVisited {
						t.elemTailCache[elemTailKey{pos: pv, end: boundEnd, flags: 16, quote: quote, bsLen: effBS}] = pOK
					}
				}
				if pOK {
					res = true
					break doneLoop
				}
			}
			res = false
			break doneLoop

		default:
			if tail == cur {
				res = false
				break doneLoop
			}
			if !t.hasTrailingUnmatchedQuote(msg, tail, boundEnd) {
				res = true
				break doneLoop
			}
			// Allow unquoted prose (e.g. "it's ok ") followed by another valid dict container "{...}:..."
			// before any non-apostrophe quote on the line.
			bsCount := 0
			matchedDict := false
			for i := tail; i < boundEnd; i++ {
				ch := msg[i]
				if ch == '\r' || ch == '\n' {
					res = false
					break doneLoop
				}
				if ch == '\\' {
					bsCount++
					continue
				}
				b := bsCount
				bsCount = 0
				if ch == '"' || ch == '\'' {
					if ch == '\'' && b == 0 && isIntraWordApostrophe(msg, i) {
						continue
					}
					res = false
					break doneLoop
				}
				if ch == '{' && b%2 == 0 {
					valEnd, ok := t.scanJSONValueEndCached(msg, i, boundEnd)
					if !ok || valEnd <= i+2 || !t.validateStructuredValueEnd(msg, i, valEnd, quote, effBS) {
						res = false
						break doneLoop
					}
					cur = valEnd
					matchedDict = true
					break
				}
			}
			if matchedDict {
				continue
			}
			res = false
			break doneLoop
		}
	}

	if len(visited) > 0 {
		if t.outerTailCache == nil {
			t.outerTailCache = make(map[outerTailKey]bool)
		}
		for _, v := range visited {
			t.outerTailCache[outerTailKey{pos: v, boundEnd: boundEnd, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateNestedContainerAfter(msg string, cEnd, baseDepth, parentDepth, effBS int, quote byte, boundEnd int) bool {
	if parentDepth < baseDepth {
		return t.validateAfterOutermostContainer(msg, cEnd, effBS, quote, boundEnd)
	}
	parent := t.containers[parentDepth]
	pEnd, ok := t.scanSimpleContainerEndCached(msg, parent.openIdx, boundEnd)
	if !ok {
		return false
	}
	tail := skipHorizontalWS(msg, cEnd, pEnd-1)
	if tail >= pEnd-1 {
		return t.validateNestedContainerAfter(msg, pEnd, baseDepth, parentDepth-1, effBS, quote, boundEnd)
	}
	if msg[tail] != ',' {
		if t.allowTruncatedContainerSibling && parent.openCh == '{' && tail > cEnd &&
			t.validateSafeProtoContainerPairs(msg, tail, pEnd-1, quote, effBS) {
			return t.validateNestedContainerAfter(msg, pEnd, baseDepth, parentDepth-1, effBS, quote, boundEnd)
		}
		return false
	}
	afterComma := skipHorizontalWS(msg, tail+1, pEnd-1)
	if parent.openCh == '[' {
		if !t.validateListElemsInRange(msg, afterComma, pEnd-1, quote, effBS) {
			return false
		}
	} else {
		if !t.validateDictPairsInRange(msg, afterComma, pEnd-1, false, false, quote, effBS) {
			return false
		}
	}
	return t.validateNestedContainerAfter(msg, pEnd, baseDepth, parentDepth-1, effBS, quote, boundEnd)
}

func (t *lineQuoteParityTracker) validateListElemsInRange(msg string, cur, limit int, quote byte, effBS int) bool {
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = true
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: 0, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)
		valEnd, ok := t.scanJSONValueEndCached(msg, cur, limit)
		if !ok || !t.validateStructuredValueEnd(msg, cur, valEnd, quote, effBS) {
			break
		}
		after := skipHorizontalWS(msg, valEnd, limit)
		if after >= limit {
			res = true
			break
		}
		if msg[after] == ',' {
			cur = after + 1
			continue
		}
		break
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: 0, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateDictPairsInRange(msg string, cur, limit int, allowTruncated, hasOpenBrace bool, quote byte, effBS int) bool {
	var flags uint8 = 1
	if allowTruncated {
		flags |= 2
	}
	if hasOpenBrace {
		flags |= 4
	}
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = allowTruncated || !hasOpenBrace
			break
		}
		if allowTruncated && (msg[cur] == '\r' || msg[cur] == '\n' || t.startsShallowOuterOpenQuote(msg, cur, limit, quote, effBS)) {
			res = true
			break
		}
		if allowTruncated && msg[cur] == '}' {
			res = false
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: flags, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)
		keyEnd, okKey := t.scanQuotedEndCached(msg, cur, limit)
		if !okKey {
			break
		}
		colonPos := skipHorizontalWS(msg, keyEnd, limit)
		if colonPos >= limit || msg[colonPos] != ':' {
			break
		}
		valPos := skipHorizontalWS(msg, colonPos+1, limit)
		if allowTruncated && (valPos >= limit || msg[valPos] == '\r' || msg[valPos] == '\n' || t.startsShallowOuterOpenQuote(msg, valPos, limit, quote, effBS)) {
			res = true
			break
		}
		if valPos >= limit {
			break
		}
		valEnd, okVal := t.scanJSONValueEndCached(msg, valPos, limit)
		if !okVal {
			if allowTruncated {
				switch msg[valPos] {
				case '-':
					tail := skipHorizontalWS(msg, valPos+1, limit)
					res = tail >= limit || msg[tail] == '\r' || msg[tail] == '\n' ||
						t.startsShallowOuterOpenQuote(msg, tail, limit, quote, effBS)
				case '[', '{':
					res = !t.hasAnyQuoteAfter(msg, valPos, limit)
				case '"', '\'', '\\':
					b := 0
					for valPos+b < limit && msg[valPos+b] == '\\' {
						b++
					}
					if valPos+b < limit && (msg[valPos+b] == '"' || msg[valPos+b] == '\'') {
						if effectiveQuoteBSLen(b) == b {
							afterOpen := valPos + b + 1
							res = !t.hasAnyQuoteAfter(msg, afterOpen, limit)
						}
					}
				}
			}
			break
		}
		if !t.validateStructuredValueEnd(msg, valPos, valEnd, quote, effBS) {
			break
		}
		after := skipHorizontalWS(msg, valEnd, limit)
		if after >= limit {
			res = allowTruncated || !hasOpenBrace
			break
		}
		if allowTruncated && (msg[after] == '\r' || msg[after] == '\n' || t.startsShallowOuterOpenQuote(msg, after, limit, quote, effBS)) {
			res = true
			break
		}
		if hasOpenBrace && msg[after] == '}' {
			res = t.validateAfterOutermostContainer(msg, after+1, effBS, quote, limit)
			break
		}
		if msg[after] == ',' {
			cur = after + 1
			continue
		}
		break
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: flags, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validatePrototextPairsInRange(msg string, cur, limit int, quote byte, effBS int) bool {
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = true
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: 8, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)
		i := cur
		for i < limit && (isWordByte(msg[i]) || msg[i] == '-' || msg[i] == '.') {
			i++
		}
		if i == cur {
			break
		}
		sep := skipHorizontalWS(msg, i, limit)
		if sep >= limit || msg[sep] != ':' {
			break
		}
		valPos := skipHorizontalWS(msg, sep+1, limit)
		if valPos >= limit {
			break
		}
		if valEnd, ok := t.scanJSONValueEndCached(msg, valPos, limit); ok {
			if msg[valPos] == '{' {
				if !t.validateDictPairsInRange(msg, valPos+1, valEnd-1, false, false, quote, effBS) &&
					!t.validatePrototextPairsInRange(msg, valPos+1, valEnd-1, quote, effBS) {
					break
				}
			} else if msg[valPos] == '[' {
				if !t.validateListElemsInRange(msg, valPos+1, valEnd-1, quote, effBS) {
					break
				}
			}
			cur = valEnd
			if cur < limit && msg[cur] == ',' {
				cur++
			}
			continue
		}
		v := valPos
		for v < limit && (isWordByte(msg[v]) || msg[v] == '-' || msg[v] == '.') {
			v++
		}
		if v == valPos || (v < limit && !isHorizontalOrNewlineWS(msg[v]) && msg[v] != ',') {
			break
		}
		cur = v
		if cur < limit && msg[cur] == ',' {
			cur++
		}
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: 8, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func isLogfmtUnquotedScalarStopByte(ch byte) bool {
	return isEnvVarUnquotedStopByte(ch) || ch == '\\'
}

func extractQuotedInner(msg string, start, end int) (string, bool) {
	bOpen := 0
	for start+bOpen < end && msg[start+bOpen] == '\\' {
		bOpen++
	}
	innerStart := start + bOpen + 1
	if innerStart > end-1 {
		return "", false
	}
	bClose := 0
	for end-2-bClose >= innerStart && msg[end-2-bClose] == '\\' {
		bClose++
	}
	effClose := effectiveQuoteBSLen(bClose)
	if effClose != bOpen {
		return "", false
	}
	innerEnd := end - 1 - effClose
	if innerStart > innerEnd {
		return "", false
	}
	return msg[innerStart:innerEnd], true
}

func (t *lineQuoteParityTracker) scanRedactedPlaceholderEnd(msg string, valPos, boundEnd int, quote byte, effBS int) (int, bool) {
	if valPos >= boundEnd || msg[valPos] != '[' || !strings.HasPrefix(msg[valPos:boundEnd], "[REDACTED") {
		return 0, false
	}
	maxEnd := valPos + 32
	if maxEnd > boundEnd {
		maxEnd = boundEnd
	}
	closeIdx := -1
	for i := valPos + 1; i < maxEnd; i++ {
		ch := msg[i]
		if ch == '\r' || ch == '\n' || ch == '[' {
			return 0, false
		}
		if ch == ']' {
			closeIdx = i
			break
		}
	}
	if closeIdx == -1 || !redactedPlaceholderRegex.MatchString(msg[valPos:closeIdx+1]) {
		return 0, false
	}
	after := closeIdx + 1
	if after < boundEnd && msg[after] != ',' && !isHorizontalOrNewlineWS(msg[after]) &&
		!t.startsShallowOuterOpenQuote(msg, after, boundEnd, quote, effBS) {
		return 0, false
	}
	return after, true
}

func isSafeContainerSchemaKey(kName string) (isRedactedOrSafeScalar, isNestedSecretContainer, isNonSecretContainer bool) {
	switch {
	case strings.EqualFold(kName, "value"), strings.EqualFold(kName, "static"),
		strings.EqualFold(kName, "name"), strings.EqualFold(kName, "header_name"), strings.EqualFold(kName, "headerName"),
		strings.EqualFold(kName, "from_secret_id"), strings.EqualFold(kName, "fromSecretId"), strings.EqualFold(kName, "url"):
		return true, false, false
	case strings.EqualFold(kName, "headers"), strings.EqualFold(kName, "value_from"), strings.EqualFold(kName, "valueFrom"),
		strings.EqualFold(kName, "from_endpoint"), strings.EqualFold(kName, "fromEndpoint"), strings.EqualFold(kName, "inject"):
		return false, true, false
	case strings.EqualFold(kName, "labels"), strings.EqualFold(kName, "resource_attributes"), strings.EqualFold(kName, "resourceAttributes"):
		return false, false, true
	default:
		return false, false, false
	}
}

func (t *lineQuoteParityTracker) validateSafeProtoContainerPairs(msg string, cur, limit int, quote byte, effBS int) bool {
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = true
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: 24, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)

		var kName string
		var afterKey int
		if msg[cur] == '"' || msg[cur] == '\'' || msg[cur] == '\\' {
			keyEnd, okKey := t.scanQuotedEndCached(msg, cur, limit)
			if !okKey {
				break
			}
			var okInner bool
			kName, okInner = extractQuotedInner(msg, cur, keyEnd)
			if !okInner {
				break
			}
			afterKey = keyEnd
		} else {
			i := cur
			for i < limit && (isWordByte(msg[i]) || msg[i] == '-' || msg[i] == '.') {
				i++
			}
			if i == cur {
				break
			}
			kName = msg[cur:i]
			afterKey = i
		}
		sep := skipHorizontalWS(msg, afterKey, limit)
		if sep >= limit || msg[sep] != ':' {
			break
		}
		valPos := skipHorizontalWS(msg, sep+1, limit)
		if valPos >= limit {
			break
		}
		isScalar, isNestedSecret, isNonSecret := isSafeContainerSchemaKey(kName)
		if !isScalar && !isNestedSecret && !isNonSecret {
			break
		}
		var valEnd int
		var okVal bool
		switch {
		case isScalar:
			if msg[valPos] == '"' || msg[valPos] == '\'' || msg[valPos] == '\\' {
				valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
			} else if msg[valPos] == '[' {
				valEnd, okVal = t.scanRedactedPlaceholderEnd(msg, valPos, limit, quote, effBS)
			} else if msg[valPos] != '{' {
				if vEnd, okNum := scanJSONNumberEnd(msg, valPos, limit); okNum {
					valEnd, okVal = vEnd, true
				} else if vEnd, okKW := scanJSONKeywordEnd(msg, valPos, limit); okKW {
					valEnd, okVal = vEnd, true
				} else {
					v := valPos
					for v < limit && (isWordByte(msg[v]) || msg[v] == '-' || msg[v] == '.') {
						v++
					}
					if v > valPos && (v >= limit || isHorizontalOrNewlineWS(msg[v]) || msg[v] == ',') {
						valEnd, okVal = v, true
					}
				}
			}
		case isNestedSecret:
			if msg[valPos] == '{' {
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj &&
					t.validateSafeProtoContainerPairs(msg, valPos+1, objEnd-1, quote, effBS) {
					valEnd, okVal = objEnd, true
				}
			} else if msg[valPos] == '[' && strings.EqualFold(kName, "headers") {
				if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, limit); okArr {
					elemCur := valPos + 1
					elemOK := true
					for {
						elemCur = skipHorizontalWS(msg, elemCur, arrEnd-1)
						if elemCur >= arrEnd-1 {
							break
						}
						if msg[elemCur] != '{' {
							elemOK = false
							break
						}
						elemEnd, okElem := t.scanSimpleContainerEndCached(msg, elemCur, arrEnd-1)
						if !okElem || !t.validateSafeProtoContainerPairs(msg, elemCur+1, elemEnd-1, quote, effBS) {
							elemOK = false
							break
						}
						afterElem := skipHorizontalWS(msg, elemEnd, arrEnd-1)
						if afterElem >= arrEnd-1 {
							break
						}
						if msg[afterElem] == ',' {
							elemCur = afterElem + 1
							continue
						}
						elemOK = false
						break
					}
					if elemOK {
						valEnd, okVal = arrEnd, true
					}
				}
			}
		case isNonSecret:
			switch msg[valPos] {
			case '{':
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj &&
					(t.validateDictPairsInRange(msg, valPos+1, objEnd-1, false, false, quote, effBS) ||
						t.validatePrototextPairsInRange(msg, valPos+1, objEnd-1, quote, effBS)) {
					valEnd, okVal = objEnd, true
				}
			case '[':
				if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, limit); okArr &&
					t.validateListElemsInRange(msg, valPos+1, arrEnd-1, quote, effBS) {
					valEnd, okVal = arrEnd, true
				}
			}
		}
		if !okVal {
			break
		}
		if valEnd < limit && msg[valEnd] == ',' {
			cur = valEnd + 1
			continue
		}
		if valEnd < limit && !isHorizontalOrNewlineWS(msg[valEnd]) {
			break
		}
		cur = valEnd
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: 24, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateSafeHeaderJSONList(msg string, cur, limit int, allowTruncated bool, quote byte, effBS int) bool {
	flags := uint8(26)
	if allowTruncated {
		flags = 28
	}
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = true
			break
		}
		if allowTruncated && (msg[cur] == '\r' || msg[cur] == '\n' || t.startsShallowOuterOpenQuote(msg, cur, limit, quote, effBS)) {
			res = true
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: flags, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)
		if msg[cur] != '{' {
			break
		}
		elemEnd, okElem := t.scanSimpleContainerEndCached(msg, cur, limit)
		if !okElem {
			if allowTruncated {
				res = t.validateSafeHeaderJSONDictInRange(msg, cur+1, limit, true, true, quote, effBS)
			}
			break
		}
		if !t.validateSafeHeaderJSONDictInRange(msg, cur+1, elemEnd-1, false, false, quote, effBS) {
			break
		}
		after := skipHorizontalWS(msg, elemEnd, limit)
		if after >= limit {
			res = true
			break
		}
		if allowTruncated && (msg[after] == '\r' || msg[after] == '\n' || t.startsShallowOuterOpenQuote(msg, after, limit, quote, effBS)) {
			res = true
			break
		}
		if msg[after] == ',' {
			cur = after + 1
			continue
		}
		break
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: flags, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateSafeHeaderJSONDictInRange(msg string, cur, limit int, allowTruncated, hasOpenBrace bool, quote byte, effBS int) bool {
	var flags uint8 = 25
	if allowTruncated {
		flags |= 2
	}
	if hasOpenBrace {
		flags |= 4
	}
	var visited []int
	res := false
	hasBracePrefixedName := false
	hasRedactedLeaf := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = allowTruncated || !hasOpenBrace
			break
		}
		if allowTruncated && (msg[cur] == '\r' || msg[cur] == '\n' || t.startsShallowOuterOpenQuote(msg, cur, limit, quote, effBS)) {
			res = true
			break
		}
		if allowTruncated && msg[cur] == '}' {
			res = false
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: flags, quote: quote, bsLen: effBS}
		if !hasBracePrefixedName && !hasRedactedLeaf {
			if cached, ok := t.elemTailCache[key]; ok {
				res = cached
				break
			}
		}
		visited = append(visited, cur)
		keyEnd, okKey := t.scanQuotedEndCached(msg, cur, limit)
		if !okKey {
			break
		}
		kName, okInner := extractQuotedInner(msg, cur, keyEnd)
		if !okInner {
			break
		}
		colonPos := skipHorizontalWS(msg, keyEnd, limit)
		if colonPos >= limit || msg[colonPos] != ':' {
			break
		}
		valPos := skipHorizontalWS(msg, colonPos+1, limit)
		if allowTruncated && (valPos >= limit || msg[valPos] == '\r' || msg[valPos] == '\n' || t.startsShallowOuterOpenQuote(msg, valPos, limit, quote, effBS)) {
			res = true
			break
		}
		if valPos >= limit {
			break
		}
		isScalar, isNestedSecret, isNonSecret := isSafeContainerSchemaKey(kName)
		isBracePrefixedName := false
		if !isScalar && !isNestedSecret && !isNonSecret {
			if !allowTruncated && effBS > 0 && (kName == "}name" || kName == "},name" || kName == "}]name") {
				kb := 0
				for cur+kb < keyEnd && msg[cur+kb] == '\\' {
					kb++
				}
				if effectiveQuoteBSLen(kb) < effBS {
					isBracePrefixedName = true
					hasBracePrefixedName = true
				}
			}
			if !isBracePrefixedName {
				break
			}
		}
		var valEnd int
		var okVal bool
		switch {
		case isBracePrefixedName:
			if msg[valPos] == '"' || msg[valPos] == '\'' || msg[valPos] == '\\' {
				valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
			}
		case isScalar:
			if strings.EqualFold(kName, "value") || strings.EqualFold(kName, "static") {
				hasRedactedLeaf = true
			}
			if msg[valPos] == '"' || msg[valPos] == '\'' || msg[valPos] == '\\' {
				valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
			} else if msg[valPos] == '[' {
				valEnd, okVal = t.scanRedactedPlaceholderEnd(msg, valPos, limit, quote, effBS)
			} else if msg[valPos] != '{' {
				if msg[valPos] == '-' || (msg[valPos] >= '0' && msg[valPos] <= '9') {
					valEnd, okVal = scanJSONNumberEnd(msg, valPos, limit)
				} else {
					valEnd, okVal = scanJSONKeywordEnd(msg, valPos, limit)
				}
			}
			if !okVal && allowTruncated {
				switch msg[valPos] {
				case '-':
					tail := skipHorizontalWS(msg, valPos+1, limit)
					res = tail >= limit || msg[tail] == '\r' || msg[tail] == '\n' ||
						t.startsShallowOuterOpenQuote(msg, tail, limit, quote, effBS)
				case '"', '\'', '\\':
					b := 0
					for valPos+b < limit && msg[valPos+b] == '\\' {
						b++
					}
					if valPos+b < limit && (msg[valPos+b] == '"' || msg[valPos+b] == '\'') {
						if effectiveQuoteBSLen(b) == b {
							afterOpen := valPos + b + 1
							res = !t.hasAnyQuoteAfter(msg, afterOpen, limit)
						}
					}
				}
			}
		case isNestedSecret:
			hasRedactedLeaf = true
			if msg[valPos] == '{' {
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj {
					if t.validateSafeHeaderJSONDictInRange(msg, valPos+1, objEnd-1, false, false, quote, effBS) {
						valEnd, okVal = objEnd, true
					}
				} else if allowTruncated {
					res = t.validateSafeHeaderJSONDictInRange(msg, valPos+1, limit, true, true, quote, effBS)
				}
			} else if msg[valPos] == '[' && strings.EqualFold(kName, "headers") {
				if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, limit); okArr {
					if t.validateSafeHeaderJSONList(msg, valPos+1, arrEnd-1, false, quote, effBS) {
						valEnd, okVal = arrEnd, true
					}
				} else if allowTruncated {
					res = t.validateSafeHeaderJSONList(msg, valPos+1, limit, true, quote, effBS)
				}
			}
		case isNonSecret:
			valEnd, okVal = t.scanJSONValueEndCached(msg, valPos, limit)
			if okVal {
				if !t.validateStructuredValueEnd(msg, valPos, valEnd, quote, effBS) {
					okVal = false
				}
			} else if allowTruncated && (msg[valPos] == '[' || msg[valPos] == '{') {
				res = !t.hasAnyQuoteAfter(msg, valPos, limit)
			}
		}
		if !okVal {
			break
		}
		after := skipHorizontalWS(msg, valEnd, limit)
		if after >= limit {
			res = allowTruncated || !hasOpenBrace
			break
		}
		if allowTruncated && (msg[after] == '\r' || msg[after] == '\n' || t.startsShallowOuterOpenQuote(msg, after, limit, quote, effBS)) {
			res = true
			break
		}
		if hasOpenBrace && msg[after] == '}' {
			res = t.validateAfterOutermostContainer(msg, after+1, effBS, quote, limit)
			break
		}
		if msg[after] == ',' {
			cur = after + 1
			continue
		}
		break
	}
	if hasBracePrefixedName && !hasRedactedLeaf {
		res = false
	}
	if len(visited) > 0 && !hasBracePrefixedName {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: flags, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

type bareJSONObjMode uint8

const (
	bareJSONModeTopLevel bareJSONObjMode = iota
	bareJSONModeSettings
	bareJSONModeOTelSettings
	bareJSONModeHeaderObj
	bareJSONModeValueFrom
)

func (t *lineQuoteParityTracker) validateAuthArrayQuotedElems(msg string, cur, limit int) bool {
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = len(visited) == 0
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: 41}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)
		valEnd, ok := t.scanQuotedEndCached(msg, cur, limit)
		if !ok {
			break
		}
		after := skipHorizontalWS(msg, valEnd, limit)
		if after >= limit {
			res = true
			break
		}
		if msg[after] == ',' {
			afterComma := skipHorizontalWS(msg, after+1, limit)
			if afterComma >= limit {
				break
			}
			cur = afterComma
			continue
		}
		break
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: 41}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateSafeBareJSONHeadersArray(msg string, cur, limit int, quote byte, effBS int) bool {
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = len(visited) == 0
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: 40, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)
		if msg[cur] != '{' {
			break
		}
		elemEnd, okElem := t.scanSimpleContainerEndCached(msg, cur, limit)
		if !okElem || !t.validateSafeBareJSONObjPairs(msg, cur+1, elemEnd-1, bareJSONModeHeaderObj, quote, effBS) {
			break
		}
		after := skipHorizontalWS(msg, elemEnd, limit)
		if after >= limit {
			res = true
			break
		}
		if msg[after] == ',' {
			afterComma := skipHorizontalWS(msg, after+1, limit)
			if afterComma >= limit {
				break
			}
			cur = afterComma
			continue
		}
		break
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: 40, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateSafeBareJSONObjPairs(msg string, cur, limit int, mode bareJSONObjMode, quote byte, effBS int) bool {
	flags := uint8(32) + uint8(mode)
	var visited []int
	res := false
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			res = len(visited) == 0
			break
		}
		key := elemTailKey{pos: cur, end: limit, flags: flags, quote: quote, bsLen: effBS}
		if cached, ok := t.elemTailCache[key]; ok {
			res = cached
			break
		}
		visited = append(visited, cur)

		keyEnd, okKey := t.scanQuotedEndCached(msg, cur, limit)
		if !okKey {
			break
		}
		kName, okInner := extractQuotedInner(msg, cur, keyEnd)
		if !okInner {
			break
		}
		colonPos := skipHorizontalWS(msg, keyEnd, limit)
		if colonPos >= limit || msg[colonPos] != ':' {
			break
		}
		valPos := skipHorizontalWS(msg, colonPos+1, limit)
		if valPos >= limit {
			break
		}

		var valEnd int
		var okVal bool
		switch {
		case strings.EqualFold(kName, "authorization"):
			if msg[valPos] == '[' {
				if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, limit); okArr &&
					t.validateAuthArrayQuotedElems(msg, valPos+1, arrEnd-1) {
					valEnd, okVal = arrEnd, true
				}
			} else {
				valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
			}

		case logfmtQuotedSecretKeyNameRegex.MatchString(kName):
			if msg[valPos] == '"' || msg[valPos] == '\'' || msg[valPos] == '\\' {
				valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
			} else if msg[valPos] != '{' && msg[valPos] != '[' {
				if msg[valPos] == '-' || (msg[valPos] >= '0' && msg[valPos] <= '9') {
					valEnd, okVal = scanJSONNumberEnd(msg, valPos, limit)
				} else {
					valEnd, okVal = scanJSONKeywordEnd(msg, valPos, limit)
				}
			}

		case mode == bareJSONModeTopLevel && kName == "tenant_id":
			valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)

		case mode == bareJSONModeTopLevel && kName == "settings":
			if msg[valPos] == '{' {
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj &&
					t.validateSafeBareJSONObjPairs(msg, valPos+1, objEnd-1, bareJSONModeSettings, quote, effBS) {
					valEnd, okVal = objEnd, true
				}
			}

		case (mode == bareJSONModeTopLevel || mode == bareJSONModeSettings) &&
			(kName == "open_telemetry_settings" || kName == "openTelemetrySettings"):
			if msg[valPos] == '{' {
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj &&
					t.validateSafeBareJSONObjPairs(msg, valPos+1, objEnd-1, bareJSONModeOTelSettings, quote, effBS) {
					valEnd, okVal = objEnd, true
				}
			}

		case mode == bareJSONModeOTelSettings && kName == "headers":
			switch msg[valPos] {
			case '[':
				if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, limit); okArr &&
					t.validateSafeBareJSONHeadersArray(msg, valPos+1, arrEnd-1, quote, effBS) {
					valEnd, okVal = arrEnd, true
				}
			case '{':
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj &&
					t.validateSafeBareJSONObjPairs(msg, valPos+1, objEnd-1, bareJSONModeHeaderObj, quote, effBS) {
					valEnd, okVal = objEnd, true
				}
			}

		case mode == bareJSONModeHeaderObj && (kName == "name" || kName == "value"):
			valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)

		case mode == bareJSONModeHeaderObj && (kName == "value_from" || kName == "valueFrom"):
			if msg[valPos] == '{' {
				if objEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, limit); okObj &&
					t.validateSafeBareJSONObjPairs(msg, valPos+1, objEnd-1, bareJSONModeValueFrom, quote, effBS) {
					valEnd, okVal = objEnd, true
				}
			}

		case mode == bareJSONModeValueFrom && kName == "static":
			valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
		}

		if !okVal {
			break
		}
		after := skipHorizontalWS(msg, valEnd, limit)
		if after >= limit {
			res = true
			break
		}
		if msg[after] == ',' {
			afterComma := skipHorizontalWS(msg, after+1, limit)
			if afterComma >= limit {
				break
			}
			cur = afterComma
			continue
		}
		break
	}
	if len(visited) > 0 {
		if t.elemTailCache == nil {
			t.elemTailCache = make(map[elemTailKey]bool)
		}
		for _, v := range visited {
			t.elemTailCache[elemTailKey{pos: v, end: limit, flags: flags, quote: quote, bsLen: effBS}] = res
		}
	}
	return res
}

func (t *lineQuoteParityTracker) validateSafeHeaderObjPairs(msg string, cur, limit int, staticOnly bool) bool {
	for {
		cur = skipHorizontalWS(msg, cur, limit)
		if cur >= limit {
			return true
		}
		keyEnd, okKey := t.scanQuotedEndCached(msg, cur, limit)
		if !okKey {
			return false
		}
		kName, okInner := extractQuotedInner(msg, cur, keyEnd)
		if !okInner {
			return false
		}
		colonPos := skipHorizontalWS(msg, keyEnd, limit)
		if colonPos >= limit || msg[colonPos] != ':' {
			return false
		}
		valPos := skipHorizontalWS(msg, colonPos+1, limit)
		if valPos >= limit {
			return false
		}
		var valEnd int
		switch {
		case strings.EqualFold(kName, "static") || (!staticOnly && strings.EqualFold(kName, "value")):
			var okVal bool
			valEnd, okVal = t.scanQuotedEndCached(msg, valPos, limit)
			if !okVal {
				return false
			}
		case !staticOnly && (strings.EqualFold(kName, "value_from") || strings.EqualFold(kName, "valueFrom")):
			if msg[valPos] != '{' {
				return false
			}
			var okObj bool
			valEnd, okObj = t.scanSimpleContainerEndCached(msg, valPos, limit)
			if !okObj || !t.validateSafeHeaderObjPairs(msg, valPos+1, valEnd-1, true) {
				return false
			}
		default:
			return false
		}
		after := skipHorizontalWS(msg, valEnd, limit)
		if after >= limit {
			return true
		}
		if msg[after] == ',' {
			cur = after + 1
			continue
		}
		return false
	}
}

func (t *lineQuoteParityTracker) validateSafeHeaderContainer(msg, keyName string, valPos, boundEnd int) (int, bool) {
	if msg[valPos] != '[' && msg[valPos] != '{' {
		return 0, false
	}
	cEnd, ok := t.scanSimpleContainerEndCached(msg, valPos, boundEnd)
	if !ok {
		return 0, false
	}
	switch {
	case strings.EqualFold(keyName, "headers") && msg[valPos] == '[':
		cur := valPos + 1
		for {
			cur = skipHorizontalWS(msg, cur, cEnd-1)
			if cur >= cEnd-1 {
				return cEnd, true
			}
			if msg[cur] != '{' {
				return 0, false
			}
			elemEnd, okElem := t.scanSimpleContainerEndCached(msg, cur, cEnd-1)
			if !okElem || !t.validateSafeHeaderObjPairs(msg, cur+1, elemEnd-1, false) {
				return 0, false
			}
			after := skipHorizontalWS(msg, elemEnd, cEnd-1)
			if after >= cEnd-1 {
				return cEnd, true
			}
			if msg[after] == ',' {
				cur = after + 1
				continue
			}
			return 0, false
		}
	case (strings.EqualFold(keyName, "headers") || strings.EqualFold(keyName, "inject")) && msg[valPos] == '{':
		if !t.validateSafeHeaderObjPairs(msg, valPos+1, cEnd-1, false) {
			return 0, false
		}
		return cEnd, true
	case (strings.EqualFold(keyName, "value_from") || strings.EqualFold(keyName, "valueFrom")) && msg[valPos] == '{':
		if !t.validateSafeHeaderObjPairs(msg, valPos+1, cEnd-1, true) {
			return 0, false
		}
		return cEnd, true
	default:
		return 0, false
	}
}

func (t *lineQuoteParityTracker) validateLogfmtTail(msg string, cur, boundEnd, effBS int, quote byte) bool {
	startCur := skipHorizontalWS(msg, cur, boundEnd)
	framesMask := quoteFramesMask(t.frames)
	startKey := logfmtTailKey{pos: startCur, boundEnd: boundEnd, quote: quote, bsLen: effBS, framesMask: framesMask}
	if res, ok := t.logfmtTailCache[startKey]; ok {
		return res
	}
	var visited []int
	res := true
	pos := startCur
	for pos < boundEnd {
		pos = skipHorizontalWS(msg, pos, boundEnd)
		if pos >= boundEnd || msg[pos] == '\r' || msg[pos] == '\n' ||
			t.startsShallowOuterOpenQuote(msg, pos, boundEnd, quote, effBS) {
			res = true
			break
		}
		k := logfmtTailKey{pos: pos, boundEnd: boundEnd, quote: quote, bsLen: effBS, framesMask: framesMask}
		if cached, ok := t.logfmtTailCache[k]; ok {
			res = cached
			break
		}
		visited = append(visited, pos)
		if !t.hasAnyQuoteAfter(msg, pos, boundEnd) {
			res = true
			break
		}

		// Reject bare '[...]' arrays after logfmt unconditionally; only admit bare closed JSON '{...}'
		// objects whose every leaf is strictly redacted by Secrets() or matches known non-secret schema keys.
		if msg[pos] == '[' {
			res = false
			break
		}
		if msg[pos] == '{' {
			valEnd, ok := t.scanSimpleContainerEndCached(msg, pos, boundEnd)
			if !ok || !t.validateSafeBareJSONObjPairs(msg, pos+1, valEnd-1, bareJSONModeTopLevel, quote, effBS) {
				res = false
				break
			}
			if valEnd < boundEnd && msg[valEnd] != ',' && !isHorizontalOrNewlineWS(msg[valEnd]) &&
				!t.startsShallowOuterOpenQuote(msg, valEnd, boundEnd, quote, effBS) {
				res = false
				break
			}
			pos = valEnd
			if pos < boundEnd && msg[pos] == ',' {
				pos++
			}
			continue
		}

		var keyName string
		var afterKey int
		keyWasQuoted := false
		if msg[pos] == '"' || msg[pos] == '\'' || msg[pos] == '\\' {
			keyEnd, okKey := t.scanQuotedEndCached(msg, pos, boundEnd)
			if !okKey {
				res = false
				break
			}
			var okInner bool
			keyName, okInner = extractQuotedInner(msg, pos, keyEnd)
			if !okInner || !logfmtQuotedSecretKeyNameRegex.MatchString(keyName) {
				res = false
				break
			}
			keyWasQuoted = true
			afterKey = keyEnd
		} else {
			if !isWordByte(msg[pos]) {
				res = false
				break
			}
			i := pos
			for i < boundEnd && (isWordByte(msg[i]) || msg[i] == '-' || msg[i] == '.') {
				i++
			}
			sepTmp := skipHorizontalWS(msg, i, boundEnd)
			if sepTmp < boundEnd && strings.EqualFold(msg[pos:i], "env") && isWordByte(msg[sepTmp]) {
				pos = sepTmp
				continue
			}
			keyName = msg[pos:i]
			afterKey = i
		}

		sep := skipHorizontalWS(msg, afterKey, boundEnd)
		if sep >= boundEnd || (msg[sep] != '=' && msg[sep] != ':') {
			res = false
			break
		}
		sepByte := msg[sep]
		valPos := skipHorizontalWS(msg, sep+1, boundEnd)
		if valPos >= boundEnd {
			res = true
			break
		}

		if keyWasQuoted {
			// Quoted secret keys in Secrets() ONLY redact:
			// 1. Quoted scalars via quotedAuth/Pass/Token/Key/Cert/SecretPrefixRegex.
			// 2. "authorization": ["...", ...] (':' only, quoted string elements only) via redactAuthArrays.
			if valEnd, okQ := t.scanQuotedEndCached(msg, valPos, boundEnd); okQ {
				pos = valEnd
				if pos < boundEnd && msg[pos] == ',' {
					pos++
				}
				continue
			}
			if sepByte == ':' && strings.EqualFold(keyName, "authorization") && msg[valPos] == '[' {
				if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, boundEnd); okArr &&
					t.validateAuthArrayQuotedElems(msg, valPos+1, arrEnd-1) {
					pos = arrEnd
					if pos < boundEnd && msg[pos] == ',' {
						pos++
					}
					continue
				}
			}
			res = false
			break
		}

		// Unquoted keys:
		// 1. Env-var-only keys (NSC_TOKEN, CACHE_PASSWORD, etc.) are ONLY redacted by envVarPrefixRegex
		//    when sep == '=' with NO horizontal whitespace on either side of '='.
		if envVarOnlyKeyNameRegex.MatchString(keyName) {
			if sepByte != '=' || sep != afterKey || valPos != sep+1 {
				res = false
				break
			}
		}

		// 2. Colon ':' with unquoted key is NEVER logfmt; only admit exact shapes Secrets() redacts
		//    or safe container shapes required by existing tests.
		if sepByte == ':' {
			isAuth := strings.EqualFold(keyName, "authorization")
			isScalarSecretKey := logfmtUnquotedSecretScalarKeyRegex.MatchString(keyName)

			if isAuth {
				if msg[valPos] == '[' {
					if arrEnd, okArr := t.scanSimpleContainerEndCached(msg, valPos, boundEnd); okArr {
						if t.validateAuthArrayQuotedElems(msg, valPos+1, arrEnd-1) {
							pos = arrEnd
							if pos < boundEnd && msg[pos] == ',' {
								pos++
							}
							continue
						}
						inner := strings.TrimLeft(msg[valPos+1:arrEnd-1], " \t")
						if (bearerValueRegex.MatchString(inner) || basicValueRegex.MatchString(inner)) &&
							!t.hasAnyQuoteAfter(msg, valPos, arrEnd) &&
							(arrEnd >= boundEnd || msg[arrEnd] == ',' || isHorizontalOrNewlineWS(msg[arrEnd]) ||
								t.startsShallowOuterOpenQuote(msg, arrEnd, boundEnd, quote, effBS)) {
							pos = arrEnd
							if pos < boundEnd && msg[pos] == ',' {
								pos++
							}
							continue
						}
					}
					res = false
					break
				}
				if valEnd, okQ := t.scanQuotedEndCached(msg, valPos, boundEnd); okQ {
					inner, okInner := extractQuotedInner(msg, valPos, valEnd)
					if okInner && (bearerValueRegex.MatchString(inner) || basicValueRegex.MatchString(inner)) {
						pos = valEnd
						if pos < boundEnd && msg[pos] == ',' {
							pos++
						}
						continue
					}
					res = false
					break
				}
				wEnd := valPos
				for wEnd < boundEnd && isWordByte(msg[wEnd]) {
					wEnd++
				}
				if wEnd > valPos && (strings.EqualFold(msg[valPos:wEnd], "bearer") || strings.EqualFold(msg[valPos:wEnd], "basic")) {
					qPos := skipHorizontalWS(msg, wEnd, boundEnd)
					if qPos > wEnd && qPos < boundEnd {
						if qEnd, okQ := t.scanQuotedEndCached(msg, qPos, boundEnd); okQ {
							pos = qEnd
							if pos < boundEnd && msg[pos] == ',' {
								pos++
							}
							continue
						}
						if msg[qPos] != '{' && msg[qPos] != '[' && !isLogfmtUnquotedScalarStopByte(msg[qPos]) && msg[qPos] != ']' {
							vEnd := qPos
							for vEnd < boundEnd && !isLogfmtUnquotedScalarStopByte(msg[vEnd]) && msg[vEnd] != ']' {
								vEnd++
							}
							if vEnd > qPos {
								pos = vEnd
								if pos < boundEnd && msg[pos] == ',' {
									pos++
								}
								continue
							}
						}
					}
				}
				res = false
				break
			}

			if t.allowTruncatedContainerSibling && strings.EqualFold(keyName, "from_endpoint") && msg[valPos] == '{' {
				if valEnd, okObj := t.scanSimpleContainerEndCached(msg, valPos, boundEnd); okObj &&
					t.validateSafeProtoContainerPairs(msg, valPos+1, valEnd-1, quote, effBS) {
					pos = valEnd
					if pos < boundEnd && msg[pos] == ',' {
						pos++
					}
					continue
				}
				res = false
				break
			}

			if cEnd, okHdr := t.validateSafeHeaderContainer(msg, keyName, valPos, boundEnd); okHdr {
				pos = cEnd
				if pos < boundEnd && msg[pos] == ',' {
					pos++
				}
				continue
			}

			if !isScalarSecretKey {
				res = false
				break
			}
		}

		// 3. Shared scalar validation for unquoted secret keys with ':' and all unquoted keys with '=':
		//    - Quoted scalar (for unquoted authorization=..., require Bearer/Basic prefix).
		if valEnd, okQ := t.scanQuotedEndCached(msg, valPos, boundEnd); okQ {
			if sepByte == '=' && strings.EqualFold(keyName, "authorization") {
				inner, okInner := extractQuotedInner(msg, valPos, valEnd)
				if !okInner || (!bearerValueRegex.MatchString(inner) && !basicValueRegex.MatchString(inner)) {
					res = false
					break
				}
			}
			pos = valEnd
			if pos < boundEnd && msg[pos] == ',' {
				pos++
			}
			continue
		}

		//    - authorization=bearer|basic <scalar> when sepByte == '='
		if sepByte == '=' && strings.EqualFold(keyName, "authorization") {
			wEnd := valPos
			for wEnd < boundEnd && isWordByte(msg[wEnd]) {
				wEnd++
			}
			if wEnd > valPos && (strings.EqualFold(msg[valPos:wEnd], "bearer") || strings.EqualFold(msg[valPos:wEnd], "basic")) {
				qPos := skipHorizontalWS(msg, wEnd, boundEnd)
				if qPos > wEnd && qPos < boundEnd {
					if qEnd, okQ := t.scanQuotedEndCached(msg, qPos, boundEnd); okQ {
						pos = qEnd
						if pos < boundEnd && msg[pos] == ',' {
							pos++
						}
						continue
					}
					if msg[qPos] != '{' && msg[qPos] != '[' && !isLogfmtUnquotedScalarStopByte(msg[qPos]) && msg[qPos] != ']' {
						vEnd := qPos
						for vEnd < boundEnd && !isLogfmtUnquotedScalarStopByte(msg[vEnd]) && msg[vEnd] != ']' {
							vEnd++
						}
						if vEnd > qPos {
							pos = vEnd
							if pos < boundEnd && msg[pos] == ',' {
								pos++
							}
							continue
						}
					}
				}
			}
			res = false
			break
		}

		//    - [REDACTED ...] placeholder (2-pass idempotency for password: [REDACTED PASSWORD], CACHE_PASSWORD=[REDACTED], etc.)
		if redEnd, okRed := t.scanRedactedPlaceholderEnd(msg, valPos, boundEnd, quote, effBS); okRed {
			pos = redEnd
			if pos < boundEnd && msg[pos] == ',' {
				pos++
			}
			continue
		}

		//    - Reject any container '[' / '{' (not logfmt, not redacted here)
		if msg[valPos] == '{' || msg[valPos] == '[' {
			res = false
			break
		}

		//    - Unquoted scalar (must stop on '\\' as well as isEnvVarUnquotedStopByte)
		valStartPos := valPos
		for valPos < boundEnd && !isLogfmtUnquotedScalarStopByte(msg[valPos]) {
			valPos++
		}
		if valPos == valStartPos {
			res = false
			break
		}
		pos = valPos
		if pos < boundEnd && msg[pos] == ',' {
			pos++
		}
	}
	if t.logfmtTailCache == nil {
		t.logfmtTailCache = make(map[logfmtTailKey]bool)
	}
	for _, v := range visited {
		t.logfmtTailCache[logfmtTailKey{pos: v, boundEnd: boundEnd, quote: quote, bsLen: effBS, framesMask: framesMask}] = res
	}
	t.logfmtTailCache[startKey] = res
	return res
}

func (t *lineQuoteParityTracker) looksLikeStructuralCloseAfter(msg string, closeIdx, boundEnd int, quote byte, bsLen int) bool {
	if closeIdx >= boundEnd {
		return true
	}
	p := skipHorizontalWS(msg, closeIdx+1, boundEnd)
	if p >= boundEnd {
		return true
	}
	switch msg[p] {
	case '\r', '\n', ',', '}', ']', ':', ';':
		return true
	}
	return t.startsShallowOuterOpenQuote(msg, p, boundEnd, quote, bsLen)
}

func (t *lineQuoteParityTracker) validateAdjacentDictEntryAfterSpace(msg string, p int, openCtx openFrameContext, cStackIdx, frameIdx, effBS int, quote byte, boundEnd int) bool {
	if quote != '"' || openCtx != openCtxDictVal || cStackIdx == -1 || t.containers[cStackIdx].openCh != '{' {
		return false
	}
	c := t.containers[cStackIdx]
	cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, boundEnd)
	if !ok || cEnd <= p {
		return false
	}
	keyEnd, okKey := t.scanQuotedEndCached(msg, p, cEnd-1)
	if !okKey {
		return false
	}
	colonPos := skipHorizontalWS(msg, keyEnd, cEnd-1)
	if colonPos >= cEnd-1 || msg[colonPos] != ':' {
		return false
	}
	valPos := skipHorizontalWS(msg, colonPos+1, cEnd-1)
	if valPos >= cEnd-1 || msg[valPos] == '"' || msg[valPos] == '\'' || msg[valPos] == '\\' {
		return false
	}
	if !t.validateDictPairsInRange(msg, p, cEnd-1, false, false, quote, effBS) {
		return false
	}
	baseDepth := t.baseContainerDepth(cStackIdx, frameIdx)
	return t.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, boundEnd)
}

func (t *lineQuoteParityTracker) isLikelyClosingQuoteAt(msg string, qIdx, effBS int, quote byte, boundEnd int) bool {
	return t.isLikelyClosingQuoteAtExt(msg, qIdx, effBS, quote, boundEnd, true)
}

func (t *lineQuoteParityTracker) isLikelyClosingQuoteAtExt(msg string, qIdx, effBS int, quote byte, boundEnd int, allowColonKey bool) bool {
	frameIdx := -1
	for i := len(t.frames) - 1; i >= 0; i-- {
		if t.frames[i].quote == quote && t.frames[i].bsLen == effBS {
			frameIdx = i
			break
		}
	}
	if frameIdx == -1 {
		return false
	}
	openCtx := t.frames[frameIdx].ctx
	cStackIdx := t.frames[frameIdx].containerIdx

	afterQ := qIdx + 1
	p := skipHorizontalWS(msg, afterQ, boundEnd)
	// Part 1: immediate boundEnd/EOL/newline or shallower open outer quote.
	if p >= boundEnd || msg[p] == '\r' || msg[p] == '\n' {
		return true
	}
	if t.startsShallowOuterOpenQuote(msg, p, boundEnd, quote, effBS) {
		return true
	}
	if boundEnd < len(msg) && msg[p] == '\\' && t.skipBackslashesCached(msg, p) == boundEnd &&
		t.startsShallowOuterOpenQuote(msg, p, len(msg), quote, effBS) {
		return true
	}

	// Part 2: structural delimiters after closing quote.
	switch msg[p] {
	case '}', ']':
		if cStackIdx == -1 {
			return false
		}
		c := t.containers[cStackIdx]
		if (msg[p] == ']' && (openCtx != openCtxListElem || c.openCh != '[')) ||
			(msg[p] == '}' && (openCtx != openCtxDictVal || c.openCh != '{')) {
			return false
		}
		cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, boundEnd)
		if !ok || cEnd != p+1 {
			return false
		}
		baseDepth := t.baseContainerDepth(cStackIdx, frameIdx)
		return t.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, boundEnd)

	case ':':
		if !allowColonKey {
			return false
		}
		k := skipHorizontalWS(msg, p+1, boundEnd)
		if k >= boundEnd || msg[k] == '\r' || msg[k] == '\n' ||
			t.startsShallowOuterOpenQuote(msg, k, boundEnd, quote, effBS) {
			return true
		}
		ck := colonCacheKey{qIdx: qIdx, openPos: t.openQuoteFramePos(quote, effBS), boundEnd: boundEnd, quote: quote, bsLen: effBS}
		if cached, ok := t.colonCache[ck]; ok {
			return cached
		}
		res := t.isLikelyClosingColonAt(msg, p, k, effBS, quote, boundEnd)
		if t.colonCache == nil {
			t.colonCache = make(map[colonCacheKey]bool)
		}
		t.colonCache[ck] = res
		return res

	case ',':
		switch openCtx {
		case openCtxListElem:
			if cStackIdx == -1 || t.containers[cStackIdx].openCh != '[' {
				return false
			}
			c := t.containers[cStackIdx]
			cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, boundEnd)
			if !ok || cEnd <= p+1 {
				return false
			}
			if !t.validateListElemsInRange(msg, p+1, cEnd-1, quote, effBS) {
				return false
			}
			baseDepth := t.baseContainerDepth(cStackIdx, frameIdx)
			return t.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, boundEnd)

		case openCtxDictVal:
			hasOpenBrace := cStackIdx != -1 && t.containers[cStackIdx].openCh == '{'
			if hasOpenBrace {
				c := t.containers[cStackIdx]
				if cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, boundEnd); ok {
					if cEnd <= p+1 {
						return false
					}
					if !t.validateDictPairsInRange(msg, p+1, cEnd-1, false, false, quote, effBS) {
						return false
					}
					baseDepth := t.baseContainerDepth(cStackIdx, frameIdx)
					return t.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, boundEnd)
				}
			}
			return t.validateDictPairsInRange(msg, p+1, boundEnd, true, hasOpenBrace, quote, effBS)

		case openCtxLogfmtEq:
			afterComma := skipHorizontalWS(msg, p+1, boundEnd)
			if afterComma >= boundEnd || msg[afterComma] == '\r' || msg[afterComma] == '\n' ||
				t.startsShallowOuterOpenQuote(msg, afterComma, boundEnd, quote, effBS) {
				return true
			}
			return t.validateLogfmtTail(msg, afterComma, boundEnd, effBS, quote)

		default:
			return false
		}

	case ';':
		if openCtx != openCtxLogfmtEq {
			return false
		}
		k := skipHorizontalWS(msg, p+1, boundEnd)
		if k >= boundEnd || msg[k] == '\r' || msg[k] == '\n' ||
			t.startsShallowOuterOpenQuote(msg, k, boundEnd, quote, effBS) {
			return true
		}
		return k > p+1 && !t.hasAnyQuoteAfter(msg, k, boundEnd)
	}

	// Part 3: non-delimiter continuations (requires whitespace after closing quote).
	if afterQ == p {
		return false
	}
	if openCtx == openCtxDictVal && startsWithQuoteAt(msg, p, boundEnd, quote, effBS) {
		return t.validateAdjacentDictEntryAfterSpace(msg, p, openCtx, cStackIdx, frameIdx, effBS, quote, boundEnd)
	}
	if openCtx == openCtxLogfmtEq {
		return t.validateLogfmtTail(msg, p, boundEnd, effBS, quote)
	}
	if !t.hasAnyQuoteAfter(msg, p, boundEnd) {
		i := p
		for i < boundEnd && (isWordByte(msg[i]) || msg[i] == '-' || msg[i] == '.') {
			i++
		}
		if i > p && i+1 < boundEnd && msg[i] == '=' {
			valCh := msg[i+1]
			if valCh != '"' && valCh != '\'' && valCh != '\\' {
				return true
			}
		}
	}
	return false
}

func (t *lineQuoteParityTracker) isClosingQuoteBounded(msg string, delimIdx, bsLen int, quote byte, maxBound int) bool {
	t.advanceTo(msg, delimIdx)
	effBS := effectiveQuoteBSLen(bsLen)
	if !hasOpenQuoteFrame(t.frames, quote, effBS) {
		return false
	}
	return t.isClosingQuoteAtCurrentFrames(msg, delimIdx+bsLen, effBS, quote, maxBound)
}

func (t *lineQuoteParityTracker) isClosingQuoteAtCurrentFrames(msg string, qIdx, effBS int, quote byte, maxBound int) bool {
	boundEnd := maxBound
	if boundEnd > len(msg) {
		boundEnd = len(msg)
	}
	for _, f := range t.frames {
		if f.quote != quote || f.bsLen < effBS {
			c := t.findEnclosingCloseCached(msg, qIdx+1, f.quote, f.bsLen)
			if c < boundEnd {
				boundEnd = c
			}
		}
	}
	return t.isLikelyClosingQuoteAt(msg, qIdx, effBS, quote, boundEnd)
}

func (t *lineQuoteParityTracker) enclosingOuterQuote(msg string, delimIdx, startIdx int, quote byte, effBS int) (byte, int, int, bool) {
	t.advanceTo(msg, delimIdx)
	hasOuterDQ := false
	minDQClose := len(msg)
	hasOuterSQ := false
	minSQClose := len(msg)
	for _, f := range t.frames {
		if f.quote == '"' && (quote != '"' || f.bsLen < effBS) {
			c := t.findEnclosingCloseCached(msg, startIdx, f.quote, f.bsLen)
			if !hasOuterDQ || c < minDQClose {
				minDQClose = c
				hasOuterDQ = true
			}
		} else if f.quote == '\'' && (quote != '\'' || f.bsLen < effBS) {
			c := t.findEnclosingCloseCached(msg, startIdx, f.quote, f.bsLen)
			if !hasOuterSQ || c < minSQClose {
				minSQClose = c
				hasOuterSQ = true
			}
		}
	}

	bestFound := false
	var bestQuote byte
	var bestBsLen int
	var bestClose int
	for i := len(t.frames) - 1; i >= 0; i-- {
		f := t.frames[i]
		if f.quote == quote && f.bsLen >= effBS {
			continue
		}
		c := t.findEnclosingCloseCached(msg, startIdx, f.quote, f.bsLen)
		if f.bsLen == 0 && f.quote != quote && c < len(msg) && msg[c] == f.quote {
			bound := len(msg)
			if f.quote == '\'' && hasOuterDQ && minDQClose < bound {
				bound = minDQClose
			} else if f.quote == '"' && hasOuterSQ && minSQClose < bound {
				bound = minSQClose
			}
			if !t.looksLikeStructuralCloseAfter(msg, c, bound, f.quote, f.bsLen) {
				selfClose := t.findEnclosingCloseCachedExt(msg, startIdx, quote, effBS, true)
				if selfClose < len(msg) && selfClose > c {
					continue
				}
			}
		}
		if !bestFound || c < bestClose || (c == bestClose && f.bsLen > bestBsLen) {
			bestFound = true
			bestQuote = f.quote
			bestBsLen = f.bsLen
			bestClose = c
		}
	}
	if !bestFound {
		return 0, 0, 0, false
	}
	return bestQuote, bestBsLen, bestClose, true
}

func (t *lineQuoteParityTracker) enclosingAnyQuoteExt(msg string, advanceIdx, startIdx int, validateOutermost bool) (byte, int, int, int, bool) {
	t.advanceTo(msg, advanceIdx)
	n := len(t.frames)
	if n == 0 {
		return 0, 0, 0, -1, false
	}
	var stackCloses [16]int
	var stackRejected [16]bool
	closes := stackCloses[:0]
	var rejected []bool
	if n > len(stackCloses) {
		closes = make([]int, 0, n)
		rejected = make([]bool, n)
	} else {
		rejected = stackRejected[:n]
		for i := range rejected {
			rejected[i] = false
		}
	}
	for _, f := range t.frames {
		closes = append(closes, t.findEnclosingCloseCached(msg, startIdx, f.quote, f.bsLen))
	}

	for {
		bestIdx := -1
		var bestQuote byte
		var bestBsLen int
		var bestClose int
		for i := n - 1; i >= 0; i-- {
			if rejected[i] {
				continue
			}
			f := t.frames[i]
			c := closes[i]
			better := bestIdx == -1 || c < bestClose
			if !better && c == bestClose {
				if c >= len(msg) || msg[c] == '\r' || msg[c] == '\n' {
					better = f.bsLen > bestBsLen || (f.bsLen == bestBsLen && f.quote == '"')
				} else {
					better = f.bsLen < bestBsLen
				}
			}
			if better {
				bestIdx = i
				bestQuote = f.quote
				bestBsLen = f.bsLen
				bestClose = c
			}
		}
		if bestIdx == -1 {
			return 0, 0, 0, -1, false
		}
		if bestClose >= len(msg) || msg[bestClose] == '\r' || msg[bestClose] == '\n' {
			return bestQuote, bestBsLen, bestClose, bestIdx, true
		}

		hasOuter := false
		outerBound := len(msg)
		for j, g := range t.frames {
			if j == bestIdx || rejected[j] {
				continue
			}
			if g.quote != bestQuote || g.bsLen < bestBsLen {
				cg := closes[j]
				if cg > bestClose && (!hasOuter || cg < outerBound) {
					outerBound = cg
					hasOuter = true
				}
			}
		}
		if hasOuter || validateOutermost {
			if !t.isClosingEnclEndWithBound(msg, bestClose, bestQuote, bestBsLen, outerBound) {
				rejected[bestIdx] = true
				continue
			}
		}
		return bestQuote, bestBsLen, bestClose, bestIdx, true
	}
}

func (t *lineQuoteParityTracker) enclosingAnyQuote(msg string, advanceIdx, startIdx int) (byte, int, int, bool) {
	q, bs, c, _, ok := t.enclosingAnyQuoteExt(msg, advanceIdx, startIdx, false)
	return q, bs, c, ok
}

func (t *lineQuoteParityTracker) enclosingContainerQuote(msg string, advanceIdx, startIdx int) (byte, int, int, int, bool) {
	return t.enclosingAnyQuoteExt(msg, advanceIdx, startIdx, true)
}

func (t *lineQuoteParityTracker) enclCloseEnd(msg string, enclEnd int, enclQuote byte, enclBsLen int) int {
	if enclEnd >= len(msg) || msg[enclEnd] == '\r' || msg[enclEnd] == '\n' {
		return enclEnd
	}
	qIdx := t.skipBackslashesCached(msg, enclEnd)
	if qIdx < len(msg) && msg[qIdx] == enclQuote && effectiveQuoteBSLen(qIdx-enclEnd) <= enclBsLen {
		return qIdx + 1
	}
	return enclEnd
}

func (t *lineQuoteParityTracker) tightenContainerSpan(
	msg string,
	advanceIdx, startIdx int,
	spanEnd, spanCloseEnd int,
	spanQuote byte,
	spanBsLen int,
	hasSpan bool,
) (limit, newSpanEnd, newSpanCloseEnd int, newSpanQuote byte, newSpanBsLen int, newHasSpan bool, enclQuote byte, enclBsLen, enclFrameIdx int, hasEncl bool) {
	limit = len(msg)
	if hasSpan && spanEnd < limit {
		limit = spanEnd
	}
	newSpanEnd = spanEnd
	newSpanCloseEnd = spanCloseEnd
	newSpanQuote = spanQuote
	newSpanBsLen = spanBsLen
	newHasSpan = hasSpan

	eq, ebs, enclEnd, efIdx, okEncl := t.enclosingContainerQuote(msg, advanceIdx, startIdx)
	if !okEncl {
		return
	}
	tighter := enclEnd < limit && msg[enclEnd] != '\r' && msg[enclEnd] != '\n'
	if !hasSpan || tighter {
		enclQuote = eq
		enclBsLen = ebs
		enclFrameIdx = efIdx
		hasEncl = true
	}
	if tighter {
		limit = enclEnd
		newSpanEnd = enclEnd
		newSpanCloseEnd = t.enclCloseEnd(msg, enclEnd, eq, ebs)
		newSpanQuote = eq
		newSpanBsLen = ebs
		newHasSpan = true
	}
	return
}

func (t *lineQuoteParityTracker) deepestDoubleQuoteFrameBefore(maxIdx int) (int, bool) {
	if maxIdx > len(t.frames) {
		maxIdx = len(t.frames)
	}
	for i := maxIdx - 1; i >= 0; i-- {
		if t.frames[i].quote == '"' {
			return t.frames[i].bsLen, true
		}
	}
	return 0, false
}

func (t *lineQuoteParityTracker) isClosingEnclEndWithBound(msg string, enclEnd int, enclQuote byte, enclBsLen int, boundEnd int) bool {
	if enclEnd >= len(msg) || msg[enclEnd] == '\r' || msg[enclEnd] == '\n' {
		return true
	}
	qIdx := t.skipBackslashesCached(msg, enclEnd)
	if qIdx >= len(msg) || msg[qIdx] != enclQuote {
		return false
	}
	b := qIdx - enclEnd
	eff := effectiveQuoteBSLen(b)
	if eff != enclBsLen {
		return false
	}
	return t.isLikelyClosingQuoteAt(msg, qIdx, eff, enclQuote, boundEnd)
}

func findClosingEnclosingQuoteOnLine(s string, startIdx int, quote byte, bsLen int) int {
	step := 2 * (bsLen + 1)
	res := len(s)
	for i := startIdx; i < len(s); {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			res = i
			break
		}
		if ch == '\\' {
			bStart := i
			for i < len(s) && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < len(s) && s[i] == quote {
				if bsLen == 0 {
					if bCount%2 == 0 {
						res = i
						break
					}
				} else {
					if bCount < bsLen || (bsLen%2 == 1 && bCount%2 == 0) {
						res = bStart
						break
					}
					if (bsLen&(bsLen+1)) == 0 && (bCount-bsLen)%(bsLen+1) != 0 {
						outerBS := ((bCount + 1) & -(bCount + 1)) - 1
						res = i - outerBS
						break
					}
					if (bCount-bsLen)%step == 0 {
						res = i - bsLen
						break
					}
				}
				i++
			}
			continue
		}
		if ch == quote {
			res = i
			break
		}
		i++
	}
	if res < startIdx {
		return startIdx
	}
	return res
}

func (t *lineQuoteParityTracker) findEnclosingCloseCached(msg string, startIdx int, quote byte, bsLen int) int {
	return t.findEnclosingCloseCachedExt(msg, startIdx, quote, bsLen, false)
}

func (t *lineQuoteParityTracker) findEnclosingCloseCachedExt(msg string, startIdx int, quote byte, bsLen int, isLookahead bool) int {
	key := quoteFrameKey{quote: quote, bsLen: bsLen}
	pair := t.closeCache[key]
	if pair.cur.valid && startIdx >= pair.cur.scanStart && startIdx <= pair.cur.closeIdx {
		return pair.cur.closeIdx
	}
	if pair.ahead.valid && startIdx >= pair.ahead.scanStart && startIdx <= pair.ahead.closeIdx {
		return pair.ahead.closeIdx
	}
	if pair.ahead2.valid && startIdx >= pair.ahead2.scanStart && startIdx <= pair.ahead2.closeIdx {
		return pair.ahead2.closeIdx
	}
	closeIdx := findClosingEnclosingQuoteOnLine(msg, startIdx, quote, bsLen)
	if t.closeCache == nil {
		t.closeCache = make(map[quoteFrameKey]closeCachePair)
	}
	entry := closeCacheEntry{scanStart: startIdx, closeIdx: closeIdx, valid: true}
	if isLookahead {
		if !pair.ahead.valid || startIdx < pair.ahead.scanStart {
			pair.ahead = entry
		} else if startIdx > pair.ahead.closeIdx {
			if pair.ahead2.valid && startIdx > pair.ahead2.closeIdx {
				pair.ahead = pair.ahead2
			}
			pair.ahead2 = entry
		} else {
			pair.ahead = entry
		}
	} else {
		pair.cur = entry
	}
	t.closeCache[key] = pair
	return closeIdx
}

type unclosedQuoteKey struct {
	bsLen     int
	quote     byte
	scanLimit int
}

func buildMDAuthCanClose(msg string, lineStart, scanEnd int) []bool {
	n := scanEnd - lineStart
	if n <= 0 {
		return nil
	}
	depths := make([]int, n)
	closeDepths := make([]int, n)
	const infDepth = int(^uint(0) >> 1)
	d := 0
	for i := lineStart; i < scanEnd; {
		j := i - lineStart
		depths[j] = d
		closeDepths[j] = infDepth
		ch := msg[i]
		if ch == '[' {
			if loc := redactedPlaceholderPrefixRegex.FindStringIndex(msg[i:scanEnd]); loc != nil {
				for k := 0; k < loc[1] && j+k < n; k++ {
					depths[j+k] = d
					closeDepths[j+k] = infDepth
				}
				i += loc[1]
				continue
			}
			d++
		} else if ch == ']' {
			d--
			closeDepths[j] = d
		}
		i++
	}
	canClose := make([]bool, n)
	minAfter := infDepth
	for j := n - 1; j >= 0; j-- {
		canClose[j] = minAfter < depths[j]
		if closeDepths[j] < minAfter {
			minAfter = closeDepths[j]
		}
	}
	return canClose
}

func redactMDAuthHeaders(msg string) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	var activeLimit, activeLineStart, activeScanEnd, activeFailCount int
	var activeCanClose []bool
	pos := 0
	for pos < len(msg) {
		loc := mdAuthHeaderPrefixRegex.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		matchStart := pos + loc[0]
		if !isJSONEscapeWordBoundary(msg, matchStart) {
			nextPos := matchStart + 1
			if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, _, _, _, hasSpan := spanCursor.lookup(matchStart)
		limit := len(msg)
		if hasSpan {
			limit = spanEnd
		}
		valStart := pos + loc[1]
		if valStart >= limit {
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}
		hasEncl := false
		if _, _, enclEnd, okEncl := parity.enclosingAnyQuote(msg, matchStart, valStart); okEncl {
			if enclEnd < limit && msg[enclEnd] != '\r' && msg[enclEnd] != '\n' {
				limit = enclEnd
				hasEncl = true
			} else if !hasSpan {
				if enclEnd < limit {
					limit = enclEnd
				}
				hasEncl = true
			}
			if valStart >= limit {
				out.WriteString(msg[pos:valStart])
				pos = valStart
				continue
			}
		}
		var closeIdx int
		var ok bool
		if msg[valStart] != ']' && activeCanClose != nil && limit == activeLimit && valStart >= activeLineStart && valStart < activeScanEnd {
			if activeCanClose[valStart-activeLineStart] {
				closeIdx, ok = findMDAuthHeaderEnd(msg[:limit], valStart)
			} else {
				ok = false
			}
		} else {
			closeIdx, ok = findMDAuthHeaderEnd(msg[:limit], valStart)
			if !ok && msg[valStart] != ']' {
				if activeCanClose == nil && limit == activeLimit && valStart >= activeLineStart && valStart < activeScanEnd {
					activeFailCount++
					if activeFailCount >= 2 {
						activeCanClose = buildMDAuthCanClose(msg, activeLineStart, activeScanEnd)
					}
				} else {
					scanEnd := limit
					for k := valStart; k < limit; k++ {
						if msg[k] == '\r' || msg[k] == '\n' {
							scanEnd = k
							break
						}
					}
					activeLimit = limit
					activeLineStart = valStart
					activeScanEnd = scanEnd
					activeFailCount = 1
					activeCanClose = nil
				}
			}
		}
		if !ok {
			if (hasSpan || hasEncl) && valStart < limit && msg[valStart] != ']' && !strings.ContainsAny(msg[valStart:limit], "\r\n") {
				trimmed := strings.TrimSpace(msg[valStart:limit])
				if trimmed != "" && !redactedPlaceholderRegex.MatchString(trimmed) {
					p1 := msg[pos+loc[2] : pos+loc[3]]
					p2 := msg[pos+loc[4] : pos+loc[5]]
					p3 := msg[pos+loc[6] : pos+loc[7]]
					out.WriteString(msg[pos:matchStart])
					out.WriteString(p1 + p2 + p3)
					if strings.EqualFold(p2, "basic") {
						out.WriteString("[REDACTED SECRET]")
					} else {
						out.WriteString("[REDACTED TOKEN]")
					}
					pos = limit
					continue
				}
			}
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}
		p1 := msg[pos+loc[2] : pos+loc[3]]
		p2 := msg[pos+loc[4] : pos+loc[5]]
		p3 := msg[pos+loc[6] : pos+loc[7]]
		out.WriteString(msg[pos:matchStart])
		out.WriteString(p1 + p2 + p3)
		if strings.EqualFold(p2, "basic") {
			out.WriteString("[REDACTED SECRET]")
		} else {
			out.WriteString("[REDACTED TOKEN]")
		}
		out.WriteByte(']')
		pos = closeIdx + 1
	}
	return out.String()
}

func redactAuthArrays(msg string) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	var tracker unclosedDelimTracker
	pos := 0
	for pos < len(msg) {
		loc := authArrayPrefixRegex.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		m := extractDelimitedPrefixMatch(msg, pos, loc)
		if !m.validQuotes || !isJSONEscapeWordBoundary(msg, m.keyStart) {
			nextPos := m.keyStart + 1
			if !m.validQuotes && m.keyStart > pos {
				nextPos = m.keyStart
			} else if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}

		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan := spanCursor.lookup(m.openIdx)
		advanceIdx := m.keyStart
		if m.quote != "" {
			advanceIdx = m.openIdx + 1
		}
		limit, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan, _, _, _, hasEncl := parity.tightenContainerSpan(
			msg, advanceIdx, m.openIdx+1, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan,
		)

		outerQuote := outerQuoteByte(m.quote)
		trackerKey := unclosedDelimKey{
			hasSpan:    hasSpan,
			boundEnd:   limit,
			bsLen:      m.bsLen,
			outerQuote: outerQuote,
			openChar:   '[',
			closeChar:  ']',
		}

		var endIdx, containerBsLen int
		var resolvedOuterQuote byte
		var ok bool
		if entry, hit := tracker.lookup(trackerKey, m.openIdx); hit {
			endIdx = entry.boundEnd
			containerBsLen = entry.bsLen
			resolvedOuterQuote = entry.outerQuote
			ok = false
		} else {
			var scanEndIdx int
			endIdx, scanEndIdx, containerBsLen, resolvedOuterQuote, ok = scanBalancedDelimitedEndExtWithQuoteBounded(msg, m.openIdx, '[', ']', m.bsLen, outerQuote, true, true, spanEnd, spanQuote, spanBsLen, hasSpan)
			if !ok {
				tracker.onUnclosed(msg, trackerKey, m.openIdx, endIdx, scanEndIdx, limit, containerBsLen, resolvedOuterQuote, true)
			}
		}
		if m.bsLen == 0 && resolvedOuterQuote != 0 {
			outerQuote = resolvedOuterQuote
		}
		if endIdx <= m.openIdx {
			endIdx = m.openIdx + 1
		}
		if endIdx > len(msg) {
			endIdx = len(msg)
		}
		if ok && redactedPlaceholderRegex.MatchString(msg[m.openIdx:endIdx]) {
			out.WriteString(msg[pos:endIdx])
			pos = endIdx
			continue
		}
		out.WriteString(msg[pos : m.openIdx+1])

		var body strings.Builder
		hasQuoted := false
		braceDepth := 0
		nonSecretDepth := 0
		unqStart := -1
		flushUnquoted := func(segEnd int) {
			if unqStart < 0 || unqStart >= segEnd {
				unqStart = -1
				return
			}
			seg := msg[unqStart:segEnd]
			unqStart = -1
			trimmed := strings.TrimSpace(seg)
			if trimmed == "" {
				body.WriteString(seg)
				return
			}
			leadLen := len(seg) - len(strings.TrimLeft(seg, " \t\r\n"))
			trailLen := len(seg) - len(strings.TrimRight(seg, " \t\r\n"))
			leadWS := seg[:leadLen]
			trailWS := seg[len(seg)-trailLen:]
			if braceDepth == 0 {
				if redactedPlaceholderRegex.MatchString(trimmed) {
					body.WriteString(seg)
					return
				}
				if (strings.EqualFold(trimmed, "bearer") || strings.EqualFold(trimmed, "basic")) &&
					segEnd < endIdx && (msg[segEnd] == '\\' || msg[segEnd] == '"' || msg[segEnd] == '\'') {
					body.WriteString(seg)
					return
				}
				body.WriteString(leadWS)
				body.WriteString(redactAuthValue(trimmed))
				body.WriteString(trailWS)
				return
			}
			if nonSecretDepth > 0 && braceDepth >= nonSecretDepth {
				body.WriteString(seg)
				return
			}
			if colonIdx := strings.IndexByte(trimmed, ':'); colonIdx != -1 {
				keyPart := trimmed[:colonIdx+1]
				afterColon := trimmed[colonIdx+1:]
				valTrimmed := strings.TrimSpace(afterColon)
				if valTrimmed == "" || redactedPlaceholderRegex.MatchString(valTrimmed) ||
					valTrimmed == "true" || valTrimmed == "false" || valTrimmed == "null" {
					body.WriteString(seg)
					return
				}
				if (strings.EqualFold(valTrimmed, "bearer") || strings.EqualFold(valTrimmed, "basic")) &&
					segEnd < endIdx && (msg[segEnd] == '\\' || msg[segEnd] == '"' || msg[segEnd] == '\'') {
					body.WriteString(seg)
					return
				}
				afterColonWS := afterColon[:len(afterColon)-len(strings.TrimLeft(afterColon, " \t\r\n"))]
				body.WriteString(leadWS)
				body.WriteString(keyPart)
				body.WriteString(afterColonWS)
				body.WriteString(redactAuthValue(valTrimmed))
				body.WriteString(trailWS)
				return
			}
			if redactedPlaceholderRegex.MatchString(trimmed) ||
				trimmed == "true" || trimmed == "false" || trimmed == "null" ||
				((strings.EqualFold(trimmed, "bearer") || strings.EqualFold(trimmed, "basic")) &&
					segEnd < endIdx && (msg[segEnd] == '\\' || msg[segEnd] == '"' || msg[segEnd] == '\'')) {
				body.WriteString(seg)
				return
			}
			body.WriteString(leadWS)
			body.WriteString(redactAuthValue(trimmed))
			body.WriteString(trailWS)
		}

		i := m.openIdx + 1
		for i < endIdx {
			ch := msg[i]
			if ch == '{' {
				flushUnquoted(i)
				braceDepth++
				body.WriteByte(ch)
				i++
				continue
			}
			if ch == '}' {
				flushUnquoted(i)
				if braceDepth > 0 {
					braceDepth--
				}
				if nonSecretDepth > 0 && braceDepth < nonSecretDepth {
					nonSecretDepth = 0
				}
				body.WriteByte(ch)
				i++
				continue
			}
			if ch == ',' {
				flushUnquoted(i)
				if nonSecretDepth > 0 && braceDepth <= nonSecretDepth {
					nonSecretDepth = 0
				}
				body.WriteByte(ch)
				i++
				continue
			}
			if ok && i == endIdx-1 && ch == ']' {
				flushUnquoted(i)
				body.WriteByte(ch)
				i++
				continue
			}
			if ch == '\\' || ch == '"' || ch == '\'' {
				bsStart := i
				for i < endIdx && msg[i] == '\\' {
					i++
				}
				bCount := i - bsStart
				if i < endIdx && (msg[i] == '"' || msg[i] == '\'') {
					quote := msg[i]
					var elemBsLen int
					prefixEnd := bsStart
					if containerBsLen > 0 && quote == outerQuote {
						if (containerBsLen&(containerBsLen+1)) == 0 && (bCount-containerBsLen)%(containerBsLen+1) != 0 {
							// Reached a shallower outer closing quote (possibly preceded by literal backslashes).
							flushUnquoted(bsStart)
							body.WriteString(msg[bsStart:endIdx])
							break
						}
						if bCount < containerBsLen {
							// Reached an outer closing quote before container closed; stop safely.
							flushUnquoted(bsStart)
							body.WriteString(msg[bsStart:endIdx])
							break
						}
						if containerBsLen%2 == 1 && bCount%2 == 0 {
							// Reached an outer unescaped quote preceded by literal backslashes.
							flushUnquoted(bsStart)
							body.WriteString(msg[bsStart:endIdx])
							break
						}
						if (bCount-containerBsLen)%2 != 0 {
							flushUnquoted(bsStart)
							hasQuoted = true
							body.WriteString(msg[bsStart : i+1])
							i++
							continue
						}
						containerStep := 2 * (containerBsLen + 1)
						if (bCount-containerBsLen)%containerStep == 0 {
							elemBsLen = containerBsLen
							prefixEnd = i - elemBsLen
						} else {
							elemBsLen = bCount
							prefixEnd = bsStart
						}
					} else if bCount%2 != 0 {
						elemBsLen = bCount
					} else {
						elemBsLen = 0
						prefixEnd = i
					}
					flushUnquoted(bsStart)
					hasQuoted = true
					valStart := i + 1
					scanLimit := endIdx
					if hasSpan && endIdx == spanEnd && spanCloseEnd > spanEnd {
						scanLimit = spanCloseEnd
					} else if ((containerBsLen > 0 && quote == outerQuote) || elemBsLen > 0) && endIdx < len(msg) {
						maxLookahead := containerBsLen
						if elemBsLen > maxLookahead {
							maxLookahead = elemBsLen
						}
						targetQ := quote
						if containerBsLen > 0 && quote == outerQuote {
							targetQ = outerQuote
						}
						j := endIdx
						for j < len(msg) && j-endIdx < maxLookahead && msg[j] == '\\' {
							j++
						}
						if j < len(msg) && msg[j] == targetQ {
							scanLimit = j + 1
						}
					}
					valEnd, closeEnd, found := scanQuotedValueEnd(msg[:scanLimit], valStart, elemBsLen, quote)
					if found {
						if closeEnd > endIdx {
							closeEnd = endIdx
						}
						if valEnd > endIdx {
							valEnd = endIdx
						}
						body.WriteString(msg[bsStart:prefixEnd])
						body.WriteString(msg[prefixEnd:valStart])
						isDictKey := false
						if braceDepth > 0 {
							afterQ := skipHorizontalWS(msg, closeEnd, endIdx)
							if afterQ < endIdx && msg[afterQ] == ':' {
								isDictKey = true
							}
						}
						origElem := msg[valStart:valEnd]
						if isDictKey {
							if strings.EqualFold(origElem, "labels") || strings.EqualFold(origElem, "resource_attributes") || strings.EqualFold(origElem, "resourceAttributes") {
								if nonSecretDepth == 0 {
									nonSecretDepth = braceDepth
								}
							} else if nonSecretDepth > 0 && braceDepth <= nonSecretDepth {
								nonSecretDepth = 0
							}
						}
						if isDictKey || (nonSecretDepth > 0 && braceDepth >= nonSecretDepth) ||
							redactedPlaceholderRegex.MatchString(strings.TrimSpace(origElem)) {
							body.WriteString(origElem)
						} else {
							body.WriteString(redactAuthValue(origElem))
						}
						body.WriteString(msg[valEnd:closeEnd])
						i = closeEnd
						continue
					}
					if hasSpan && braceDepth == 0 && valStart < endIdx && !strings.ContainsAny(msg[valStart:endIdx], "\r\n") {
						origVal := msg[valStart:endIdx]
						redacted := redactAuthValue(origVal)
						if redacted != origVal && !redactedPlaceholderRegex.MatchString(strings.TrimSpace(origVal)) {
							body.WriteString(msg[bsStart:prefixEnd])
							body.WriteString(msg[prefixEnd:valStart])
							body.WriteString(redacted)
							i = endIdx
							continue
						}
					}
					body.WriteString(msg[bsStart : i+1])
					i++
					continue
				}
				if unqStart == -1 {
					unqStart = bsStart
				}
				continue
			}
			if unqStart == -1 {
				unqStart = i
			}
			i++
		}
		flushUnquoted(endIdx)
		innerEnd := endIdx
		if ok && innerEnd > m.openIdx+1 && msg[innerEnd-1] == ']' {
			innerEnd--
		}
		inner := strings.TrimSpace(msg[m.openIdx+1 : innerEnd])
		shouldDeferToMDAuth := false
		if !hasQuoted {
			if strings.EqualFold(inner, "bearer") || strings.EqualFold(inner, "basic") {
				shouldDeferToMDAuth = true
			} else if bearerValueRegex.MatchString(inner) || basicValueRegex.MatchString(inner) {
				if ok || hasSpan || hasEncl || strings.ContainsAny(msg[m.openIdx+1:innerEnd], "\r\n") {
					shouldDeferToMDAuth = true
				} else if !strings.Contains(inner, ",") {
					if loc := mdAuthHeaderPrefixRegex.FindStringIndex(inner); loc != nil &&
						strings.Contains(inner[:loc[0]], "[") &&
						strings.Contains(inner[loc[1]:], "]") {
						shouldDeferToMDAuth = true
					}
				}
			}
		}
		if !hasQuoted && inner != "" &&
			!strings.ContainsAny(msg[m.openIdx+1:innerEnd], "\r\n") &&
			!strings.EqualFold(inner, "bearer") && !strings.EqualFold(inner, "basic") &&
			!bearerValueRegex.MatchString(inner) && !basicValueRegex.MatchString(inner) &&
			!redactedPlaceholderRegex.MatchString(inner) {
			out.WriteString("[REDACTED TOKEN]")
			if ok && endIdx > innerEnd {
				out.WriteString(msg[innerEnd:endIdx])
			}
		} else if shouldDeferToMDAuth {
			out.WriteString(msg[m.openIdx+1 : endIdx])
		} else {
			out.WriteString(body.String())
		}
		pos = endIdx
	}
	return out.String()
}

type noCloseQuoteLoopKey struct {
	bsLen            int
	quote            byte
	limit            int
	scanLimit        int
	hadOpenSameQuote bool
	colonKeyCtx      colonKeyContext
	openCtx          openFrameContext
	containerOpenIdx int
	framesMask       uint64
}

func quoteFramesMask(frames []quoteStackFrame) uint64 {
	var mask uint64
	for _, f := range frames {
		k := bits.Len(uint(f.bsLen+1)) - 1
		if k >= 0 && k < 32 {
			bit := 2 * k
			if f.quote == '\'' {
				bit++
			}
			mask |= uint64(1) << bit
		}
	}
	return mask
}

func (t *lineQuoteParityTracker) containerBoundForLoopKey(msg string, cStackIdx, limit int) (int, int, bool) {
	if cStackIdx == -1 {
		return -1, 0, false
	}
	c := t.containers[cStackIdx]
	if c.openCh != '{' && c.openCh != '[' {
		return -1, 0, false
	}
	cEnd, ok := t.scanSimpleContainerEndCached(msg, c.openIdx, limit)
	if !ok {
		if c.openCh == '[' {
			return -3, 0, false
		}
		return -2, 0, false
	}
	return c.openIdx, cEnd, true
}

func (t *lineQuoteParityTracker) buildNoCloseLoopKey(msg string, openPos, bsLen, effBS int, quote byte, limit, scanLimit int, hadOpenSameQuote bool) (noCloseQuoteLoopKey, openFrameContext, int, int, bool) {
	colonKeyCtx := colonKeyOther
	openCtx := openCtxOther
	cStackIdx := -1
	if hadOpenSameQuote {
		colonKeyCtx = t.classifyColonKeyContext(msg, effBS, quote)
		for i := len(t.frames) - 1; i >= 0; i-- {
			if t.frames[i].quote == quote && t.frames[i].bsLen == effBS {
				openCtx = t.frames[i].ctx
				cStackIdx = t.frames[i].containerIdx
				break
			}
		}
	} else {
		openCtx, cStackIdx = t.classifyNewFrameContext(msg, effBS, openPos)
	}
	containerOpenIdx, cEnd, hasClosedC := t.containerBoundForLoopKey(msg, cStackIdx, limit)
	return noCloseQuoteLoopKey{
		bsLen:            bsLen,
		quote:            quote,
		limit:            limit,
		scanLimit:        scanLimit,
		hadOpenSameQuote: hadOpenSameQuote,
		colonKeyCtx:      colonKeyCtx,
		openCtx:          openCtx,
		containerOpenIdx: containerOpenIdx,
		framesMask:       quoteFramesMask(t.frames),
	}, openCtx, cStackIdx, cEnd, hasClosedC
}

func scanNoCloseLoopQuoted(
	parity *lineQuoteParityTracker,
	noCloseLoopEnd map[noCloseQuoteLoopKey]int,
	loopKey noCloseQuoteLoopKey,
	openCtx openFrameContext,
	cStackIdx, cEnd int,
	hasClosedC bool,
	msg string,
	startIdx, bsLen, effBS int,
	quote byte,
	limit, scanLimit int,
	hadOpenSameQuote, allowOuterClose bool,
) (int, int, bool, bool) {
	if noCloseUntil, hit := noCloseLoopEnd[loopKey]; hit && startIdx < noCloseUntil {
		return 0, 0, false, false
	}
	searchFrom := startIdx
	firstCandidate := true
	skippedInnerClose := false
	for searchFrom < scanLimit {
		if hasClosedC && searchFrom >= cEnd {
			afterKey := loopKey
			afterKey.containerOpenIdx = -1
			if noCloseUntil, hit := noCloseLoopEnd[afterKey]; hit && searchFrom < noCloseUntil {
				break
			}
		}
		valEnd, closeEnd, ok := scanQuotedValueEndExt(msg[:scanLimit], searchFrom, bsLen, quote, allowOuterClose)
		if !ok {
			break
		}
		if closeEnd == valEnd && valEnd < limit && !parity.startsShallowOuterOpenQuote(msg, valEnd, limit, quote, effBS) {
			b := 0
			for valEnd+b < scanLimit && msg[valEnd+b] == '\\' {
				b++
			}
			if valEnd+b < scanLimit && (msg[valEnd+b] == '"' || msg[valEnd+b] == '\'') {
				searchFrom = valEnd + b + 1
				continue
			}
			break
		}
		isFirst := firstCandidate
		firstCandidate = false
		allowColonKey := isFirst && (!hasClosedC || closeEnd <= cEnd)
		if !shouldSkipInnerClose(parity, msg, valEnd, closeEnd, bsLen, effBS, quote, limit, hadOpenSameQuote, openCtx, cStackIdx, allowColonKey, isFirst) {
			return valEnd, closeEnd, true, skippedInnerClose
		}
		if closeEnd > valEnd {
			skippedInnerClose = true
		}
		searchFrom = closeEnd
	}
	eol := min(parity.lineEndAt(msg, startIdx), scanLimit)
	noCloseLoopEnd[loopKey] = eol
	if hasClosedC {
		afterKey := loopKey
		afterKey.containerOpenIdx = -1
		noCloseLoopEnd[afterKey] = eol
	}
	return 0, 0, false, skippedInnerClose
}

func (t *lineQuoteParityTracker) isAtShallowOuterQuoteOrEOL(msg string, p, limit, effBS int, quote byte) bool {
	if p >= limit || msg[p] == '\r' || msg[p] == '\n' {
		return true
	}
	if t.startsShallowOuterOpenQuote(msg, p, limit, quote, effBS) {
		return true
	}
	if limit < len(msg) && msg[p] == '\\' && t.skipBackslashesCached(msg, p) == limit &&
		t.startsShallowOuterOpenQuote(msg, p, len(msg), quote, effBS) {
		return true
	}
	return false
}

func (t *lineQuoteParityTracker) hasSuspiciousUnclosedTailQuote(msg string, p, limit int) bool {
	if t.hasClosedQuoteAfter(msg, p, limit) {
		return true
	}
	t.ensureLineQuoteMasks(msg, p)
	totalQuotes := 0
	mask := t.lineQuoteAnyMask
	for mask != 0 {
		bitIdx := bits.TrailingZeros64(mask)
		mask &= mask - 1
		k := bitIdx / 2
		q := byte('"')
		if bitIdx%2 == 1 {
			q = '\''
		}
		eff := (1 << k) - 1
		qIdx, ok := t.singleQuoteIdxAfter(msg, p, q, eff, limit)
		if !ok {
			continue
		}
		if q == '\'' && eff == 0 && qIdx >= t.lineStart+2 &&
			(msg[qIdx-1] == 's' || msg[qIdx-1] == 'S') && isWordByte(msg[qIdx-2]) &&
			(qIdx+1 >= limit || isHorizontalOrNewlineWS(msg[qIdx+1])) {
			continue
		}
		totalQuotes++
		if totalQuotes >= 2 {
			return true
		}
		delimStart := qIdx - eff
		if delimStart <= p || (msg[delimStart-1] != ' ' && msg[delimStart-1] != '\t') ||
			qIdx+1 >= limit || isHorizontalOrNewlineWS(msg[qIdx+1]) {
			return true
		}
	}
	return false
}

func shouldSkipInnerClose(parity *lineQuoteParityTracker, msg string, valEnd, closeEnd, bsLen, effBS int, quote byte, limit int, hadOpenSameQuote bool, openCtx openFrameContext, cStackIdx int, allowColonKey, isFirst bool) bool {
	if bsLen != effBS || closeEnd <= valEnd {
		return false
	}
	if hadOpenSameQuote {
		return !parity.isLikelyClosingQuoteAtExt(msg, closeEnd-1, effBS, quote, limit, allowColonKey)
	}

	p := skipHorizontalWS(msg, closeEnd, limit)
	if parity.isAtShallowOuterQuoteOrEOL(msg, p, limit, effBS, quote) {
		return false
	}
	if p == closeEnd {
		switch msg[p] {
		case ',', '}', ']', ';', ':', ')', '.', '&', '>':
		default:
			if isWordByte(msg[p]) || msg[p] == '"' || msg[p] == '\'' || msg[p] == '\\' {
				return true
			}
			return parity.hasAnyQuoteAfter(msg, closeEnd, limit)
		}
	}

	if openCtx == openCtxDictVal || openCtx == openCtxListElem {
		switch msg[p] {
		case '}', ']':
			if cStackIdx == -1 {
				return true
			}
			c := parity.containers[cStackIdx]
			if (msg[p] == ']' && (openCtx != openCtxListElem || c.openCh != '[')) ||
				(msg[p] == '}' && (openCtx != openCtxDictVal || c.openCh != '{')) {
				return true
			}
			cEnd, ok := parity.scanSimpleContainerEndCached(msg, c.openIdx, limit)
			if !ok {
				return !parity.validateAfterOutermostContainer(msg, p+1, effBS, quote, limit)
			}
			if cEnd != p+1 {
				return true
			}
			baseDepth := parity.baseContainerDepth(cStackIdx, len(parity.frames))
			return !parity.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, limit)

		case ',':
			if openCtx == openCtxListElem {
				if cStackIdx == -1 || parity.containers[cStackIdx].openCh != '[' {
					return true
				}
				c := parity.containers[cStackIdx]
				cEnd, ok := parity.scanSimpleContainerEndCached(msg, c.openIdx, limit)
				if !ok || cEnd <= p+1 {
					return true
				}
				if !parity.validateListElemsInRange(msg, p+1, cEnd-1, quote, effBS) {
					return true
				}
				baseDepth := parity.baseContainerDepth(cStackIdx, len(parity.frames))
				return !parity.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, limit)
			}
			hasOpenBrace := cStackIdx != -1 && parity.containers[cStackIdx].openCh == '{'
			if hasOpenBrace {
				c := parity.containers[cStackIdx]
				if cEnd, ok := parity.scanSimpleContainerEndCached(msg, c.openIdx, limit); ok {
					if cEnd <= p+1 {
						return true
					}
					if !parity.validateDictPairsInRange(msg, p+1, cEnd-1, false, false, quote, effBS) {
						return true
					}
					baseDepth := parity.baseContainerDepth(cStackIdx, len(parity.frames))
					return !parity.validateNestedContainerAfter(msg, cEnd, baseDepth, cStackIdx-1, effBS, quote, limit)
				}
			}
			return !parity.validateDictPairsInRange(msg, p+1, limit, true, hasOpenBrace, quote, effBS)
		}

		if p > closeEnd && openCtx == openCtxDictVal && startsWithQuoteAt(msg, p, limit, quote, effBS) {
			return !parity.validateAdjacentDictEntryAfterSpace(msg, p, openCtx, cStackIdx, len(parity.frames), effBS, quote, limit)
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, p, limit)
	}

	switch msg[p] {
	case '}', ']':
		if openCtx == openCtxOther {
			return !parity.validateAfterOutermostContainer(msg, p, effBS, quote, limit)
		}
		wantOpen := byte('{')
		if msg[p] == ']' {
			wantOpen = '['
		}
		if cStackIdx == -1 || parity.containers[cStackIdx].openCh != wantOpen {
			return true
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, p, limit)

	case ')':
		if openCtx == openCtxLogfmtEq && !isFirst {
			return true
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, p, limit)
	}

	if msg[p] == ':' && (openCtx == openCtxLogfmtEq || !isFirst) {
		return true
	}

	if !parity.hasAnyQuoteAfter(msg, p, limit) {
		return false
	}

	switch msg[p] {
	case ',':
		afterComma := skipHorizontalWS(msg, p+1, limit)
		if parity.isAtShallowOuterQuoteOrEOL(msg, afterComma, limit, effBS, quote) {
			return false
		}
		if parity.allowTruncatedContainerSibling && openCtx == openCtxOther &&
			parity.implicitOpenBrace && !parity.strippedDictFailed &&
			startsWithQuoteAt(msg, afterComma, limit, quote, effBS) &&
			parity.validateSafeHeaderJSONDictInRange(msg, afterComma, limit, false, true, quote, effBS) {
			return false
		}
		if (openCtx == openCtxLogfmtEq || openCtx == openCtxOther) && parity.validateLogfmtTail(msg, afterComma, limit, effBS, quote) {
			return false
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, afterComma, limit)

	case ';':
		afterSemi := skipHorizontalWS(msg, p+1, limit)
		if parity.isAtShallowOuterQuoteOrEOL(msg, afterSemi, limit, effBS, quote) {
			return false
		}
		if openCtx == openCtxLogfmtEq && parity.validateLogfmtTail(msg, afterSemi, limit, effBS, quote) {
			return false
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, afterSemi, limit)

	case ':':
		if openCtx == openCtxLogfmtEq || !isFirst {
			return true
		}
		afterColon := skipHorizontalWS(msg, p+1, limit)
		if parity.isAtShallowOuterQuoteOrEOL(msg, afterColon, limit, effBS, quote) {
			return false
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, afterColon, limit)

	default:
		if p > closeEnd && (openCtx == openCtxLogfmtEq || openCtx == openCtxOther) && parity.validateLogfmtTail(msg, p, limit, effBS, quote) {
			return false
		}
		return parity.hasSuspiciousUnclosedTailQuote(msg, p, limit)
	}
}

func (t *lineQuoteParityTracker) advanceStrippedDictCursorTo(msg string, targetKeyStart int, quote byte, effBS int) bool {
	if !t.implicitOpenBrace || t.strippedDictFailed {
		return false
	}
	cur := t.strippedDictCursor
	if cur == 0 {
		cur = skipHorizontalWS(msg, 0, len(msg))
		if t.allowLeadingComma && cur < len(msg) && msg[cur] == ',' {
			cur = skipHorizontalWS(msg, cur+1, len(msg))
		}
	}
	for cur < targetKeyStart {
		keyEnd, okKey := t.scanQuotedEndCached(msg, cur, targetKeyStart)
		if !okKey {
			t.strippedDictFailed = true
			return false
		}
		colonPos := skipHorizontalWS(msg, keyEnd, targetKeyStart)
		if colonPos >= targetKeyStart || msg[colonPos] != ':' {
			t.strippedDictFailed = true
			return false
		}
		valPos := skipHorizontalWS(msg, colonPos+1, targetKeyStart)
		valEnd, okVal := t.scanJSONValueEndCached(msg, valPos, targetKeyStart)
		if !okVal || !t.validateStructuredValueEnd(msg, valPos, valEnd, quote, effBS) {
			t.strippedDictFailed = true
			return false
		}
		after := skipHorizontalWS(msg, valEnd, targetKeyStart)
		if after >= targetKeyStart || msg[after] != ',' {
			t.strippedDictFailed = true
			return false
		}
		cur = skipHorizontalWS(msg, after+1, targetKeyStart)
	}
	t.strippedDictCursor = cur
	if cur != targetKeyStart {
		t.strippedDictFailed = true
		return false
	}
	return true
}

// redactQuotedFields scans msg for structured key/value pairs whose value starts with
// a raw or JSON-escaped quote, finds the matching closing quote at the same escaping
// depth, and transforms the full value without truncating at embedded quotes.
func redactQuotedFields(msg string, prefixRegex *regexp.Regexp, transform func(string) string) string {
	return redactQuotedFieldsWithContainerMode(msg, prefixRegex, transform, false, false, false, 0, 0)
}

func redactQuotedFieldsWithContainerMode(msg string, prefixRegex *regexp.Regexp, transform func(string) string, allowTruncatedContainerSibling, implicitOpenBrace, allowLeadingComma bool, strippedOuterQuote byte, strippedOuterBsLen int) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	parity := lineQuoteParityTracker{
		allowTruncatedContainerSibling: allowTruncatedContainerSibling,
		implicitOpenBrace:              implicitOpenBrace,
		allowLeadingComma:              allowLeadingComma,
		strippedOuterQuote:             strippedOuterQuote,
		strippedOuterBsLen:             strippedOuterBsLen,
	}
	noCloseEnd := make(map[unclosedQuoteKey]int)
	noCloseLoopEnd := make(map[noCloseQuoteLoopKey]int)
	pos := 0
	for pos < len(msg) {
		loc := prefixRegex.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		matchStart := pos + loc[0]
		keyStart := pos + loc[4]
		if !isJSONEscapeWordBoundary(msg, keyStart) {
			nextPos := keyStart + 1
			if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		keyEnd := pos + loc[5]
		valDelimStart := pos + loc[6]
		valStart := pos + loc[1]
		bsLen := loc[7] - loc[6]
		quote := msg[pos+loc[8]]
		hasQuotedKey := loc[4] > loc[0] && keyEnd < valDelimStart && (msg[keyEnd] == '"' || msg[keyEnd] == '\'' || msg[keyEnd] == '\\')
		isUnquotedKey := !hasQuotedKey
		sameKeyAndValDelim := false
		if hasQuotedKey {
			keyOpenQuote := msg[keyStart-1]
			keyOpenBS := (keyStart - 1) - matchStart
			kClose := keyEnd
			for kClose < valDelimStart && msg[kClose] == '\\' {
				kClose++
			}
			keyCloseBS := kClose - keyEnd
			if kClose < valDelimStart {
				keyCloseQuote := msg[kClose]
				if keyOpenQuote != keyCloseQuote {
					out.WriteString(msg[pos:keyStart])
					pos = keyStart
					continue
				}
				sameKeyAndValDelim = keyOpenQuote == keyCloseQuote &&
					keyCloseQuote == quote &&
					keyOpenBS == keyCloseBS &&
					keyCloseBS == bsLen
			}
		}

		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, spanCloseEnd, _, _, hasSpan := spanCursor.lookup(keyStart)
		useSpanBound := hasSpan && (isUnquotedKey || spanCloseEnd > valDelimStart)

		if useSpanBound || !hasSpan {
			limit := len(msg)
			scanLimit := len(msg)
			if useSpanBound {
				limit = spanEnd
				scanLimit = spanEnd
				if spanCloseEnd > limit {
					scanLimit = spanCloseEnd
				}
				if valDelimStart >= limit || valStart >= limit {
					out.WriteString(msg[pos:valStart])
					pos = valStart
					continue
				}
			}

			effBS := effectiveQuoteBSLen(bsLen)
			hasEncl := false
			if _, _, enclEnd, okEncl := parity.enclosingOuterQuote(msg, valDelimStart, valStart, quote, effBS); okEncl {
				if !useSpanBound || (enclEnd < limit && msg[enclEnd] != '\r' && msg[enclEnd] != '\n') {
					limit = enclEnd
					scanLimit = enclEnd
					hasEncl = true
					if valStart >= limit {
						out.WriteString(msg[pos:valStart])
						pos = valStart
						continue
					}
				}
			}

			if (isUnquotedKey || !sameKeyAndValDelim) && parity.isClosingQuoteBounded(msg, valDelimStart, bsLen, quote, limit) {
				if bsLen == effBS {
					out.WriteString(msg[pos:valStart])
					pos = valStart
					continue
				}
				key := unclosedQuoteKey{bsLen: bsLen, quote: quote, scanLimit: scanLimit}
				var valEnd, closeEnd int
				var ok bool
				if noCloseUntil, hit := noCloseEnd[key]; hit && valStart < noCloseUntil {
					ok = false
				} else {
					valEnd, closeEnd, ok = scanQuotedValueEndExt(msg[:scanLimit], valStart, bsLen, quote, true)
					if !ok {
						noCloseEnd[key] = min(parity.lineEndAt(msg, valStart), scanLimit)
					}
				}
				if !ok || closeEnd == valEnd {
					out.WriteString(msg[pos:valStart])
					pos = valStart
					continue
				}
				if valEnd > limit {
					valEnd = limit
				}
				if closeEnd > limit {
					closeEnd = limit
				}
				origVal := msg[valStart:valEnd]
				transformed := transform(origVal)
				if transformed == origVal {
					out.WriteString(msg[pos:valStart])
					pos = valStart
					continue
				}
				out.WriteString(msg[pos:matchStart])
				out.WriteString(msg[matchStart:valStart])
				out.WriteString(transformed)
				out.WriteString(msg[valEnd:closeEnd])
				pos = closeEnd
				continue
			}

			var valEnd, closeEnd int
			var ok, skippedInnerClose, hadOpenSameQuote bool
			if bsLen != effBS {
				key := unclosedQuoteKey{bsLen: bsLen, quote: quote, scanLimit: scanLimit}
				if noCloseUntil, hit := noCloseEnd[key]; hit && valStart < noCloseUntil {
					ok = false
				} else {
					valEnd, closeEnd, ok = scanQuotedValueEnd(msg[:scanLimit], valStart, bsLen, quote)
					if !ok {
						noCloseEnd[key] = min(parity.lineEndAt(msg, valStart), scanLimit)
					}
				}
			} else {
				hadOpenSameQuote = (isUnquotedKey || !sameKeyAndValDelim) && hasOpenQuoteFrame(parity.frames, quote, effBS)
				loopKey, openCtx, cStackIdx, cEnd, hasClosedC := parity.buildNoCloseLoopKey(msg, valStart-1, bsLen, effBS, quote, limit, scanLimit, hadOpenSameQuote)
				if allowTruncatedContainerSibling && openCtx == openCtxOther && parity.implicitOpenBrace && !parity.strippedDictFailed {
					if !hasQuotedKey || !parity.advanceStrippedDictCursorTo(msg, matchStart, quote, effBS) {
						parity.strippedDictFailed = true
					}
				}
				valEnd, closeEnd, ok, skippedInnerClose = scanNoCloseLoopQuoted(
					&parity, noCloseLoopEnd, loopKey, openCtx, cStackIdx, cEnd, hasClosedC,
					msg, valStart, bsLen, effBS, quote, limit, scanLimit, hadOpenSameQuote, true,
				)
			}

			if !ok {
				if useSpanBound || hasEncl {
					if parity.lineEndAt(msg, valStart) < limit {
						out.WriteString(msg[pos:valStart])
						pos = valStart
						continue
					}
					transformed := transform(msg[valStart:limit])
					if transformed != msg[valStart:limit] {
						out.WriteString(msg[pos:valStart])
						out.WriteString(transformed)
						pos = limit
						continue
					}
				} else if !hadOpenSameQuote && skippedInnerClose {
					eol := min(parity.lineEndAt(msg, valStart), limit)
					transformed := transform(msg[valStart:eol])
					if transformed != msg[valStart:eol] {
						out.WriteString(msg[pos:valStart])
						out.WriteString(transformed)
						pos = eol
						continue
					}
				}
				out.WriteString(msg[pos:valStart])
				pos = valStart
				continue
			}

			if valEnd > limit {
				valEnd = limit
			}
			if closeEnd > limit {
				closeEnd = limit
			}
			origVal := msg[valStart:valEnd]
			transformed := transform(origVal)
			if transformed == origVal {
				out.WriteString(msg[pos:valStart])
				pos = valStart
				continue
			}
			out.WriteString(msg[pos:matchStart])
			out.WriteString(msg[matchStart:valStart])
			out.WriteString(transformed)
			out.WriteString(msg[valEnd:closeEnd])
			pos = closeEnd
			continue
		}

		key := unclosedQuoteKey{bsLen: bsLen, quote: quote, scanLimit: len(msg)}
		var valEnd, closeEnd int
		var ok bool
		if noCloseUntil, hit := noCloseEnd[key]; hit && valStart < noCloseUntil {
			ok = false
		} else {
			valEnd, closeEnd, ok = scanQuotedValueEnd(msg, valStart, bsLen, quote)
			if !ok {
				eol := len(msg)
				if nl := strings.IndexAny(msg[valStart:], "\r\n"); nl != -1 {
					eol = valStart + nl
				}
				noCloseEnd[key] = eol
			}
		}
		if !ok {
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}

		origVal := msg[valStart:valEnd]
		transformed := transform(origVal)
		if transformed == origVal {
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}
		out.WriteString(msg[pos:matchStart])
		out.WriteString(msg[matchStart:valStart])
		out.WriteString(transformed)
		out.WriteString(msg[valEnd:closeEnd])
		pos = closeEnd
	}
	return out.String()
}

// scanQuotedValueEnd scans forward from start to find the matching closing quote
// delimiter matching bsLen preceding backslashes and quote character.
func scanQuotedValueEnd(s string, start int, bsLen int, quote byte) (int, int, bool) {
	return scanQuotedValueEndExt(s, start, bsLen, quote, true)
}

func scanQuotedValueEndExt(s string, start int, bsLen int, quote byte, allowOuterClose bool) (int, int, bool) {
	step := 2 * (bsLen + 1)
	for i := start; i < len(s); {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			return 0, 0, false
		}
		if ch == '\\' {
			bStart := i
			for i < len(s) && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < len(s) && s[i] == quote {
				if allowOuterClose && bsLen > 0 && (bsLen&(bsLen+1)) == 0 && (bCount-bsLen)%(bsLen+1) != 0 {
					// Reached a shallower outer closing quote (e.g., depth-1 \" after literal \\ inside depth-2).
					outerBS := ((bCount + 1) & -(bCount + 1)) - 1
					outerStart := i - outerBS
					return outerStart, outerStart, true
				}
				if allowOuterClose && bCount < bsLen {
					// Reached an outer closing quote before the inner escaped string closed.
					return bStart, bStart, true
				}
				if bCount >= bsLen && (bCount-bsLen)%step == 0 {
					return i - bsLen, i + 1, true
				}
				if allowOuterClose && bsLen%2 == 1 && bCount%2 == 0 {
					// Reached an outer unescaped quote preceded by literal backslashes.
					return i, i, true
				}
				// Escaped literal quote inside the value; skip past it and keep scanning.
				i++
			}
			continue
		}
		if ch == quote {
			if bsLen == 0 {
				return i, i + 1, true
			}
			if allowOuterClose {
				// Reached an outer unescaped quote before an escaped inner quote closed.
				return i, i, true
			}
		}
		i++
	}
	return 0, 0, false
}

func redactEnvVars(msg string) string {
	msg = redactEnvVarObjects(msg)
	return redactEnvVarValues(msg)
}

func isEnvVarUnquotedStopByte(ch byte) bool {
	switch ch {
	case ' ', '\t', '\r', '\n', '\v', '\f', ',', ';', '{', '}', '\'', '"', '&':
		return true
	default:
		return false
	}
}

func isExactRedactedEnvVarAssignment(s string) bool {
	loc := envVarPrefixRegex.FindStringIndex(s)
	if loc == nil || loc[0] != 0 || !strings.HasPrefix(s[loc[1]:], "[REDACTED]") {
		return false
	}
	return skipHorizontalWS(s, loc[1]+len("[REDACTED]"), len(s)) == len(s)
}

func isSingleRedactedEnvBraceItem(parity *lineQuoteParityTracker, msg string, p, end int) bool {
	ch := msg[p]
	if ch != '{' && ch != '\'' && ch != '"' && ch != '\\' {
		return false
	}
	vEnd, ok := parity.scanJSONValueEndCached(msg, p, end)
	if !ok || skipHorizontalWS(msg, vEnd, end) != end {
		return false
	}
	if ch == '{' {
		// e.g. {"err":"NSC_TOKEN_SPEC=[REDACTED]"} (redact_test.go:1852)
		if !parity.validateDictPairsInRange(msg, p+1, vEnd-1, false, false, 0, 0) {
			return false
		}
		cur := skipHorizontalWS(msg, p+1, vEnd-1)
		hasRedacted := false
		for cur < vEnd-1 {
			keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, vEnd-1)
			if !okKey {
				return false
			}
			colonPos := skipHorizontalWS(msg, keyEnd, vEnd-1)
			if colonPos >= vEnd-1 || msg[colonPos] != ':' {
				return false
			}
			valPos := skipHorizontalWS(msg, colonPos+1, vEnd-1)
			valEnd, okVal := parity.scanQuotedEndCached(msg, valPos, vEnd-1)
			if !okVal {
				return false
			}
			innerVal, okInner := extractQuotedInner(msg, valPos, valEnd)
			if !okInner || !isExactRedactedEnvVarAssignment(innerVal) {
				return false
			}
			hasRedacted = true
			after := skipHorizontalWS(msg, valEnd, vEnd-1)
			if after >= vEnd-1 {
				break
			}
			if msg[after] != ',' {
				return false
			}
			cur = skipHorizontalWS(msg, after+1, vEnd-1)
		}
		return hasRedacted
	}
	inner, okInner := extractQuotedInner(msg, p, vEnd)
	if !okInner {
		return false
	}
	// e.g. 'NSC_TOKEN_SPEC=[REDACTED]' (1876) or '{"err":"NSC_TOKEN_SPEC=[REDACTED]"}' (1864)
	if isExactRedactedEnvVarAssignment(inner) {
		return true
	}
	if len(inner) >= 2 && inner[0] == '{' && inner[len(inner)-1] == '}' {
		bOpen := 0
		for p+bOpen < vEnd && msg[p+bOpen] == '\\' {
			bOpen++
		}
		innerStart := p + bOpen + 1
		innerEnd := innerStart + len(inner)
		if !parity.validateDictPairsInRange(msg, innerStart+1, innerEnd-1, false, false, 0, 0) {
			return false
		}
		cur := skipHorizontalWS(msg, innerStart+1, innerEnd-1)
		hasRedacted := false
		for cur < innerEnd-1 {
			keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, innerEnd-1)
			if !okKey {
				return false
			}
			colonPos := skipHorizontalWS(msg, keyEnd, innerEnd-1)
			if colonPos >= innerEnd-1 || msg[colonPos] != ':' {
				return false
			}
			valPos := skipHorizontalWS(msg, colonPos+1, innerEnd-1)
			valEnd, okVal := parity.scanQuotedEndCached(msg, valPos, innerEnd-1)
			if !okVal {
				return false
			}
			innerVal, okV := extractQuotedInner(msg, valPos, valEnd)
			if !okV || !isExactRedactedEnvVarAssignment(innerVal) {
				return false
			}
			hasRedacted = true
			after := skipHorizontalWS(msg, valEnd, innerEnd-1)
			if after >= innerEnd-1 {
				break
			}
			if msg[after] != ',' {
				return false
			}
			cur = skipHorizontalWS(msg, after+1, innerEnd-1)
		}
		return hasRedacted
	}
	return false
}

func isSafeUnclosedEnvDictPairs(parity *lineQuoteParityTracker, msg, envKey string, p, end int, enclQuote byte, enclBsLen int) bool {
	if !parity.validateDictPairsInRange(msg, p, end, false, false, enclQuote, enclBsLen) {
		return false
	}
	cur := p
	hasSecretPair := false
	for cur < end {
		cur = skipHorizontalWS(msg, cur, end)
		if cur >= end {
			break
		}
		keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, end)
		if !okKey {
			return false
		}
		rawKey, okK := extractQuotedInner(msg, cur, keyEnd)
		if !okK {
			return false
		}
		colonPos := skipHorizontalWS(msg, keyEnd, end)
		if colonPos >= end || msg[colonPos] != ':' {
			return false
		}
		valPos := skipHorizontalWS(msg, colonPos+1, end)
		valEnd, okVal := parity.scanJSONValueEndCached(msg, valPos, end)
		if !okVal {
			return false
		}
		switch msg[valPos] {
		case '{', '[':
			return false
		case '"', '\'', '\\':
			innerVal, okV := extractQuotedInner(msg, valPos, valEnd)
			if !okV {
				return false
			}
			if logfmtQuotedSecretKeyNameRegex.MatchString(rawKey) {
				hasSecretPair = true
			} else if redactedPlaceholderRegex.MatchString(innerVal) ||
				nsTokenRegex.FindString(innerVal) == innerVal ||
				jwtRegex.FindString(innerVal) == innerVal {
				hasSecretPair = true
			} else if isAllDigits(innerVal) {
				// safe short numeric field (e.g. "a":"1")
			} else if strings.EqualFold(envKey, "NSC_TOKEN_SPEC") && rawKey == "file" && strings.HasPrefix(innerVal, "/") {
				// preserve TokenSpec file path when paired with a redacted token field (redact_test.go:247)
			} else {
				return false
			}
		default:
			if logfmtQuotedSecretKeyNameRegex.MatchString(rawKey) {
				return false
			}
			rawVal := msg[valPos:valEnd]
			if !isAllDigits(rawVal) && rawVal != "true" && rawVal != "false" && rawVal != "null" {
				if _, okNum := scanJSONNumberEnd(rawVal, 0, len(rawVal)); !okNum {
					return false
				}
			}
		}
		after := skipHorizontalWS(msg, valEnd, end)
		if after >= end {
			break
		}
		if msg[after] != ',' {
			return false
		}
		cur = after + 1
	}
	return hasSecretPair
}

func isPreservedUnclosedEnvBrace(parity *lineQuoteParityTracker, msg, envKey string, valStart, end int, enclQuote byte, enclBsLen int) bool {
	p := skipHorizontalWS(msg, valStart+1, end)
	for p+1 < end && msg[p] == '{' && msg[p+1] == '}' {
		p = skipHorizontalWS(msg, p+2, end)
	}
	if p >= end {
		return true
	}
	if p == end-1 && (msg[p] == '"' || msg[p] == '\'') {
		return true
	}
	if envVarObjectPrefixAnchoredRegex.MatchString(msg[p:end]) {
		return true
	}
	if loc := envVarPrefixRegex.FindStringIndex(msg[p:end]); loc != nil && loc[0] == 0 &&
		strings.HasPrefix(msg[p+loc[1]:end], "[REDACTED]") &&
		skipHorizontalWS(msg, p+loc[1]+len("[REDACTED]"), end) == end {
		return true
	}
	if isSingleRedactedEnvBraceItem(parity, msg, p, end) {
		return true
	}
	return isSafeUnclosedEnvDictPairs(parity, msg, envKey, p, end, enclQuote, enclBsLen)
}

func redactEnvVarValues(msg string) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	noCloseEnd := make(map[unclosedQuoteKey]int)
	noCloseLoopEnd := make(map[noCloseQuoteLoopKey]int)
	pos := 0
	for pos < len(msg) {
		loc := envVarPrefixRegex.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		matchStart := pos + loc[0]
		keyStart := pos + loc[2]
		keyEnd := pos + loc[3]
		valStart := pos + loc[1]
		if !isJSONEscapeWordBoundary(msg, keyStart) {
			nextPos := keyStart + 1
			if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		if valStart >= len(msg) {
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}

		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan := spanCursor.lookup(keyStart)
		limit := len(msg)
		if hasSpan && spanEnd < limit {
			limit = spanEnd
		}
		if valStart >= limit {
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}

		key := msg[keyStart:keyEnd]
		first := msg[valStart]

		// 0. Unquoted list value: [...]
		if first == '[' && redactedPlaceholderPrefixRegex.FindStringIndex(msg[valStart:limit]) == nil {
			var enclQuote byte
			var enclBsLen int
			var hasEncl bool
			limit, _, spanCloseEnd, spanQuote, spanBsLen, hasSpan, enclQuote, enclBsLen, _, hasEncl = parity.tightenContainerSpan(
				msg, keyStart, valStart+1, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan,
			)
			if !hasEncl && hasSpan {
				enclQuote = spanQuote
				enclBsLen = spanBsLen
			}
			if valStart < limit {
				listEnd, okList := parity.scanSimpleContainerEndCached(msg, valStart, limit)
				if okList && ((parity.validateListElemsInRange(msg, valStart+1, listEnd-1, enclQuote, enclBsLen) &&
					parity.validateAfterOutermostContainer(msg, listEnd, enclBsLen, enclQuote, limit)) ||
					!parity.hasAnyQuoteAfter(msg, valStart, limit)) {
					out.WriteString(msg[pos:matchStart])
					out.WriteString(key + "=[REDACTED]")
					pos = listEnd
					continue
				}
				end := min(parity.lineEndAt(msg, valStart), limit)
				out.WriteString(msg[pos:matchStart])
				out.WriteString(key + "=[REDACTED]")
				pos = end
				continue
			}
		}

		// 0b. Unquoted object value: {... (closed objects already handled by redactEnvVarObjects)
		if first == '{' {
			objLimit, _, _, objSpanQuote, objSpanBsLen, objHasSpan, objEnclQuote, objEnclBsLen, _, objHasEncl := parity.tightenContainerSpan(
				msg, keyStart, valStart+1, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan,
			)
			if !objHasEncl && objHasSpan {
				objEnclQuote = objSpanQuote
				objEnclBsLen = objSpanBsLen
			}
			end := min(parity.lineEndAt(msg, valStart), objLimit)
			if end > valStart+1 && !isPreservedUnclosedEnvBrace(&parity, msg, key, valStart, end, objEnclQuote, objEnclBsLen) {
				out.WriteString(msg[pos:matchStart])
				out.WriteString(key + "=[REDACTED]")
				pos = end
				continue
			}
		}

		// 1. Raw quoted value: "..." or '...'
		if first == '"' || first == '\'' {
			if parity.isClosingQuoteBounded(msg, valStart, 0, first, limit) {
				out.WriteString(msg[pos:valStart])
				pos = valStart
				continue
			}
			hadOpenSameQuote := hasOpenQuoteFrame(parity.frames, first, 0)
			qValStart := valStart + 1
			scanLimit := limit
			if hasSpan && spanCloseEnd > limit {
				scanLimit = spanCloseEnd
			}
			hasEncl := false
			if _, _, enclEnd, okEncl := parity.enclosingOuterQuote(msg, valStart, qValStart, first, 0); okEncl {
				if enclEnd < limit && msg[enclEnd] != '\r' && msg[enclEnd] != '\n' {
					limit = enclEnd
					scanLimit = enclEnd
					hasEncl = true
				} else if !hasSpan {
					if enclEnd < limit {
						limit = enclEnd
						scanLimit = enclEnd
					}
					hasEncl = true
				}
			}
			loopKey, openCtx, cStackIdx, cEnd, hasClosedC := parity.buildNoCloseLoopKey(msg, valStart, 0, 0, first, limit, scanLimit, hadOpenSameQuote)
			_, closeEnd, ok, _ := scanNoCloseLoopQuoted(
				&parity, noCloseLoopEnd, loopKey, openCtx, cStackIdx, cEnd, hasClosedC,
				msg, qValStart, 0, 0, first, limit, scanLimit, hadOpenSameQuote, true,
			)
			if ok {
				if closeEnd > limit {
					closeEnd = limit
				}
				out.WriteString(msg[pos:matchStart])
				out.WriteString(key + "=[REDACTED]")
				pos = closeEnd
				continue
			}
			if hasSpan || hasEncl {
				out.WriteString(msg[pos:matchStart])
				out.WriteString(key + "=[REDACTED]")
				pos = limit
				continue
			}
			end := min(parity.lineEndAt(msg, qValStart), limit)
			out.WriteString(msg[pos:matchStart])
			out.WriteString(key + "=[REDACTED]")
			pos = end
			continue
		}

		// 2. Escaped-quote value: =\\+["'] (e.g. \", \\\", \')
		if first == '\\' {
			b := 0
			for valStart+b < limit && msg[valStart+b] == '\\' {
				b++
			}
			if b > 0 && valStart+b < limit && (msg[valStart+b] == '"' || msg[valStart+b] == '\'') {
				quote := msg[valStart+b]
				qValStart := valStart + b + 1
				validEscQuote := b%2 == 1 || (qValStart <= limit && (!hasSpan || spanQuote != quote))
				if validEscQuote {
					effBS := effectiveQuoteBSLen(b)
					hasEncl := false
					if _, _, enclEnd, okEncl := parity.enclosingOuterQuote(msg, valStart, qValStart, quote, effBS); okEncl {
						if enclEnd < limit && msg[enclEnd] != '\r' && msg[enclEnd] != '\n' {
							limit = enclEnd
							hasEncl = true
						} else if !hasSpan {
							if enclEnd < limit {
								limit = enclEnd
							}
							hasEncl = true
						}
					}
					if parity.isClosingQuoteBounded(msg, valStart, b, quote, limit) {
						if b == effBS {
							out.WriteString(msg[pos:valStart])
							pos = valStart
							continue
						}
						if qValStart > limit {
							limit = valStart + (b - effBS)
							goto unquoted
						}
						preKey := unclosedQuoteKey{bsLen: b, quote: quote, scanLimit: limit}
						var valEnd, preCloseEnd int
						var preOK bool
						if noCloseUntil, hit := noCloseEnd[preKey]; hit && qValStart < noCloseUntil {
							preOK = false
						} else {
							valEnd, preCloseEnd, preOK = scanQuotedValueEndExt(msg[:limit], qValStart, b, quote, true)
							if !preOK {
								noCloseEnd[preKey] = min(parity.lineEndAt(msg, qValStart), limit)
							}
						}
						if preOK && preCloseEnd > valEnd {
							if preCloseEnd > limit {
								preCloseEnd = limit
							}
							out.WriteString(msg[pos:matchStart])
							out.WriteString(key + "=[REDACTED]")
							pos = preCloseEnd
							continue
						}
						limit = valStart + (b - effBS)
						goto unquoted
					}
					if b != effBS && qValStart < limit && hasOpenQuoteFrame(parity.frames, quote, effBS) &&
						startsWithQuoteAt(msg, qValStart, limit, quote, effBS) &&
						parity.isClosingQuoteAtCurrentFrames(msg, qValStart+effBS, effBS, quote, limit) {
						limit = valStart + (b - effBS)
						goto unquoted
					}
					hadOpenSameQuote := b == effBS && hasOpenQuoteFrame(parity.frames, quote, effBS)
					var closeEnd int
					var ok bool
					if qValStart < limit {
						if b != effBS {
							cacheKey := unclosedQuoteKey{bsLen: b, quote: quote, scanLimit: limit}
							if noCloseUntil, hit := noCloseEnd[cacheKey]; hit && qValStart < noCloseUntil {
								ok = false
							} else {
								_, closeEnd, ok = scanQuotedValueEndExt(msg[:limit], qValStart, b, quote, false)
								if !ok {
									noCloseEnd[cacheKey] = min(parity.lineEndAt(msg, qValStart), limit)
								}
							}
						} else {
							loopKey, openCtx, cStackIdx, cEnd, hasClosedC := parity.buildNoCloseLoopKey(msg, valStart+b, b, effBS, quote, limit, limit, hadOpenSameQuote)
							_, closeEnd, ok, _ = scanNoCloseLoopQuoted(
								&parity, noCloseLoopEnd, loopKey, openCtx, cStackIdx, cEnd, hasClosedC,
								msg, qValStart, b, effBS, quote, limit, limit, hadOpenSameQuote, false,
							)
						}
					}
					if ok {
						if closeEnd > limit {
							closeEnd = limit
						}
						out.WriteString(msg[pos:matchStart])
						out.WriteString(key + "=[REDACTED]")
						pos = closeEnd
						continue
					}
					if hasSpan || hasEncl {
						out.WriteString(msg[pos:matchStart])
						out.WriteString(key + "=[REDACTED]")
						pos = limit
						continue
					}
					end := min(parity.lineEndAt(msg, qValStart), limit)
					out.WriteString(msg[pos:matchStart])
					out.WriteString(key + "=[REDACTED]")
					pos = end
					continue
				}
			}
		}

	unquoted:
		// 3. Unquoted value (including literal backslashes while stopping safely at quote/control escapes).
		scanFrom := valStart
		placeholderEnd := -1
		if pLoc := redactedPlaceholderPrefixRegex.FindStringIndex(msg[valStart:limit]); pLoc != nil {
			placeholderEnd = valStart + pLoc[1]
			scanFrom = placeholderEnd
		}
		i := scanFrom
		for i < limit {
			ch := msg[i]
			if isEnvVarUnquotedStopByte(ch) {
				break
			}
			if ch == '\\' {
				j := i
				for j < limit && msg[j] == '\\' {
					j++
				}
				bCount := j - i
				if j >= limit {
					i = j
					break
				}
				next := msg[j]
				if next == '"' || next == '\'' {
					if bCount%2 == 1 {
						break
					}
					i = j
					break
				}
				if next == 'n' || next == 'r' || next == 't' {
					isPowerOf2 := (bCount & (bCount - 1)) == 0
					if isPowerOf2 && bCount <= spanBsLen+1 {
						break
					}
				}
				if next == 'u' && j+4 < limit {
					isPowerOf2 := (bCount & (bCount - 1)) == 0
					if isPowerOf2 && bCount <= spanBsLen+1 {
						if cp, ok := parseHex4(msg[j+1 : j+5]); ok && (cp >= 128 || !isWordByte(byte(cp))) {
							break
						}
					}
				}
				i = j
				continue
			}
			i++
		}
		if i == valStart {
			out.WriteString(msg[pos:valStart])
			pos = valStart
			continue
		}
		if placeholderEnd != -1 && i == placeholderEnd {
			out.WriteString(msg[pos:i])
			pos = i
			continue
		}
		out.WriteString(msg[pos:matchStart])
		out.WriteString(key + "=[REDACTED]")
		pos = i
	}
	return out.String()
}

func redactEnvVarObjects(msg string) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	var tracker unclosedBraceTracker
	pos := 0
	for pos < len(msg) {
		loc := envVarObjectPrefixRegex.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		keyStart := pos + loc[2]
		if !isJSONEscapeWordBoundary(msg, keyStart) {
			nextPos := keyStart + 1
			if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		keyEnd := pos + loc[3]
		braceIdx := pos + loc[1] - 1

		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, _, spanQuote, spanBsLen, hasSpan := spanCursor.lookup(braceIdx)
		limit, spanEnd, _, spanQuote, spanBsLen, hasSpan, _, _, _, _ := parity.tightenContainerSpan(
			msg, keyStart, braceIdx+1, spanEnd, 0, spanQuote, spanBsLen, hasSpan,
		)
		trackerKey := unclosedBraceKey{
			hasSpan:    hasSpan,
			boundEnd:   limit,
			bsLen:      0,
			outerQuote: '"',
		}

		if tracker.shouldSkip(trackerKey, braceIdx) {
			out.WriteString(msg[pos : braceIdx+1])
			pos = braceIdx + 1
			continue
		}

		objEnd, _, detectedBsLen, detectedOuterQuote, ok := scanBalancedDelimitedEndExtWithQuoteBounded(msg, braceIdx, '{', '}', 0, '"', false, false, spanEnd, spanQuote, spanBsLen, hasSpan)
		if !ok {
			nextPos := tracker.onUnclosed(msg, trackerKey, braceIdx, objEnd, limit, detectedBsLen, detectedOuterQuote)
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}

		out.WriteString(msg[pos:keyStart])
		out.WriteString(msg[keyStart:keyEnd])
		out.WriteString("=[REDACTED]")
		pos = objEnd
	}
	return out.String()
}

func redactTokenSpecObjects(msg string) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	var tracker unclosedBraceTracker
	pos := 0
	for pos < len(msg) {
		loc := tokenSpecObjectPrefixRegex.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		m := extractDelimitedPrefixMatch(msg, pos, loc)
		if !m.validQuotes || !isJSONEscapeWordBoundary(msg, m.keyStart) {
			nextPos := m.keyStart + 1
			if !m.validQuotes && m.keyStart > pos {
				nextPos = m.keyStart
			} else if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}

		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, _, spanQuote, spanBsLen, hasSpan := spanCursor.lookup(m.openIdx)
		var limit int
		var hasEncl bool
		var enclQuote byte
		var enclBsLen int
		enclFrameIdx := -1
		if m.quote == "" {
			limit, spanEnd, _, spanQuote, spanBsLen, hasSpan, enclQuote, enclBsLen, enclFrameIdx, hasEncl = parity.tightenContainerSpan(
				msg, m.keyStart, m.openIdx+1, spanEnd, 0, spanQuote, spanBsLen, hasSpan,
			)
		} else {
			limit, spanEnd, _, spanQuote, spanBsLen, hasSpan, _, _, _, _ = parity.tightenContainerSpan(
				msg, m.openIdx+1, m.openIdx+1, spanEnd, 0, spanQuote, spanBsLen, hasSpan,
			)
		}
		origOuterQuote := outerQuoteByte(m.quote)
		trackerKey := unclosedBraceKey{
			hasSpan:    hasSpan,
			boundEnd:   limit,
			bsLen:      m.bsLen,
			outerQuote: origOuterQuote,
		}

		if tracker.shouldSkip(trackerKey, m.openIdx) {
			out.WriteString(msg[pos : m.openIdx+1])
			pos = m.openIdx + 1
			continue
		}

		objEnd, _, detectedBsLen, detectedOuterQuote, ok := scanBalancedDelimitedEndExtWithQuoteBounded(msg, m.openIdx, '{', '}', m.bsLen, origOuterQuote, false, false, spanEnd, spanQuote, spanBsLen, hasSpan)
		if !ok {
			nextPos := tracker.onUnclosed(msg, trackerKey, m.openIdx, objEnd, limit, detectedBsLen, detectedOuterQuote)
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}

		out.WriteString(msg[pos:m.prefixStart])
		out.WriteString(msg[m.prefixStart:m.prefixEnd])
		if m.sep == "=" {
			out.WriteString("[REDACTED]")
		} else {
			q := m.quote
			bs := m.bs
			if q == "" {
				q = `"`
				if detectedOuterQuote != 0 {
					q = string(detectedOuterQuote)
				}
				if detectedBsLen > 0 {
					bs = strings.Repeat(`\`, detectedBsLen)
				} else if hasSpan && !hasEncl {
					switch spanQuote {
					case '"':
						q = `"`
						bs = strings.Repeat(`\`, 2*spanBsLen+1)
					case '\'':
						q = `"`
						bs = ""
					}
				} else if hasEncl {
					switch enclQuote {
					case '"':
						q = `"`
						bs = strings.Repeat(`\`, 2*enclBsLen+1)
					case '\'':
						if dqBsLen, hasDQ := parity.deepestDoubleQuoteFrameBefore(enclFrameIdx); hasDQ {
							q = `"`
							bs = strings.Repeat(`\`, 2*dqBsLen+1)
						} else {
							q = `"`
							bs = ""
						}
					}
				}
			} else if detectedBsLen > 0 && detectedBsLen != m.bsLen {
				bs = strings.Repeat(`\`, detectedBsLen)
			}
			out.WriteString(bs + q + "[REDACTED TOKEN]" + bs + q)
		}
		pos = objEnd
	}
	return out.String()
}

type enclosingSpan struct {
	contentStart int
	contentEnd   int
	closeEnd     int
	quote        byte
	bsLen        int
	closed       bool
}

type enclosingSpanCursor struct {
	spans   []enclosingSpan
	nextIdx int
	active  []int
}

func newEnclosingSpanCursor(spans []enclosingSpan) *enclosingSpanCursor {
	return &enclosingSpanCursor{spans: spans}
}

func (c *enclosingSpanCursor) lookup(pos int) (boundEnd, boundCloseEnd int, boundQuote byte, boundBsLen int, hasBound bool) {
	for len(c.active) > 0 {
		top := c.spans[c.active[len(c.active)-1]]
		if top.contentEnd > pos {
			break
		}
		c.active = c.active[:len(c.active)-1]
	}
	for c.nextIdx < len(c.spans) && c.spans[c.nextIdx].contentStart <= pos {
		sp := c.spans[c.nextIdx]
		if sp.contentEnd > pos {
			c.active = append(c.active, c.nextIdx)
		}
		c.nextIdx++
	}
	if len(c.active) == 0 {
		return 0, 0, 0, 0, false
	}
	top := c.spans[c.active[len(c.active)-1]]
	return top.contentEnd, top.closeEnd, top.quote, top.bsLen, true
}

func collectEnclosingSpans(s string) []enclosingSpan {
	var spans []enclosingSpan
	scanNestedContainers(s, 0, len(s), 0, &spans)
	return spans
}

type quoteScanMemo struct {
	noQuotesFrom   int
	noQuotesEOL    int
	hasNoQuotes    bool
	quoteRangeFrom int
	quoteAt        int
	hasQuote       bool
}

func hasQuoteBeforeEOLCached(s string, start, limit int, memo *quoteScanMemo) bool {
	if memo != nil {
		if memo.hasNoQuotes && start >= memo.noQuotesFrom && start <= memo.noQuotesEOL &&
			(memo.noQuotesEOL >= limit || s[memo.noQuotesEOL] == '\r' || s[memo.noQuotesEOL] == '\n') {
			return false
		}
		if memo.hasQuote && start >= memo.quoteRangeFrom && start <= memo.quoteAt && memo.quoteAt < limit {
			return true
		}
	}
	bsCount := 0
	for i := start; i < limit; i++ {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			if memo != nil {
				memo.hasNoQuotes = true
				memo.noQuotesFrom = start
				memo.noQuotesEOL = i
			}
			return false
		}
		if ch == '\\' {
			bsCount++
			continue
		}
		b := bsCount
		bsCount = 0
		if ch == '"' || ch == '\'' {
			if ch == '\'' && b == 0 && isIntraWordApostrophe(s, i) {
				continue
			}
			if memo != nil {
				memo.hasQuote = true
				memo.quoteRangeFrom = start
				memo.quoteAt = i
			}
			return true
		}
	}
	if memo != nil {
		memo.hasNoQuotes = true
		memo.noQuotesFrom = start
		memo.noQuotesEOL = limit
	}
	return false
}

func skipSameLineContainerWS(s string, idx, limit, levelBsLen int) int {
	for idx < limit {
		ch := s[idx]
		if ch == ' ' || ch == '\t' {
			idx++
			continue
		}
		if ch == '\r' || ch == '\n' {
			break
		}
		if levelBsLen > 0 && ch == '\\' {
			escBS := (levelBsLen + 1) / 2
			if idx+escBS < limit {
				allBS := true
				for k := 0; k < escBS; k++ {
					if s[idx+k] != '\\' {
						allBS = false
						break
					}
				}
				if allBS {
					escCh := s[idx+escBS]
					if escCh == 'n' || escCh == 'r' || escCh == 't' {
						idx += escBS + 1
						continue
					}
				}
			}
		}
		break
	}
	return idx
}

func isValidPostJSONContainerTail(
	s string,
	idx, limit, levelBsLen int,
	failedAtLevel *map[int]struct{},
	validTailAtLevel *map[int]bool,
	memo *quoteScanMemo,
) bool {
	if validTailAtLevel != nil && *validTailAtLevel != nil {
		if res, ok := (*validTailAtLevel)[idx]; ok {
			return res
		}
	}
	var visited []int
	cur := idx
	res := false
	allowExtraClose := true

	for {
		if validTailAtLevel != nil && *validTailAtLevel != nil {
			if cached, ok := (*validTailAtLevel)[cur]; ok {
				res = cached
				break
			}
		}
		visited = append(visited, cur)
		p := skipSameLineContainerWS(s, cur, limit, levelBsLen)
		if p >= limit || s[p] == '\r' || s[p] == '\n' {
			res = true
			break
		}
		if allowExtraClose && (s[p] == '}' || s[p] == ']') {
			lastClose := p
			for p < limit && (s[p] == '}' || s[p] == ']') {
				lastClose = p
				p = skipSameLineContainerWS(s, p+1, limit, levelBsLen)
			}
			if p >= limit || s[p] == '\r' || s[p] == '\n' {
				res = true
				break
			}
			res = p > lastClose+1 && !hasQuoteBeforeEOLCached(s, p, limit, memo)
			break
		}
		if s[p] == ',' {
			allowExtraClose = false
			afterComma := skipSameLineContainerWS(s, p+1, limit, levelBsLen)
			if afterComma >= limit || s[afterComma] == '\r' || s[afterComma] == '\n' {
				res = true
				break
			}
			if s[afterComma] == '{' || s[afterComma] == '[' {
				if failedAtLevel != nil && *failedAtLevel != nil {
					if _, failed := (*failedAtLevel)[afterComma]; failed {
						res = false
						break
					}
				}
				if !canStartContainerAt(s, afterComma, cur, limit, levelBsLen) {
					res = false
					break
				}
				nextEnd, ok := scanJSONContainerExt(s, afterComma, limit, levelBsLen, nil, failedAtLevel, nil, nil, true)
				if !ok || nextEnd <= afterComma {
					res = false
					break
				}
				cur = nextEnd
				continue
			}
			res = !hasQuoteBeforeEOLCached(s, afterComma, limit, memo)
			break
		}
		res = !hasQuoteBeforeEOLCached(s, p, limit, memo)
		break
	}

	if validTailAtLevel != nil {
		if *validTailAtLevel == nil {
			*validTailAtLevel = make(map[int]bool, len(visited))
		}
		for _, v := range visited {
			(*validTailAtLevel)[v] = res
		}
	}
	return res
}

func scanNestedContainers(s string, start, end, levelBsLen int, spans *[]enclosingSpan) {
	var failedAtLevel map[int]struct{}
	var validTailAtLevel map[int]bool
	var memo quoteScanMemo
	for i := start; i < end; {
		ch := s[i]
		if ch == '{' || ch == '[' {
			if _, failed := failedAtLevel[i]; !failed && canStartContainerAt(s, i, start, end, levelBsLen) {
				if nextIdx, ok := scanJSONContainerExt(s, i, end, levelBsLen, spans, &failedAtLevel, &validTailAtLevel, &memo, false); ok {
					if nextIdx > i {
						i = nextIdx
						continue
					}
				}
			}
		}
		i++
	}
}

func skipContainerWS(s string, idx, limit, levelBsLen int) int {
	for idx < limit {
		ch := s[idx]
		if isHorizontalOrNewlineWS(ch) {
			idx++
			continue
		}
		if levelBsLen > 0 && ch == '\\' {
			escBS := (levelBsLen + 1) / 2
			if idx+escBS < limit {
				allBS := true
				for k := 0; k < escBS; k++ {
					if s[idx+k] != '\\' {
						allBS = false
						break
					}
				}
				if allBS {
					escCh := s[idx+escBS]
					if escCh == 'n' || escCh == 'r' || escCh == 't' {
						idx += escBS + 1
						continue
					}
				}
			}
		}
		break
	}
	return idx
}

func matchLevelQuote(s string, idx, limit, levelBsLen int) (byte, int, bool) {
	if idx >= limit {
		return 0, 0, false
	}
	if levelBsLen == 0 {
		if s[idx] == '"' || s[idx] == '\'' {
			return s[idx], idx + 1, true
		}
		return 0, 0, false
	}
	if idx+levelBsLen >= limit {
		return 0, 0, false
	}
	for k := 0; k < levelBsLen; k++ {
		if s[idx+k] != '\\' {
			return 0, 0, false
		}
	}
	if s[idx+levelBsLen] == '"' {
		return '"', idx + levelBsLen + 1, true
	}
	return 0, 0, false
}

func scanEnclosingStringEnd(s string, contentStart, limit int, quote byte, bsLen int) (int, int, bool) {
	step := 2 * (bsLen + 1)
	for i := contentStart; i < limit; {
		ch := s[i]
		if quote == '"' && (ch == '\r' || ch == '\n') {
			return i, i, false
		}
		if ch == '\\' {
			bStart := i
			for i < limit && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < limit && s[i] == quote {
				if quote == '\'' && bsLen == 0 {
					if bCount%2 == 0 {
						return i, i + 1, true
					}
					i++
					continue
				}
				if bCount >= bsLen && (bCount-bsLen)%step == 0 {
					return i - bsLen, i + 1, true
				}
				if (bCount+1)%(bsLen+1) != 0 {
					outerBS := ((bCount + 1) & -(bCount + 1)) - 1
					outerStart := i - outerBS
					return outerStart, outerStart, false
				}
				i++
			}
			continue
		}
		if ch == quote {
			if bsLen == 0 {
				return i, i + 1, true
			}
			return i, i, false
		}
		i++
	}
	return limit, limit, false
}

func canStartContainerAt(s string, openIdx, regionStart, limit, levelBsLen int) bool {
	if openIdx < regionStart || openIdx >= limit {
		return false
	}
	if openIdx > regionStart && isWordByte(s[openIdx-1]) {
		return false
	}
	p := skipContainerWS(s, openIdx+1, limit, levelBsLen)
	if p >= limit {
		return true
	}
	if s[openIdx] == '{' {
		if s[p] == '}' {
			return true
		}
		_, _, ok := matchLevelQuote(s, p, limit, levelBsLen)
		return ok
	}
	if s[openIdx] == '[' {
		switch s[p] {
		case ']', '{', '[', '-', 't', 'f', 'n':
			return true
		default:
			if s[p] >= '0' && s[p] <= '9' {
				return true
			}
			_, _, ok := matchLevelQuote(s, p, limit, levelBsLen)
			return ok
		}
	}
	return false
}

type jsonExpectState uint8

const (
	jsonExpectKeyOrEnd jsonExpectState = iota
	jsonExpectKey
	jsonExpectColon
	jsonExpectValueOrEnd
	jsonExpectValue
	jsonExpectCommaOrEnd
)

type jsonContainerFrame struct {
	kind    byte
	expect  jsonExpectState
	openIdx int
}

func scanJSONContainerExt(
	s string,
	openIdx, limit, levelBsLen int,
	spans *[]enclosingSpan,
	failedAtLevel *map[int]struct{},
	validTailAtLevel *map[int]bool,
	memo *quoteScanMemo,
	requireClosed bool,
) (int, bool) {
	savedLen := 0
	if spans != nil {
		savedLen = len(*spans)
	}
	stack := []jsonContainerFrame{{kind: s[openIdx], openIdx: openIdx}}
	opened := []int{openIdx}
	if s[openIdx] == '{' {
		stack[0].expect = jsonExpectKeyOrEnd
	} else {
		stack[0].expect = jsonExpectValueOrEnd
	}
	fail := func() (int, bool) {
		if spans != nil {
			*spans = (*spans)[:savedLen]
		}
		if failedAtLevel != nil {
			if *failedAtLevel == nil {
				*failedAtLevel = make(map[int]struct{}, len(stack))
			}
			for _, frame := range stack {
				(*failedAtLevel)[frame.openIdx] = struct{}{}
			}
		}
		return openIdx + 1, false
	}

	i := openIdx + 1
	for len(stack) > 0 {
		i = skipContainerWS(s, i, limit, levelBsLen)
		if i >= limit {
			if requireClosed {
				return openIdx + 1, false
			}
			return limit, true
		}
		top := &stack[len(stack)-1]
		ch := s[i]

		switch top.expect {
		case jsonExpectKeyOrEnd:
			if ch == '}' {
				stack = stack[:len(stack)-1]
				i++
				if len(stack) > 0 {
					stack[len(stack)-1].expect = jsonExpectCommaOrEnd
				}
				continue
			}
			fallthrough
		case jsonExpectKey:
			q, cStart, ok := matchLevelQuote(s, i, limit, levelBsLen)
			if !ok {
				return fail()
			}
			cEnd, clEnd, closed := scanEnclosingStringEnd(s, cStart, limit, q, levelBsLen)
			if spans != nil {
				*spans = append(*spans, enclosingSpan{
					contentStart: cStart,
					contentEnd:   cEnd,
					closeEnd:     clEnd,
					quote:        q,
					bsLen:        levelBsLen,
					closed:       closed,
				})
				if cEnd-cStart >= 2 && strings.ContainsAny(s[cStart:cEnd], "{[") {
					nextBsLen := 0
					if q == '"' {
						nextBsLen = 2*levelBsLen + 1
					}
					if nextBsLen < cEnd-cStart {
						scanNestedContainers(s, cStart, cEnd, nextBsLen, spans)
					}
				}
			}
			if !closed {
				if requireClosed {
					return openIdx + 1, false
				}
				return cEnd, true
			}
			i = clEnd
			top.expect = jsonExpectColon

		case jsonExpectColon:
			if ch != ':' {
				return fail()
			}
			i++
			top.expect = jsonExpectValue

		case jsonExpectValueOrEnd:
			if ch == ']' {
				stack = stack[:len(stack)-1]
				i++
				if len(stack) > 0 {
					stack[len(stack)-1].expect = jsonExpectCommaOrEnd
				}
				continue
			}
			fallthrough
		case jsonExpectValue:
			if ch == '{' {
				stack = append(stack, jsonContainerFrame{kind: '{', expect: jsonExpectKeyOrEnd, openIdx: i})
				opened = append(opened, i)
				i++
				continue
			}
			if ch == '[' {
				stack = append(stack, jsonContainerFrame{kind: '[', expect: jsonExpectValueOrEnd, openIdx: i})
				opened = append(opened, i)
				i++
				continue
			}
			if q, cStart, ok := matchLevelQuote(s, i, limit, levelBsLen); ok {
				cEnd, clEnd, closed := scanEnclosingStringEnd(s, cStart, limit, q, levelBsLen)
				if spans != nil {
					*spans = append(*spans, enclosingSpan{
						contentStart: cStart,
						contentEnd:   cEnd,
						closeEnd:     clEnd,
						quote:        q,
						bsLen:        levelBsLen,
						closed:       closed,
					})
					if cEnd-cStart >= 2 && strings.ContainsAny(s[cStart:cEnd], "{[") {
						nextBsLen := 0
						if q == '"' {
							nextBsLen = 2*levelBsLen + 1
						}
						if nextBsLen < cEnd-cStart {
							scanNestedContainers(s, cStart, cEnd, nextBsLen, spans)
						}
					}
				}
				if !closed {
					if requireClosed {
						return openIdx + 1, false
					}
					return cEnd, true
				}
				i = clEnd
				top.expect = jsonExpectCommaOrEnd
				continue
			}
			if ch == '-' || (ch >= '0' && ch <= '9') {
				numStart := i
				if ch == '-' {
					i++
					if i >= limit {
						if requireClosed {
							return openIdx + 1, false
						}
						return limit, true
					}
					if s[i] < '0' || s[i] > '9' {
						return fail()
					}
				}
				for i < limit && s[i] >= '0' && s[i] <= '9' {
					i++
				}
				if i < limit && s[i] == '.' {
					i++
					if i >= limit {
						if requireClosed {
							return openIdx + 1, false
						}
						return limit, true
					}
					if s[i] < '0' || s[i] > '9' {
						return fail()
					}
					for i < limit && s[i] >= '0' && s[i] <= '9' {
						i++
					}
				}
				if i < limit && (s[i] == 'e' || s[i] == 'E') {
					i++
					if i < limit && (s[i] == '+' || s[i] == '-') {
						i++
					}
					if i >= limit {
						if requireClosed {
							return openIdx + 1, false
						}
						return limit, true
					}
					if s[i] < '0' || s[i] > '9' {
						return fail()
					}
					for i < limit && s[i] >= '0' && s[i] <= '9' {
						i++
					}
				}
				_ = numStart
				top.expect = jsonExpectCommaOrEnd
				continue
			}
			var kw string
			switch ch {
			case 't':
				kw = "true"
			case 'f':
				kw = "false"
			case 'n':
				kw = "null"
			}
			if kw != "" {
				rem := limit - i
				if rem < len(kw) {
					if strings.HasPrefix(kw, s[i:limit]) {
						if requireClosed {
							return openIdx + 1, false
						}
						return limit, true
					}
					return fail()
				}
				if s[i:i+len(kw)] == kw {
					i += len(kw)
					top.expect = jsonExpectCommaOrEnd
					continue
				}
			}
			return fail()

		case jsonExpectCommaOrEnd:
			if ch == ',' {
				i++
				if top.kind == '{' {
					top.expect = jsonExpectKey
				} else {
					top.expect = jsonExpectValue
				}
				continue
			}
			if (top.kind == '{' && ch == '}') || (top.kind == '[' && ch == ']') {
				stack = stack[:len(stack)-1]
				i++
				if len(stack) > 0 {
					stack[len(stack)-1].expect = jsonExpectCommaOrEnd
				}
				continue
			}
			return fail()
		}
	}
	if !requireClosed && i < limit && !isValidPostJSONContainerTail(s, i, limit, levelBsLen, failedAtLevel, validTailAtLevel, memo) {
		if spans != nil {
			*spans = (*spans)[:savedLen]
		}
		if failedAtLevel != nil {
			if *failedAtLevel == nil {
				*failedAtLevel = make(map[int]struct{}, len(opened))
			}
			for _, idx := range opened {
				(*failedAtLevel)[idx] = struct{}{}
			}
		}
		return openIdx + 1, false
	}
	return i, true
}

type unclosedBraceKey struct {
	hasSpan    bool
	boundEnd   int
	bsLen      int
	outerQuote byte
}

type unclosedBraceFrame struct {
	failCountByEnd map[int]int
	unclosedOpens  map[int]struct{}
}

type unclosedBraceTracker struct {
	byKey map[unclosedBraceKey]*unclosedBraceFrame
}

func (t *unclosedBraceTracker) shouldSkip(key unclosedBraceKey, openIdx int) bool {
	if t.byKey == nil {
		return false
	}
	f := t.byKey[key]
	if f == nil || f.unclosedOpens == nil {
		return false
	}
	_, ok := f.unclosedOpens[openIdx]
	return ok
}

func (t *unclosedBraceTracker) onUnclosed(msg string, key unclosedBraceKey, openIdx, endIdx, limit, effBsLen int, effOuterQuote byte) int {
	if endIdx > limit {
		endIdx = limit
	}
	if endIdx <= openIdx+1 {
		return openIdx + 1
	}
	isHardBoundary := endIdx >= limit || msg[endIdx] == '\r' || msg[endIdx] == '\n'
	if isHardBoundary && strings.IndexByte(msg[openIdx+1:endIdx], '}') == -1 {
		return endIdx
	}
	if t.byKey == nil {
		t.byKey = make(map[unclosedBraceKey]*unclosedBraceFrame)
	}
	f := t.byKey[key]
	if f == nil {
		t.byKey[key] = &unclosedBraceFrame{
			failCountByEnd: map[int]int{endIdx: 1},
		}
		return openIdx + 1
	}
	f.failCountByEnd[endIdx]++
	if f.failCountByEnd[endIdx] >= 2 {
		if _, already := f.unclosedOpens[openIdx]; !already {
			unclosed := collectUnclosedOpenBraces(msg, openIdx, endIdx, effBsLen, effOuterQuote)
			if len(unclosed) > 0 {
				if f.unclosedOpens == nil {
					f.unclosedOpens = make(map[int]struct{}, len(unclosed))
				}
				if key.bsLen == 0 && effBsLen > 0 && !isHardBoundary {
					lastOdd := findLastOddEscapedQuote(msg, openIdx, endIdx, effOuterQuote)
					for pos := range unclosed {
						if pos < lastOdd {
							f.unclosedOpens[pos] = struct{}{}
						}
					}
				} else {
					for pos := range unclosed {
						f.unclosedOpens[pos] = struct{}{}
					}
				}
			}
		}
	}
	return openIdx + 1
}

func findLastOddEscapedQuote(s string, startIdx, endIdx int, quote byte) int {
	last := -1
	for i := startIdx; i < endIdx; {
		if s[i] == '\\' {
			bStart := i
			for i < endIdx && s[i] == '\\' {
				i++
			}
			if i < endIdx && s[i] == quote && (i-bStart)%2 == 1 {
				last = bStart
			}
			if i < endIdx {
				i++
			}
			continue
		}
		i++
	}
	return last
}

func collectUnclosedOpenBraces(s string, startIdx, endIdx int, bsLen int, outerQuote byte) map[int]struct{} {
	var stack []int
	step := 2 * (bsLen + 1)
	var strQuote byte
	var nonOuterEven bool
	var nonOuterBsLen int
	for i := startIdx; i < endIdx; {
		ch := s[i]
		if ch == '\\' {
			bStart := i
			for i < endIdx && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < endIdx && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				if bsLen == 0 {
					if strQuote == 0 {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					} else if q == strQuote {
						if nonOuterEven {
							if bCount%2 == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else {
							elemStep := 2 * (nonOuterBsLen + 1)
							if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						}
					}
				} else if strQuote == 0 {
					if q == outerQuote {
						if bCount >= bsLen {
							if (bCount-bsLen)%step == 0 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bsLen
							} else if bCount%2 == 1 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bCount
							}
						}
					} else {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					}
				} else if strQuote == outerQuote {
					if q == outerQuote {
						if nonOuterBsLen > 0 {
							elemStep := 2 * (nonOuterBsLen + 1)
							if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else if bCount >= bsLen && (bCount-bsLen)%step == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				} else if q == strQuote {
					if nonOuterEven {
						if bCount%2 == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					} else {
						elemStep := 2 * (nonOuterBsLen + 1)
						if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				}
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if bsLen == 0 {
				if strQuote == 0 {
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				} else if ch == strQuote && nonOuterEven {
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
				}
			} else if ch != outerQuote {
				if strQuote == 0 {
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				} else if ch == strQuote && nonOuterEven {
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
				}
			}
			i++
			continue
		}
		if strQuote == 0 {
			switch ch {
			case '{':
				stack = append(stack, i)
			case '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
		i++
	}
	if len(stack) == 0 {
		return nil
	}
	unclosed := make(map[int]struct{}, len(stack))
	for _, pos := range stack {
		unclosed[pos] = struct{}{}
	}
	return unclosed
}

func computePrototextOpenIndent(s string, openIdx int) int {
	j := openIdx - 1
	for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
		j--
	}
	if j >= 0 && s[j] == ':' {
		j--
		for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
			j--
		}
	}
	for j >= 0 && isWordByte(s[j]) {
		j--
	}
	indent := 0
	for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
		indent++
		j--
	}
	if j < 0 || s[j] == '\n' || s[j] == '\r' || ((s[j] == 'n' || s[j] == 'r') && precedingBackslashCount(s, j)%2 == 1) {
		return indent
	}
	return 0
}

func isPrecededByNewlineWithMaxIndent(s string, idx int, maxIndent int) bool {
	j := idx - 1
	indent := 0
	for j >= 0 && (s[j] == ' ' || s[j] == '\t') {
		indent++
		j--
	}
	if j < 0 {
		return false
	}
	if s[j] == '\n' || s[j] == '\r' {
		return indent <= maxIndent
	}
	if (s[j] == 'n' || s[j] == 'r') && precedingBackslashCount(s, j)%2 == 1 {
		return indent <= maxIndent
	}
	return false
}

func isNonSecretSiblingAt(s string, idx int, openIdx int, openChar byte, openIndent int, requireQuoted bool) bool {
	if idx < 0 || idx >= len(s) {
		return false
	}
	ch := s[idx]
	if openChar == '{' {
		if requireQuoted {
			return false
		}
		switch ch {
		case 'l', 'L', 'r', 'R':
		default:
			return false
		}
	} else if requireQuoted {
		if ch != '"' && ch != '\'' && ch != '\\' {
			return false
		}
	} else {
		switch ch {
		case 'l', 'L', 'r', 'R', '"', '\'', '\\':
		default:
			return false
		}
	}
	loc := nonSecretSiblingPrefixRegex.FindStringSubmatchIndex(s[idx:])
	if loc == nil {
		return false
	}
	var keyStart int
	switch {
	case loc[4] != -1:
		if openChar == '{' {
			return false
		}
		keyStart = idx + loc[4]
		if _, ok := symmetricQuoteBackslashes(loc[3]-loc[2], loc[7]-loc[6]); !ok {
			return false
		}
	case loc[10] != -1:
		if openChar == '{' {
			return false
		}
		keyStart = idx + loc[10]
		if _, ok := symmetricQuoteBackslashes(loc[9]-loc[8], loc[13]-loc[12]); !ok {
			return false
		}
	default:
		if requireQuoted {
			return false
		}
		keyStart = idx + loc[14]
	}
	if openChar == '{' {
		return isPrecededByNewlineWithMaxIndent(s, keyStart, openIndent)
	}
	if idx == openIdx+1 {
		return true
	}
	return !isWordByte(s[keyStart-1]) || isJSONEscapeEndAt(s, keyStart-1)
}

func detectDelimitedBackslashDepth(s string, openIdx int, openChar, closeChar byte, allowNewlines bool, targetQuote byte, stopAtNonSecretSibling bool, allowOuterGuess bool) (int, byte, bool) {
	depth := 1
	braceDepth := 0
	k := openIdx + 1
	var litQuote byte
	var litOdd bool
	var litBsLen int
	var seenUnescapedDouble bool
	var seenUnescapedSingle bool
	var minOddDouble int
	var minOddSingle int
	var firstOddQuote byte

	type siblingSnapshot struct {
		active              bool
		seenUnescapedDouble bool
		seenUnescapedSingle bool
		minOddDouble        int
		minOddSingle        int
		firstOddQuote       byte
	}
	var snap siblingSnapshot
	openIndent := -1
	getOpenIndent := func() int {
		if openIndent == -1 {
			if openChar == '{' {
				openIndent = computePrototextOpenIndent(s, openIdx)
			} else {
				openIndent = 0
			}
		}
		return openIndent
	}

	markUnescaped := func(q byte) {
		switch q {
		case '"':
			seenUnescapedDouble = true
		case '\'':
			seenUnescapedSingle = true
		}
	}
	wasSeenUnescaped := func(q byte) bool {
		switch q {
		case '"':
			return seenUnescapedDouble
		case '\'':
			return seenUnescapedSingle
		default:
			return false
		}
	}
	getMinOdd := func(q byte) int {
		switch q {
		case '"':
			return minOddDouble
		case '\'':
			return minOddSingle
		default:
			return 0
		}
	}
	recordMinOdd := func(q byte, bCount int) {
		switch q {
		case '"':
			if minOddDouble == 0 || bCount < minOddDouble {
				minOddDouble = bCount
			}
		case '\'':
			if minOddSingle == 0 || bCount < minOddSingle {
				minOddSingle = bCount
			}
		}
		if firstOddQuote == 0 && !wasSeenUnescaped(q) {
			firstOddQuote = q
		}
	}
	for k < len(s) {
		ch := s[k]
		if !allowNewlines && (ch == '\r' || ch == '\n') {
			if snap.active {
				seenUnescapedDouble = snap.seenUnescapedDouble
				seenUnescapedSingle = snap.seenUnescapedSingle
				minOddDouble = snap.minOddDouble
				minOddSingle = snap.minOddSingle
				firstOddQuote = snap.firstOddQuote
				goto done
			}
			return 0, 0, false
		}
		if litQuote == 0 && stopAtNonSecretSibling && depth == 1 && (openChar != '[' || braceDepth == 0) && !snap.active && isNonSecretSiblingAt(s, k, openIdx, openChar, getOpenIndent(), false) {
			snap = siblingSnapshot{
				active:              true,
				seenUnescapedDouble: seenUnescapedDouble,
				seenUnescapedSingle: seenUnescapedSingle,
				minOddDouble:        minOddDouble,
				minOddSingle:        minOddSingle,
				firstOddQuote:       firstOddQuote,
			}
		}
		if ch == '\\' {
			bStart := k
			for k < len(s) && s[k] == '\\' {
				k++
			}
			bCount := k - bStart
			if k < len(s) && (s[k] == '"' || s[k] == '\'') {
				q := s[k]
				if litQuote == 0 {
					if bCount%2 == 1 {
						curMin := getMinOdd(q)
						if allowOuterGuess && (targetQuote == 0 || q == targetQuote) && curMin > 0 && bCount < curMin && looksLikeOuterClosingQuoteWithBS(s, k, q, bCount) {
							break
						}
						recordMinOdd(q, bCount)
						litQuote = q
						litOdd = true
						litBsLen = bCount
					} else {
						if allowOuterGuess && (targetQuote == 0 || q == targetQuote) && getMinOdd(q) > 0 && looksLikeOuterClosingQuote(s, k, q) {
							break
						}
						markUnescaped(q)
						litQuote = q
						litOdd = false
						litBsLen = 0
					}
				} else if q == litQuote {
					if !litOdd {
						if bCount%2 == 0 {
							litQuote = 0
						}
					} else {
						if bCount < litBsLen || bCount%2 == 0 || (litBsLen > 0 && (litBsLen&(litBsLen+1)) == 0 && (bCount-litBsLen)%(litBsLen+1) != 0) {
							break
						}
						litStep := 2 * (litBsLen + 1)
						if (bCount-litBsLen)%litStep == 0 {
							litQuote = 0
							litOdd = false
							litBsLen = 0
						}
					}
				}
				k++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if litQuote == 0 {
				if allowOuterGuess && (targetQuote == 0 || ch == targetQuote) && getMinOdd(ch) > 0 && looksLikeOuterClosingQuote(s, k, ch) {
					break
				}
				markUnescaped(ch)
				litQuote = ch
				litOdd = false
				litBsLen = 0
			} else if ch == litQuote {
				if !litOdd {
					litQuote = 0
				} else {
					// Unescaped quote inside odd-escaped string literal: outer closing quote.
					break
				}
			}
			k++
			continue
		}
		if litQuote == 0 {
			if openChar == '[' {
				if ch == '{' {
					braceDepth++
				} else if ch == '}' && braceDepth > 0 {
					braceDepth--
				}
			}
			switch ch {
			case openChar:
				depth++
			case closeChar:
				depth--
				if depth == 0 {
					goto done
				}
			}
		}
		k++
	}
done:
	if depth != 0 && snap.active {
		seenUnescapedDouble = snap.seenUnescapedDouble
		seenUnescapedSingle = snap.seenUnescapedSingle
		minOddDouble = snap.minOddDouble
		minOddSingle = snap.minOddSingle
		firstOddQuote = snap.firstOddQuote
	}
	if targetQuote != 0 {
		if !wasSeenUnescaped(targetQuote) && getMinOdd(targetQuote) > 0 {
			return getMinOdd(targetQuote), targetQuote, false
		}
		return 0, 0, wasSeenUnescaped(targetQuote)
	}
	if firstOddQuote != 0 && !wasSeenUnescaped(firstOddQuote) && getMinOdd(firstOddQuote) > 0 {
		return getMinOdd(firstOddQuote), firstOddQuote, false
	}
	for _, q := range []byte{'"', '\''} {
		if !wasSeenUnescaped(q) && getMinOdd(q) > 0 {
			return getMinOdd(q), q, false
		}
	}
	return 0, 0, seenUnescapedDouble || seenUnescapedSingle
}

func outerQuoteByte(quote string) byte {
	if quote == "'" {
		return '\''
	}
	return '"'
}

func isHorizontalOrNewlineWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func looksLikeOuterClosingQuote(s string, idx int, outerQuote byte) bool {
	return looksLikeOuterClosingQuoteWithBS(s, idx, outerQuote, 0)
}

func skipHorizontalOrNewlineWS(s string, idx int) int {
	for idx < len(s) && isHorizontalOrNewlineWS(s[idx]) {
		idx++
	}
	return idx
}

func isOuterDelimAfterClose(s string, idx int, outerQuote byte, quoteBSLen int) bool {
	if idx >= len(s) {
		return true
	}
	ch := s[idx]
	if ch == ',' || ch == '}' || ch == ']' || ch == '{' {
		return true
	}
	if quoteBSLen == 0 {
		return ch != outerQuote && (ch == '"' || ch == '\'')
	}
	b := 0
	for idx+b < len(s) && s[idx+b] == '\\' {
		b++
	}
	return b < quoteBSLen && idx+b < len(s) && (s[idx+b] == '"' || s[idx+b] == '\'')
}

func scanStringLiteralEnd(s string, openIdx int, bsLen int, quote byte) (int, bool) {
	step := 2 * (bsLen + 1)
	for i := openIdx + 1; i < len(s); {
		ch := s[i]
		if ch == '\r' || ch == '\n' {
			return 0, false
		}
		if ch == '\\' {
			bStart := i
			for i < len(s) && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < len(s) && s[i] == quote {
				if bsLen == 0 {
					if bCount%2 == 0 {
						return i, true
					}
				} else {
					if bCount < bsLen || (bsLen%2 == 1 && bCount%2 == 0) {
						return 0, false
					}
					if (bsLen&(bsLen+1)) == 0 && (bCount-bsLen)%(bsLen+1) != 0 {
						return 0, false
					}
					if (bCount-bsLen)%step == 0 {
						return i, true
					}
				}
				i++
			}
			continue
		}
		if ch == quote {
			if bsLen == 0 {
				return i, true
			}
			return 0, false
		}
		i++
	}
	return 0, false
}

func isValidJSONValueAt(s string, p int, outerQuote byte, quoteBSLen int) bool {
	if p >= len(s) {
		return false
	}
	ch := s[p]
	if ch == '{' || ch == '[' {
		return true
	}
	if ch == '-' || (ch >= '0' && ch <= '9') {
		return true
	}
	if strings.HasPrefix(s[p:], "true") || strings.HasPrefix(s[p:], "false") || strings.HasPrefix(s[p:], "null") {
		return true
	}
	if quoteBSLen == 0 {
		if ch == outerQuote {
			_, ok := scanStringLiteralEnd(s, p, 0, outerQuote)
			return ok
		}
		return false
	}
	if p+quoteBSLen < len(s) && s[p+quoteBSLen] == outerQuote {
		for m := 0; m < quoteBSLen; m++ {
			if s[p+m] != '\\' {
				return false
			}
		}
		_, ok := scanStringLiteralEnd(s, p+quoteBSLen, quoteBSLen, outerQuote)
		return ok
	}
	return false
}

func isValidJSONAfterString(s string, closeQuoteIdx int, outerQuote byte, quoteBSLen int) bool {
	p := skipHorizontalOrNewlineWS(s, closeQuoteIdx+1)
	if p >= len(s) {
		return true
	}
	switch s[p] {
	case '}', ']':
		return true
	case ':', ',':
		next := skipHorizontalOrNewlineWS(s, p+1)
		if next >= len(s) {
			return true
		}
		return isValidJSONValueAt(s, next, outerQuote, quoteBSLen)
	}
	if quoteBSLen == 0 {
		return s[p] != outerQuote && (s[p] == '"' || s[p] == '\'')
	}
	b := 0
	for p+b < len(s) && s[p+b] == '\\' {
		b++
	}
	return b < quoteBSLen && p+b < len(s) && (s[p+b] == '"' || s[p+b] == '\'')
}

func looksLikeOuterClosingQuoteWithBS(s string, idx int, outerQuote byte, quoteBSLen int) bool {
	j := skipHorizontalOrNewlineWS(s, idx+1)
	if j >= len(s) {
		return true
	}
	if s[j] == '}' || s[j] == ']' {
		if closeIdx, ok := scanStringLiteralEnd(s, idx, quoteBSLen, outerQuote); ok && isValidJSONAfterString(s, closeIdx, outerQuote, quoteBSLen) {
			return false
		}
		after := skipHorizontalOrNewlineWS(s, j+1)
		if isOuterDelimAfterClose(s, after, outerQuote, quoteBSLen) {
			return true
		}
		return true
	}
	if quoteBSLen > 0 && s[j] == outerQuote && looksLikeOuterClosingQuote(s, j, outerQuote) {
		return true
	}
	if s[j] == ',' {
		k := skipHorizontalOrNewlineWS(s, j+1)
		if k >= len(s) {
			return false
		}
		if s[k] == '}' || s[k] == ']' {
			if closeIdx, ok := scanStringLiteralEnd(s, idx, quoteBSLen, outerQuote); ok && isValidJSONAfterString(s, closeIdx, outerQuote, quoteBSLen) {
				return false
			}
			after := skipHorizontalOrNewlineWS(s, k+1)
			if isOuterDelimAfterClose(s, after, outerQuote, quoteBSLen) {
				return true
			}
			return true
		}
		if k+quoteBSLen < len(s) && s[k+quoteBSLen] == outerQuote {
			for m := 0; m < quoteBSLen; m++ {
				if s[k+m] != '\\' {
					return false
				}
			}
			kQuote := k + quoteBSLen
			kCloses := false
			kFollowedByColon := false
			if kClose, ok := scanStringLiteralEnd(s, kQuote, quoteBSLen, outerQuote); ok && isValidJSONAfterString(s, kClose, outerQuote, quoteBSLen) {
				kCloses = true
				p := skipHorizontalOrNewlineWS(s, kClose+1)
				kFollowedByColon = p < len(s) && s[p] == ':'
			}
			if kFollowedByColon {
				return true
			}
			noNewlinesBetween := !strings.ContainsAny(s[idx+1:kQuote], "\r\n")
			idxClosesAtK := noNewlinesBetween && isValidJSONAfterString(s, kQuote, outerQuote, quoteBSLen)
			return !idxClosesAtK && kCloses
		}
	}
	return false
}

type unclosedDelimKey struct {
	hasSpan    bool
	boundEnd   int
	bsLen      int
	outerQuote byte
	openChar   byte
	closeChar  byte
}

type unclosedDelimEntry struct {
	boundEnd   int
	bsLen      int
	outerQuote byte
}

type unclosedDelimFrame struct {
	failCountByEnd map[int]int
	unclosedBounds map[int]unclosedDelimEntry
}

type unclosedDelimTracker struct {
	byKey map[unclosedDelimKey]*unclosedDelimFrame
}

func (t *unclosedDelimTracker) lookup(key unclosedDelimKey, openIdx int) (unclosedDelimEntry, bool) {
	if t.byKey == nil {
		return unclosedDelimEntry{}, false
	}
	f := t.byKey[key]
	if f == nil || f.unclosedBounds == nil {
		return unclosedDelimEntry{}, false
	}
	entry, ok := f.unclosedBounds[openIdx]
	return entry, ok
}

func (t *unclosedDelimTracker) onUnclosed(msg string, key unclosedDelimKey, openIdx, boundEnd, failEnd, limit, effBsLen int, effOuterQuote byte, stopAtNonSecretSibling bool) {
	_ = boundEnd
	if failEnd > limit {
		failEnd = limit
	}
	if failEnd <= openIdx+1 {
		return
	}
	if t.byKey == nil {
		t.byKey = make(map[unclosedDelimKey]*unclosedDelimFrame)
	}
	f := t.byKey[key]
	if f == nil {
		t.byKey[key] = &unclosedDelimFrame{
			failCountByEnd: map[int]int{failEnd: 1},
		}
		return
	}
	f.failCountByEnd[failEnd]++
	if f.failCountByEnd[failEnd] >= 2 {
		if _, already := f.unclosedBounds[openIdx]; !already {
			bounds := collectUnclosedOpenDelims(msg, openIdx, failEnd, key.openChar, key.closeChar, effBsLen, effOuterQuote, stopAtNonSecretSibling)
			if len(bounds) > 0 {
				if f.unclosedBounds == nil {
					f.unclosedBounds = make(map[int]unclosedDelimEntry, len(bounds))
				}
				isHardBoundary := failEnd >= limit || msg[failEnd] == '\r' || msg[failEnd] == '\n'
				if key.bsLen == 0 && effBsLen > 0 && !isHardBoundary {
					lastOdd := findLastOddEscapedQuote(msg, openIdx, failEnd, effOuterQuote)
					for pos, b := range bounds {
						if pos < lastOdd {
							f.unclosedBounds[pos] = unclosedDelimEntry{
								boundEnd:   b,
								bsLen:      effBsLen,
								outerQuote: effOuterQuote,
							}
						}
					}
				} else {
					for pos, b := range bounds {
						f.unclosedBounds[pos] = unclosedDelimEntry{
							boundEnd:   b,
							bsLen:      effBsLen,
							outerQuote: effOuterQuote,
						}
					}
				}
			}
		}
	}
}

func collectUnclosedOpenDelims(s string, startIdx, endIdx int, openChar, closeChar byte, bsLen int, outerQuote byte, stopAtNonSecretSibling bool) map[int]int {
	type delimStackFrame struct {
		openPos         int
		openIndent      int
		braceDepth      int
		firstSibling    int
		fallbackSibling int
	}
	var stack []delimStackFrame
	curBraceDepth := 0
	step := 2 * (bsLen + 1)
	var strQuote byte
	var nonOuterEven bool
	var nonOuterBsLen int
	for i := startIdx; i < endIdx; {
		ch := s[i]
		if stopAtNonSecretSibling && len(stack) > 0 {
			top := &stack[len(stack)-1]
			if openChar != '[' || curBraceDepth == top.braceDepth {
				if strQuote == 0 {
					if top.firstSibling == -1 && isNonSecretSiblingAt(s, i, top.openPos, openChar, top.openIndent, false) {
						top.firstSibling = i
					}
				} else if openChar == '[' && bsLen == 0 && top.fallbackSibling == -1 && isNonSecretSiblingAt(s, i, top.openPos, openChar, top.openIndent, true) {
					top.fallbackSibling = i
				}
			}
		}
		if ch == '\\' {
			bStart := i
			for i < endIdx && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < endIdx && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				if bsLen == 0 {
					if strQuote == 0 {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					} else if q == strQuote {
						if nonOuterEven {
							if bCount%2 == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else {
							elemStep := 2 * (nonOuterBsLen + 1)
							if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						}
					}
				} else if strQuote == 0 {
					if q == outerQuote {
						if bCount >= bsLen {
							if (bCount-bsLen)%step == 0 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bsLen
							} else if bCount%2 == 1 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bCount
							}
						}
					} else {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					}
				} else if strQuote == outerQuote {
					if q == outerQuote {
						if nonOuterBsLen > 0 {
							elemStep := 2 * (nonOuterBsLen + 1)
							if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else if bCount >= bsLen && (bCount-bsLen)%step == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				} else if q == strQuote {
					if nonOuterEven {
						if bCount%2 == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					} else {
						elemStep := 2 * (nonOuterBsLen + 1)
						if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				}
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if bsLen == 0 {
				if strQuote == 0 {
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				} else if ch == strQuote && nonOuterEven {
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
				}
			} else if ch != outerQuote {
				if strQuote == 0 {
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				} else if ch == strQuote && nonOuterEven {
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
				}
			}
			i++
			continue
		}
		if strQuote == 0 {
			if openChar == '[' {
				switch ch {
				case '{':
					curBraceDepth++
				case '}':
					minBrace := 0
					if len(stack) > 0 {
						minBrace = stack[len(stack)-1].braceDepth
					}
					if curBraceDepth > minBrace {
						curBraceDepth--
					}
				}
			}
			switch ch {
			case openChar:
				openIndent := 0
				if openChar == '{' {
					openIndent = computePrototextOpenIndent(s, i)
				}
				stack = append(stack, delimStackFrame{
					openPos:         i,
					openIndent:      openIndent,
					braceDepth:      curBraceDepth,
					firstSibling:    -1,
					fallbackSibling: -1,
				})
			case closeChar:
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
		i++
	}
	if len(stack) == 0 {
		return nil
	}
	bounds := make(map[int]int, len(stack))
	for _, f := range stack {
		bound := endIdx
		if f.firstSibling != -1 {
			bound = f.firstSibling
		} else if f.fallbackSibling != -1 {
			bound = f.fallbackSibling
		}
		bounds[f.openPos] = bound
	}
	return bounds
}

func scanBalancedDelimitedEndExtWithQuoteBounded(s string, openIdx int, openChar, closeChar byte, bsLen int, outerQuote byte, allowNewlines bool, stopAtNonSecretSibling bool, boundEnd int, boundQuote byte, boundBsLen int, hasBound bool) (int, int, int, byte, bool) {
	if openIdx >= len(s) || s[openIdx] != openChar {
		return openIdx, openIdx, bsLen, outerQuote, false
	}
	scanStr := s
	if hasBound && boundEnd < len(scanStr) {
		scanStr = s[:boundEnd]
	}
	if openIdx >= len(scanStr) {
		return openIdx, openIdx, bsLen, outerQuote, false
	}
	_ = boundQuote
	_ = boundBsLen

	origBsLen := bsLen
	origOuterQuote := outerQuote
	detectedBS := 0
	if bsLen == 0 {
		var detectedQuote byte
		if detectedBS, detectedQuote, _ = detectDelimitedBackslashDepth(scanStr, openIdx, openChar, closeChar, allowNewlines, 0, stopAtNonSecretSibling, !hasBound); detectedBS > 0 {
			bsLen = detectedBS
			outerQuote = detectedQuote
		}
	} else if bsLen > 0 {
		if innerBS, _, sawUnescaped := detectDelimitedBackslashDepth(scanStr, openIdx, openChar, closeChar, allowNewlines, outerQuote, stopAtNonSecretSibling, !hasBound); (sawUnescaped || innerBS > 0) && innerBS < bsLen {
			bsLen = innerBS
		}
	}
	endIdx, scanEndIdx, stoppedQuote, usedFallback, ok := scanBalancedDelimitedLoop(scanStr, openIdx, openChar, closeChar, bsLen, outerQuote, allowNewlines, stopAtNonSecretSibling, false)
	if !ok && !usedFallback && origBsLen == 0 && detectedBS > 0 && stoppedQuote == 0 && endIdx < len(scanStr) && scanStr[endIdx] == outerQuote && (hasBound || !looksLikeOuterClosingQuote(scanStr, endIdx, outerQuote)) {
		if mixedEnd, mixedScanEnd, _, _, mixedOK := scanBalancedDelimitedLoop(scanStr, openIdx, openChar, closeChar, 0, origOuterQuote, allowNewlines, stopAtNonSecretSibling, true); mixedOK {
			return mixedEnd, mixedScanEnd, 0, origOuterQuote, true
		}
	}
	return endIdx, scanEndIdx, bsLen, outerQuote, ok
}

func scanBalancedDelimitedLoop(s string, openIdx int, openChar, closeChar byte, bsLen int, outerQuote byte, allowNewlines bool, stopAtNonSecretSibling bool, rejectWordAfterClose bool) (int, int, byte, bool, bool) {
	step := 2 * (bsLen + 1)
	depth := 1
	braceDepth := 0
	var strQuote byte
	var nonOuterEven bool
	var nonOuterBsLen int
	firstSiblingIdx := -1
	fallbackSiblingIdx := -1
	openIndent := -1
	getOpenIndent := func() int {
		if openIndent == -1 {
			if openChar == '{' {
				openIndent = computePrototextOpenIndent(s, openIdx)
			} else {
				openIndent = 0
			}
		}
		return openIndent
	}
	resolveFailure := func(failIdx int) (int, int, byte, bool, bool) {
		if firstSiblingIdx != -1 {
			return firstSiblingIdx, failIdx, strQuote, true, false
		}
		if fallbackSiblingIdx != -1 {
			return fallbackSiblingIdx, failIdx, strQuote, true, false
		}
		return failIdx, failIdx, strQuote, false, false
	}
	for i := openIdx + 1; i < len(s); {
		ch := s[i]
		if !allowNewlines && (ch == '\r' || ch == '\n') {
			return resolveFailure(i)
		}
		if stopAtNonSecretSibling && depth == 1 && (openChar != '[' || braceDepth == 0) {
			if strQuote == 0 {
				if firstSiblingIdx == -1 && isNonSecretSiblingAt(s, i, openIdx, openChar, getOpenIndent(), false) {
					firstSiblingIdx = i
				}
			} else if openChar == '[' && bsLen == 0 && fallbackSiblingIdx == -1 && isNonSecretSiblingAt(s, i, openIdx, openChar, getOpenIndent(), true) {
				fallbackSiblingIdx = i
			}
		}
		if ch == '\\' {
			bStart := i
			for i < len(s) && s[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				if bsLen > 0 && q == outerQuote {
					if (bsLen&(bsLen+1)) == 0 && (bCount-bsLen)%(bsLen+1) != 0 {
						outerBS := ((bCount + 1) & -(bCount + 1)) - 1
						return resolveFailure(i - outerBS)
					}
					if bCount < bsLen {
						return resolveFailure(bStart)
					}
					if bsLen%2 == 1 && bCount%2 == 0 {
						return resolveFailure(i)
					}
				}
				if bsLen == 0 {
					if strQuote == 0 {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					} else if q == strQuote {
						if nonOuterEven {
							if bCount%2 == 0 {
								if rejectWordAfterClose && i+1 < len(s) && isWordByte(s[i+1]) {
									return resolveFailure(i)
								}
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else {
							if nonOuterBsLen > 0 && (nonOuterBsLen&(nonOuterBsLen+1)) == 0 && (bCount-nonOuterBsLen)%(nonOuterBsLen+1) != 0 {
								outerBS := ((bCount + 1) & -(bCount + 1)) - 1
								return resolveFailure(i - outerBS)
							}
							elemStep := 2 * (nonOuterBsLen + 1)
							if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						}
					}
				} else if strQuote == 0 {
					if q == outerQuote {
						if bCount >= bsLen {
							if (bCount-bsLen)%step == 0 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bsLen
							} else if bCount%2 == 1 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bCount
							}
						}
					} else {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					}
				} else if strQuote == outerQuote {
					if q == outerQuote {
						if nonOuterBsLen > 0 {
							if (nonOuterBsLen&(nonOuterBsLen+1)) == 0 && (bCount-nonOuterBsLen)%(nonOuterBsLen+1) != 0 {
								outerBS := ((bCount + 1) & -(bCount + 1)) - 1
								return resolveFailure(i - outerBS)
							}
							if bCount < nonOuterBsLen {
								return resolveFailure(bStart)
							}
							elemStep := 2 * (nonOuterBsLen + 1)
							if (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else if bCount >= bsLen && (bCount-bsLen)%step == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				} else if q == strQuote {
					if nonOuterEven {
						if bCount%2 == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					} else {
						if nonOuterBsLen > 0 && (nonOuterBsLen&(nonOuterBsLen+1)) == 0 && (bCount-nonOuterBsLen)%(nonOuterBsLen+1) != 0 {
							outerBS := ((bCount + 1) & -(bCount + 1)) - 1
							return resolveFailure(i - outerBS)
						}
						elemStep := 2 * (nonOuterBsLen + 1)
						if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				}
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if bsLen == 0 {
				if strQuote == 0 {
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				} else if ch == strQuote && nonOuterEven {
					if rejectWordAfterClose && i+1 < len(s) && isWordByte(s[i+1]) {
						return resolveFailure(i)
					}
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
				}
			} else if ch == outerQuote {
				return resolveFailure(i)
			} else {
				switch strQuote {
				case 0:
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				case ch:
					if nonOuterEven {
						strQuote = 0
						nonOuterEven = false
						nonOuterBsLen = 0
					}
				}
			}
			i++
			continue
		}
		if strQuote == 0 {
			if openChar == '[' {
				if ch == '{' {
					braceDepth++
				} else if ch == '}' && braceDepth > 0 {
					braceDepth--
				}
			}
			switch ch {
			case openChar:
				depth++
			case closeChar:
				depth--
				if depth == 0 {
					return i + 1, i + 1, strQuote, false, true
				}
			}
		}
		i++
	}
	return resolveFailure(len(s))
}

func isContainerKeyBoundary(s string, idx int) bool {
	if idx <= 0 {
		return true
	}
	switch s[idx-1] {
	case '{', '[', ',', ';', '}', ']', ' ', '\t', '\r', '\n', '\v', '\f':
		return true
	}
	return isJSONEscapeEndAt(s, idx-1)
}

func redactContainerFieldsExcludingNonSecret(span string, bsLen int, outerQuote byte, implicitBrace bool, redactFields func(string, bool, bool) string) string {
	lower := strings.ToLower(span)
	if !strings.Contains(lower, "labels") && !strings.Contains(lower, "resource_attributes") && !strings.Contains(lower, "resourceattributes") {
		return redactFields(span, implicitBrace, false)
	}
	var out strings.Builder
	var tracker unclosedDelimTracker
	step := 2 * (bsLen + 1)
	chunkStart := 0
	chunkImplicitBrace := implicitBrace
	chunkAllowLeadingComma := false
	braceDepth := 0
	var strQuote byte
	var nonOuterEven bool
	var nonOuterBsLen int

	tryMatchNonSecret := func(matchStart int) (int, bool) {
		if !isContainerKeyBoundary(span, matchStart) {
			return 0, false
		}
		loc := nonSecretContainerAnchoredRegex.FindStringSubmatchIndex(span[matchStart:])
		if loc == nil {
			return 0, false
		}
		m := extractDelimitedPrefixMatch(span, matchStart, loc)
		if !m.validQuotes {
			return 0, false
		}
		mOuterQuote := outerQuoteByte(m.quote)
		if bsLen > 0 && m.bsLen > 0 && mOuterQuote == outerQuote && m.bsLen < bsLen {
			return 0, false
		}
		openChar := span[m.openIdx]
		closeChar := byte('}')
		if openChar == '[' {
			closeChar = ']'
		}
		scanBsLen := m.bsLen
		scanOuterQuote := mOuterQuote
		if scanBsLen == 0 && bsLen > 0 && m.quote == "" {
			scanBsLen = bsLen
			scanOuterQuote = outerQuote
		}
		trackerKey := unclosedDelimKey{
			hasSpan:    false,
			boundEnd:   len(span),
			bsLen:      scanBsLen,
			outerQuote: scanOuterQuote,
			openChar:   openChar,
			closeChar:  closeChar,
		}
		var endIdx int
		if entry, hit := tracker.lookup(trackerKey, m.openIdx); hit {
			endIdx = entry.boundEnd
		} else {
			var scanEndIdx, effBsLen int
			var effOuterQuote byte
			var ok bool
			endIdx, scanEndIdx, effBsLen, effOuterQuote, ok = scanBalancedDelimitedEndExtWithQuoteBounded(span, m.openIdx, openChar, closeChar, scanBsLen, scanOuterQuote, true, false, 0, 0, 0, false)
			if !ok {
				tracker.onUnclosed(span, trackerKey, m.openIdx, endIdx, scanEndIdx, len(span), effBsLen, effOuterQuote, false)
			}
		}
		if endIdx <= m.openIdx {
			endIdx = m.openIdx + 1
		}
		if endIdx > len(span) {
			endIdx = len(span)
		}
		out.WriteString(redactFields(span[chunkStart:m.openIdx+1], chunkImplicitBrace, chunkAllowLeadingComma))
		out.WriteString(span[m.openIdx+1 : endIdx])
		chunkImplicitBrace = implicitBrace || braceDepth > 0
		chunkAllowLeadingComma = chunkImplicitBrace
		return endIdx, true
	}

	for i := 0; i < len(span); {
		ch := span[i]
		if ch == '\\' {
			bStart := i
			for i < len(span) && span[i] == '\\' {
				i++
			}
			bCount := i - bStart
			if i < len(span) && (span[i] == '"' || span[i] == '\'') {
				q := span[i]
				if bsLen > 0 && q == outerQuote {
					if (bsLen&(bsLen+1)) == 0 && (bCount-bsLen)%(bsLen+1) != 0 {
						break
					}
					if bCount < bsLen {
						break
					}
					if bsLen%2 == 1 && bCount%2 == 0 {
						break
					}
				}
				if strQuote == 0 {
					if endIdx, matched := tryMatchNonSecret(bStart); matched {
						chunkStart = endIdx
						i = endIdx
						strQuote = 0
						nonOuterEven = false
						nonOuterBsLen = 0
						continue
					}
				}
				if bsLen == 0 {
					if strQuote == 0 {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					} else if q == strQuote {
						if nonOuterEven {
							if bCount%2 == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else {
							if nonOuterBsLen > 0 && (nonOuterBsLen&(nonOuterBsLen+1)) == 0 && (bCount-nonOuterBsLen)%(nonOuterBsLen+1) != 0 {
								break
							}
							elemStep := 2 * (nonOuterBsLen + 1)
							if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						}
					}
				} else if strQuote == 0 {
					if q == outerQuote {
						if bCount >= bsLen {
							if (bCount-bsLen)%step == 0 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bsLen
							} else if bCount%2 == 1 {
								strQuote = q
								nonOuterEven = false
								nonOuterBsLen = bCount
							}
						}
					} else {
						strQuote = q
						if bCount%2 == 0 {
							nonOuterEven = true
							nonOuterBsLen = 0
						} else {
							nonOuterEven = false
							nonOuterBsLen = bCount
						}
					}
				} else if strQuote == outerQuote {
					if q == outerQuote {
						if nonOuterBsLen > 0 {
							if (nonOuterBsLen&(nonOuterBsLen+1)) == 0 && (bCount-nonOuterBsLen)%(nonOuterBsLen+1) != 0 {
								break
							}
							if bCount < nonOuterBsLen {
								break
							}
							elemStep := 2 * (nonOuterBsLen + 1)
							if (bCount-nonOuterBsLen)%elemStep == 0 {
								strQuote = 0
								nonOuterEven = false
								nonOuterBsLen = 0
							}
						} else if bCount >= bsLen && (bCount-bsLen)%step == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				} else if q == strQuote {
					if nonOuterEven {
						if bCount%2 == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					} else {
						if nonOuterBsLen > 0 && (nonOuterBsLen&(nonOuterBsLen+1)) == 0 && (bCount-nonOuterBsLen)%(nonOuterBsLen+1) != 0 {
							break
						}
						elemStep := 2 * (nonOuterBsLen + 1)
						if bCount >= nonOuterBsLen && (bCount-nonOuterBsLen)%elemStep == 0 {
							strQuote = 0
							nonOuterEven = false
							nonOuterBsLen = 0
						}
					}
				}
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			if strQuote == 0 && (bsLen == 0 || ch != outerQuote) {
				if endIdx, matched := tryMatchNonSecret(i); matched {
					chunkStart = endIdx
					i = endIdx
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
					continue
				}
			}
			if bsLen == 0 {
				if strQuote == 0 {
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				} else if ch == strQuote && nonOuterEven {
					strQuote = 0
					nonOuterEven = false
					nonOuterBsLen = 0
				}
			} else if ch == outerQuote {
				break
			} else {
				switch strQuote {
				case 0:
					strQuote = ch
					nonOuterEven = true
					nonOuterBsLen = 0
				case ch:
					if nonOuterEven {
						strQuote = 0
						nonOuterEven = false
						nonOuterBsLen = 0
					}
				}
			}
			i++
			continue
		}
		if strQuote == 0 && (ch == 'l' || ch == 'L' || ch == 'r' || ch == 'R') {
			if endIdx, matched := tryMatchNonSecret(i); matched {
				chunkStart = endIdx
				i = endIdx
				strQuote = 0
				nonOuterEven = false
				nonOuterBsLen = 0
				continue
			}
		}
		if strQuote == 0 {
			if ch == '{' {
				braceDepth++
			} else if ch == '}' && braceDepth > 0 {
				braceDepth--
			}
		}
		i++
	}
	if chunkStart < len(span) {
		out.WriteString(redactFields(span[chunkStart:], chunkImplicitBrace, chunkAllowLeadingComma))
	}
	return out.String()
}

func redactJSONSecretContainers(msg string) string {
	makeRedactHeaderSpan := func(implicitBrace bool) func(string, int, byte) string {
		return func(span string, bsLen int, outerQuote byte) string {
			return redactContainerFieldsExcludingNonSecret(span, bsLen, outerQuote, implicitBrace, func(chunk string, chunkImplicitBrace, allowLeadingComma bool) string {
				chunk = redactQuotedFieldsWithContainerMode(chunk, quotedValuePrefixRegex, constantRedaction("[REDACTED SECRET]"), true, chunkImplicitBrace, allowLeadingComma, outerQuote, bsLen)
				chunk = redactQuotedFieldsWithContainerMode(chunk, quotedStaticPrefixRegex, constantRedaction("[REDACTED SECRET]"), true, chunkImplicitBrace, allowLeadingComma, outerQuote, bsLen)
				return chunk
			})
		}
	}
	redactValueFromSpan := func(span string, bsLen int, outerQuote byte) string {
		return redactContainerFieldsExcludingNonSecret(span, bsLen, outerQuote, true, func(chunk string, chunkImplicitBrace, allowLeadingComma bool) string {
			return redactQuotedFieldsWithContainerMode(chunk, quotedStaticPrefixRegex, constantRedaction("[REDACTED SECRET]"), true, chunkImplicitBrace, allowLeadingComma, outerQuote, bsLen)
		})
	}
	msg = redactContainerSpan(msg, headersArrayPrefixRegex, '[', ']', makeRedactHeaderSpan(false))
	msg = redactContainerSpan(msg, headersObjectPrefixRegex, '{', '}', makeRedactHeaderSpan(true))
	msg = redactContainerSpan(msg, injectObjectPrefixRegex, '{', '}', makeRedactHeaderSpan(true))
	msg = redactContainerSpan(msg, valueFromObjectPrefixRegex, '{', '}', redactValueFromSpan)
	return msg
}

func redactContainerSpan(msg string, prefixRe *regexp.Regexp, openChar, closeChar byte, transform func(string, int, byte) string) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	var tracker unclosedDelimTracker
	pos := 0
	for pos < len(msg) {
		loc := prefixRe.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		m := extractDelimitedPrefixMatch(msg, pos, loc)
		if !m.validQuotes || !isJSONEscapeWordBoundary(msg, m.keyStart) {
			nextPos := m.keyStart + 1
			if !m.validQuotes && m.keyStart > pos {
				nextPos = m.keyStart
			} else if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		if spanCursor == nil {
			spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
		}
		spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan := spanCursor.lookup(m.openIdx)
		advanceIdx := m.keyStart
		if m.quote != "" {
			advanceIdx = m.openIdx + 1
		}
		limit, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan, _, _, _, _ := parity.tightenContainerSpan(
			msg, advanceIdx, m.openIdx+1, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan,
		)
		outerQuote := outerQuoteByte(m.quote)
		trackerKey := unclosedDelimKey{
			hasSpan:    hasSpan,
			boundEnd:   limit,
			bsLen:      m.bsLen,
			outerQuote: outerQuote,
			openChar:   openChar,
			closeChar:  closeChar,
		}
		stopSibling := openChar == '['
		var endIdx, containerBsLen int
		var resolvedOuterQuote byte
		var ok bool
		if entry, hit := tracker.lookup(trackerKey, m.openIdx); hit {
			endIdx = entry.boundEnd
			containerBsLen = entry.bsLen
			resolvedOuterQuote = entry.outerQuote
			ok = false
		} else {
			var scanEndIdx int
			endIdx, scanEndIdx, containerBsLen, resolvedOuterQuote, ok = scanBalancedDelimitedEndExtWithQuoteBounded(msg, m.openIdx, openChar, closeChar, m.bsLen, outerQuote, true, stopSibling, spanEnd, spanQuote, spanBsLen, hasSpan)
			if !ok {
				tracker.onUnclosed(msg, trackerKey, m.openIdx, endIdx, scanEndIdx, limit, containerBsLen, resolvedOuterQuote, stopSibling)
			}
		}
		if !ok {
			boundEnd := endIdx
			if boundEnd < m.openIdx+1 {
				boundEnd = m.openIdx + 1
			}
			if boundEnd > len(msg) {
				boundEnd = len(msg)
			}
			out.WriteString(msg[pos : m.openIdx+1])
			if boundEnd > m.openIdx+1 {
				scanLimit := boundEnd
				if hasSpan && boundEnd == spanEnd && spanCloseEnd > spanEnd {
					scanLimit = spanCloseEnd
				} else if boundEnd < len(msg) && (!stopSibling || !isNonSecretSiblingAt(msg, boundEnd, m.openIdx, openChar, computePrototextOpenIndent(msg, m.openIdx), false)) {
					j := boundEnd
					for j < len(msg) && msg[j] == '\\' && (containerBsLen == 0 || j-boundEnd < containerBsLen) {
						j++
					}
					if j < len(msg) && ((containerBsLen > 0 && msg[j] == resolvedOuterQuote) || (containerBsLen == 0 && (msg[j] == '"' || msg[j] == '\''))) {
						scanLimit = j + 1
					}
				}
				transformed := transform(msg[m.openIdx+1:scanLimit], containerBsLen, resolvedOuterQuote)
				if scanLimit > boundEnd {
					transformed = strings.TrimSuffix(transformed, msg[boundEnd:scanLimit])
				}
				out.WriteString(transformed)
			}
			pos = boundEnd
			continue
		}
		out.WriteString(msg[pos : m.openIdx+1])
		out.WriteString(transform(msg[m.openIdx+1:endIdx], containerBsLen, resolvedOuterQuote))
		pos = endIdx
	}
	return out.String()
}

func isRedactedTokenSpecSequence(msg string, p, end int) bool {
	cur := skipHorizontalWS(msg, p, end)
	count := 0
	for cur < end {
		loc := tokenSpecRedactedItemPrefixRe.FindStringIndex(msg[cur:end])
		if loc == nil || loc[0] != 0 {
			if count > 0 && (msg[cur] == '"' || msg[cur] == '\'') && skipHorizontalWS(msg, cur+1, end) == end {
				return true
			}
			return false
		}
		count++
		cur = skipHorizontalWS(msg, cur+loc[1], end)
	}
	return count > 0
}

func isRedactedTokenSpecDictValue(parity *lineQuoteParityTracker, msg string, valPos, valEnd int) bool {
	innerVal, okInner := extractQuotedInner(msg, valPos, valEnd)
	if !okInner {
		return false
	}
	if tokenSpecRedactedAnchoredRe.MatchString(innerVal) {
		return true
	}
	// e.g. {"err":"{\"token_spec\": \"[REDACTED TOKEN]\"}"} (redact_test.go:1846)
	if len(innerVal) >= 2 && innerVal[0] == '{' && innerVal[len(innerVal)-1] == '}' {
		bOpen := 0
		for valPos+bOpen < valEnd && msg[valPos+bOpen] == '\\' {
			bOpen++
		}
		innerStart := valPos + bOpen + 1
		innerEnd := innerStart + len(innerVal)
		if !parity.validateDictPairsInRange(msg, innerStart+1, innerEnd-1, false, false, 0, 0) {
			return false
		}
		cur := skipHorizontalWS(msg, innerStart+1, innerEnd-1)
		hasPair := false
		for cur < innerEnd-1 {
			keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, innerEnd-1)
			if !okKey {
				return false
			}
			kInner, okK := extractQuotedInner(msg, cur, keyEnd)
			if !okK || !tokenSpecKeyOnlyRegex.MatchString(kInner) {
				return false
			}
			colonPos := skipHorizontalWS(msg, keyEnd, innerEnd-1)
			if colonPos >= innerEnd-1 || msg[colonPos] != ':' {
				return false
			}
			vPos := skipHorizontalWS(msg, colonPos+1, innerEnd-1)
			vEnd, okVal := parity.scanQuotedEndCached(msg, vPos, innerEnd-1)
			if !okVal {
				return false
			}
			vInner, okV := extractQuotedInner(msg, vPos, vEnd)
			if !okV || !redactedPlaceholderRegex.MatchString(vInner) {
				return false
			}
			hasPair = true
			after := skipHorizontalWS(msg, vEnd, innerEnd-1)
			if after >= innerEnd-1 {
				break
			}
			if msg[after] != ',' {
				return false
			}
			cur = skipHorizontalWS(msg, after+1, innerEnd-1)
		}
		return hasPair
	}
	return false
}

func isSingleRedactedTokenSpecBraceItem(parity *lineQuoteParityTracker, msg string, p, end int) bool {
	ch := msg[p]
	if ch != '{' && ch != '\'' && ch != '"' && ch != '\\' {
		return false
	}
	vEnd, ok := parity.scanJSONValueEndCached(msg, p, end)
	if !ok || skipHorizontalWS(msg, vEnd, end) != end {
		return false
	}
	if ch == '{' {
		if !parity.validateDictPairsInRange(msg, p+1, vEnd-1, false, false, 0, 0) {
			return false
		}
		cur := skipHorizontalWS(msg, p+1, vEnd-1)
		hasRedacted := false
		for cur < vEnd-1 {
			keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, vEnd-1)
			if !okKey {
				return false
			}
			colonPos := skipHorizontalWS(msg, keyEnd, vEnd-1)
			if colonPos >= vEnd-1 || msg[colonPos] != ':' {
				return false
			}
			valPos := skipHorizontalWS(msg, colonPos+1, vEnd-1)
			valEnd, okVal := parity.scanQuotedEndCached(msg, valPos, vEnd-1)
			if !okVal || !isRedactedTokenSpecDictValue(parity, msg, valPos, valEnd) {
				return false
			}
			hasRedacted = true
			after := skipHorizontalWS(msg, valEnd, vEnd-1)
			if after >= vEnd-1 {
				break
			}
			if msg[after] != ',' {
				return false
			}
			cur = skipHorizontalWS(msg, after+1, vEnd-1)
		}
		return hasRedacted
	}
	inner, okInner := extractQuotedInner(msg, p, vEnd)
	if !okInner {
		return false
	}
	if tokenSpecRedactedAnchoredRe.MatchString(inner) {
		return true
	}
	if len(inner) >= 2 && inner[0] == '{' && inner[len(inner)-1] == '}' {
		bOpen := 0
		for p+bOpen < vEnd && msg[p+bOpen] == '\\' {
			bOpen++
		}
		innerStart := p + bOpen + 1
		innerEnd := innerStart + len(inner)
		if !parity.validateDictPairsInRange(msg, innerStart+1, innerEnd-1, false, false, 0, 0) {
			return false
		}
		cur := skipHorizontalWS(msg, innerStart+1, innerEnd-1)
		hasRedacted := false
		for cur < innerEnd-1 {
			keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, innerEnd-1)
			if !okKey {
				return false
			}
			colonPos := skipHorizontalWS(msg, keyEnd, innerEnd-1)
			if colonPos >= innerEnd-1 || msg[colonPos] != ':' {
				return false
			}
			valPos := skipHorizontalWS(msg, colonPos+1, innerEnd-1)
			valEnd, okVal := parity.scanQuotedEndCached(msg, valPos, innerEnd-1)
			if !okVal || !isRedactedTokenSpecDictValue(parity, msg, valPos, valEnd) {
				return false
			}
			hasRedacted = true
			after := skipHorizontalWS(msg, valEnd, innerEnd-1)
			if after >= innerEnd-1 {
				break
			}
			if msg[after] != ',' {
				return false
			}
			cur = skipHorizontalWS(msg, after+1, innerEnd-1)
		}
		return hasRedacted
	}
	return false
}

func isPreservedTokenSpecFallback(parity *lineQuoteParityTracker, msg string, p, end int, hasSpan, hasEncl bool, enclQuote byte, enclBsLen, enclFrameIdx int) bool {
	if (!hasSpan && !hasEncl) || len(parity.frames) < 2 {
		return false
	}
	if hasEncl && len(parity.frames) <= enclFrameIdx+1 {
		return false
	}
	innerFrame := parity.frames[len(parity.frames)-1]
	if innerFrame.quote == enclQuote && innerFrame.bsLen == enclBsLen {
		return false
	}
	if !startsWithQuoteAt(msg, p, end, innerFrame.quote, innerFrame.bsLen) {
		return false
	}
	// Case F3_2L_fallback_3bs_to_1bs (redact_test.go:4404): valid non-secret dict pairs at innerFrame depth.
	if parity.validateDictPairsInRange(msg, p, end, false, false, innerFrame.quote, innerFrame.bsLen) {
		cur := p
		hasPair := false
		for cur < end {
			cur = skipHorizontalWS(msg, cur, end)
			if cur >= end {
				break
			}
			keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, end)
			if !okKey {
				hasPair = false
				break
			}
			rawKey, okK := extractQuotedInner(msg, cur, keyEnd)
			if !okK || logfmtQuotedSecretKeyNameRegex.MatchString(rawKey) || envVarOnlyKeyNameRegex.MatchString(rawKey) {
				hasPair = false
				break
			}
			colonPos := skipHorizontalWS(msg, keyEnd, end)
			if colonPos >= end || msg[colonPos] != ':' {
				hasPair = false
				break
			}
			valPos := skipHorizontalWS(msg, colonPos+1, end)
			valEnd, okVal := parity.scanJSONValueEndCached(msg, valPos, end)
			if !okVal || msg[valPos] == '{' || msg[valPos] == '[' {
				hasPair = false
				break
			}
			if msg[valPos] == '"' || msg[valPos] == '\'' || msg[valPos] == '\\' {
				innerVal, okV := extractQuotedInner(msg, valPos, valEnd)
				if !okV || nsTokenRegex.FindStringIndex(innerVal) != nil || jwtRegex.FindStringIndex(innerVal) != nil {
					hasPair = false
					break
				}
			}
			hasPair = true
			after := skipHorizontalWS(msg, valEnd, end)
			if after >= end {
				break
			}
			if msg[after] != ',' {
				hasPair = false
				break
			}
			cur = after + 1
		}
		if hasPair {
			return true
		}
	}
	// Case F3_fallback_inner_sq_to_dq (redact_test.go:4399): single closed inner-quote token + plain trailing words.
	qEnd, okQ := parity.scanQuotedEndCached(msg, p, end)
	if !okQ {
		return false
	}
	innerQ, okIn := extractQuotedInner(msg, p, qEnd)
	if !okIn || strings.ContainsAny(innerQ, ":=") ||
		nsTokenRegex.FindStringIndex(innerQ) != nil || jwtRegex.FindStringIndex(innerQ) != nil {
		return false
	}
	tail := msg[qEnd:end]
	return !parity.hasAnyQuoteAfter(msg, qEnd, end) &&
		!strings.ContainsAny(tail, ":={[]}") &&
		nsTokenRegex.FindStringIndex(tail) == nil &&
		jwtRegex.FindStringIndex(tail) == nil
}

func isSafeUnclosedTokenSpecDictPairs(parity *lineQuoteParityTracker, msg string, p, end int, enclQuote byte, enclBsLen int) bool {
	if !parity.validateDictPairsInRange(msg, p, end, false, false, enclQuote, enclBsLen) {
		return false
	}
	cur := p
	hasRedactedPair := false
	for cur < end {
		cur = skipHorizontalWS(msg, cur, end)
		if cur >= end {
			break
		}
		keyEnd, okKey := parity.scanQuotedEndCached(msg, cur, end)
		if !okKey {
			return false
		}
		rawKey, okK := extractQuotedInner(msg, cur, keyEnd)
		if !okK {
			return false
		}
		colonPos := skipHorizontalWS(msg, keyEnd, end)
		if colonPos >= end || msg[colonPos] != ':' {
			return false
		}
		valPos := skipHorizontalWS(msg, colonPos+1, end)
		valEnd, okVal := parity.scanJSONValueEndCached(msg, valPos, end)
		if !okVal {
			return false
		}
		switch msg[valPos] {
		case '{', '[':
			return false
		case '"', '\'', '\\':
			innerVal, okV := extractQuotedInner(msg, valPos, valEnd)
			if !okV {
				return false
			}
			if redactedPlaceholderRegex.MatchString(innerVal) {
				hasRedactedPair = true
			} else if isAllDigits(innerVal) {
				// safe numeric string
			} else if rawKey == "file" && strings.HasPrefix(innerVal, "/") {
				// preserve TokenSpec file path only when paired with a redacted token pair
			} else {
				return false
			}
		default:
			if logfmtQuotedSecretKeyNameRegex.MatchString(rawKey) {
				return false
			}
			rawVal := msg[valPos:valEnd]
			if !isAllDigits(rawVal) && rawVal != "true" && rawVal != "false" && rawVal != "null" {
				if _, okNum := scanJSONNumberEnd(rawVal, 0, len(rawVal)); !okNum {
					return false
				}
			}
		}
		after := skipHorizontalWS(msg, valEnd, end)
		if after >= end {
			break
		}
		if msg[after] != ',' {
			return false
		}
		cur = after + 1
	}
	return hasRedactedPair
}

func isPreservedUnclosedTokenSpecBrace(parity *lineQuoteParityTracker, msg string, sep byte, p, end int, hasSpan, hasEncl bool, enclQuote byte, enclBsLen, enclFrameIdx int) bool {
	if tokenSpecObjectPrefixAnchoredRe.MatchString(msg[p:end]) || isRedactedTokenSpecSequence(msg, p, end) {
		return true
	}
	if sep != ':' {
		return false
	}
	if p == end-1 && (msg[p] == '"' || msg[p] == '\'') {
		return true
	}
	if msg[p] == '"' || msg[p] == '\'' {
		qAfter := skipHorizontalWS(msg, p+1, end)
		if qAfter < end && (tokenSpecObjectPrefixAnchoredRe.MatchString(msg[qAfter:end]) || isRedactedTokenSpecSequence(msg, qAfter, end)) {
			return true
		}
	}
	if isSingleRedactedTokenSpecBraceItem(parity, msg, p, end) {
		return true
	}
	if isSafeUnclosedTokenSpecDictPairs(parity, msg, p, end, enclQuote, enclBsLen) {
		return true
	}
	return isPreservedTokenSpecFallback(parity, msg, p, end, hasSpan, hasEncl, enclQuote, enclBsLen, enclFrameIdx)
}

func findBoundedTrailingRedactedTokenSpec(msg string, p, end int) (int, bool) {
	searchEnd := p + 256
	if searchEnd > end {
		searchEnd = end
	}
	for i := p; i < searchEnd; i++ {
		if msg[i] == ' ' || msg[i] == '\t' {
			cand := skipHorizontalWS(msg, i, end)
			if cand < end && isRedactedTokenSpecSequence(msg, cand, end) {
				return i, true
			}
			i = cand - 1
		}
	}
	return 0, false
}

func redactUnquotedContainerOrScalarFields(msg string, re *regexp.Regexp, marker string, skipBearer bool) string {
	var out strings.Builder
	var spanCursor *enclosingSpanCursor
	var parity lineQuoteParityTracker
	pos := 0
	for pos < len(msg) {
		loc := re.FindStringSubmatchIndex(msg[pos:])
		if loc == nil {
			out.WriteString(msg[pos:])
			break
		}
		matchStart := pos + loc[0]
		matchEnd := pos + loc[1]
		if !isJSONEscapeWordBoundary(msg, matchStart) {
			nextPos := matchStart + 1
			if nextPos <= pos {
				nextPos = pos + 1
			}
			out.WriteString(msg[pos:nextPos])
			pos = nextPos
			continue
		}
		if len(loc) < 4 || loc[2] == -1 || loc[3] == -1 {
			out.WriteString(msg[pos:matchStart])
			out.WriteString(marker)
			if matchEnd <= pos {
				pos++
			} else {
				pos = matchEnd
			}
			continue
		}
		keyStart := matchStart
		prefix := msg[pos+loc[2] : pos+loc[3]]
		valStart := pos + loc[3]
		match := msg[matchStart:matchEnd]
		val := strings.TrimSpace(strings.TrimPrefix(match, prefix))
		if (skipBearer && (redactedPlaceholderRegex.MatchString(val) || strings.EqualFold(val, "bearer"))) ||
			(!skipBearer && val == marker) {
			out.WriteString(msg[pos:matchEnd])
			pos = matchEnd
			continue
		}
		if valStart < len(msg) && (msg[valStart] == '[' || msg[valStart] == '{') && redactedPlaceholderPrefixRegex.FindStringIndex(msg[valStart:]) == nil {
			openCh := msg[valStart]
			if spanCursor == nil {
				spanCursor = newEnclosingSpanCursor(collectEnclosingSpans(msg))
			}
			spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan := spanCursor.lookup(keyStart)
			limit, _, _, spanQuote, spanBsLen, hasSpan, enclQuote, enclBsLen, enclFrameIdx, hasEncl := parity.tightenContainerSpan(
				msg, keyStart, valStart+1, spanEnd, spanCloseEnd, spanQuote, spanBsLen, hasSpan,
			)
			if !hasEncl && hasSpan {
				enclQuote = spanQuote
				enclBsLen = spanBsLen
			}
			if valStart < limit {
				cEnd, okC := parity.scanSimpleContainerEndCached(msg, valStart, limit)
				if okC {
					validInner := false
					if openCh == '[' {
						validInner = parity.validateListElemsInRange(msg, valStart+1, cEnd-1, enclQuote, enclBsLen)
					} else {
						validInner = parity.validateDictPairsInRange(msg, valStart+1, cEnd-1, false, false, enclQuote, enclBsLen) ||
							parity.validatePrototextPairsInRange(msg, valStart+1, cEnd-1, enclQuote, enclBsLen)
					}
					if (validInner && parity.validateAfterOutermostContainer(msg, cEnd, enclBsLen, enclQuote, limit)) ||
						!parity.hasAnyQuoteAfter(msg, valStart, limit) {
						out.WriteString(msg[pos:matchStart])
						out.WriteString(prefix + marker)
						pos = cEnd
						continue
					}
				}
				end := min(parity.lineEndAt(msg, valStart), limit)
				if openCh == '{' {
					p := skipHorizontalWS(msg, valStart+1, end)
					for p+1 < end && msg[p] == '{' && msg[p+1] == '}' {
						p = skipHorizontalWS(msg, p+2, end)
					}
					if p >= end {
						// Preserve empty unclosed '{' (or '{ {}') without eating siblings.
						out.WriteString(msg[pos : valStart+1])
						pos = valStart + 1
						continue
					}
					// Preserve token_spec / NSC_TOKEN_SPEC Iter 11 & F3 fallback compatibility cases safely.
					trimmedPrefix := strings.TrimSpace(prefix)
					var sep byte
					if len(trimmedPrefix) > 0 {
						sep = trimmedPrefix[len(trimmedPrefix)-1]
					}
					rawFieldKey := strings.TrimSpace(strings.TrimRight(trimmedPrefix, ":="))
					if tokenSpecKeyOnlyRegex.MatchString(rawFieldKey) {
						if sep == '=' && envVarOnlyKeyNameRegex.MatchString(rawFieldKey) {
							if isPreservedUnclosedEnvBrace(&parity, msg, rawFieldKey, valStart, end, enclQuote, enclBsLen) {
								out.WriteString(msg[pos : valStart+1])
								pos = valStart + 1
								continue
							}
						} else if isPreservedUnclosedTokenSpecBrace(&parity, msg, sep, p, end, hasSpan, hasEncl, enclQuote, enclBsLen, enclFrameIdx) {
							out.WriteString(msg[pos : valStart+1])
							pos = valStart + 1
							continue
						} else if sep == ':' {
							if wsStart, okTail := findBoundedTrailingRedactedTokenSpec(msg, p, end); okTail {
								out.WriteString(msg[pos:matchStart])
								out.WriteString(prefix + marker)
								pos = wsStart
								continue
							}
						}
					}
				}
				out.WriteString(msg[pos:matchStart])
				out.WriteString(prefix + marker)
				pos = end
				continue
			}
		}
		out.WriteString(msg[pos:matchStart])
		out.WriteString(prefix + marker)
		if matchEnd <= pos {
			pos++
		} else {
			pos = matchEnd
		}
	}
	return out.String()
}
