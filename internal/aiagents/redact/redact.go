// Package redact removes likely secrets from strings and JSON-shaped values
// before they are written to disk or sent over the wire. Redaction MUST
// run before every write, including error logs.
package redact

import (
	"regexp"
	"strings"
)

// Placeholder is what every matched secret is replaced with.
const Placeholder = "[REDACTED]"

// secretName matches a secret-bearing assignment name such as DB_PASSWORD or
// API_TOKEN, as group 1.
const secretName = `(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY))\s*[:=]\s*` //#nosec G101 -- a key-name pattern, not a credential.

// rule pairs a compiled regex with the submatch group whose content should be
// replaced. group == 0 redacts the entire match. skip, when set, leaves a
// match unchanged when it reports true for the text before the group and the
// group's text (RE2 has no lookahead).
type rule struct {
	name  string
	re    *regexp.Regexp
	group int
	skip  func(before, value string) bool
}

// rules is intentionally conservative. Adding too aggressive a rule risks
// turning normal logs into a wall of [REDACTED] and hiding genuine signal.
// Every rule here exists to satisfy the redaction regression tests.
var rules = []rule{
	// PEM-encoded private keys: redact the whole block. The optional
	// ` BLOCK` suffix covers PGP armor (`BEGIN PGP PRIVATE KEY BLOCK`)
	// alongside RSA / OPENSSH / PKCS#8 ("BEGIN PRIVATE KEY") variants.
	{
		name: "private_key_block",
		re:   regexp.MustCompile(`(?s)-----BEGIN[ A-Z]*PRIVATE KEY( BLOCK)?-----.*?-----END[ A-Z]*PRIVATE KEY( BLOCK)?-----`),
	},
	// AWS access key IDs: stable prefix + 16 base32-ish chars.
	{
		name: "aws_access_key_id",
		re:   regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}\b`),
	},
	// GitHub classic tokens (PAT, OAuth, server-to-server, refresh).
	// The header-style rule below covers `github_pat_*` fine-grained
	// tokens, which use a different prefix shape.
	{
		name: "github_token",
		re:   regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}\b`),
	},
	// GitHub fine-grained PAT: `github_pat_<22>_<59>` per GitHub docs.
	// The inner `_` between the two segments is matched by the
	// underscore in the character class.
	{
		name: "github_fine_grained_pat",
		re:   regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	},
	// Slack tokens.
	{
		name: "slack_token",
		re:   regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
	},
	// Anthropic API keys. Listed before the OpenAI rule so the longer
	// `sk-ant-` prefix is matched first.
	{
		name: "provider_anthropic",
		re:   regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}\b`),
	},
	// OpenAI API keys, classic and project-scoped (sk-proj-).
	{
		name: "provider_openai",
		re:   regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b`),
	},
	// Google API keys (Maps, Gemini, etc.).
	{
		name: "provider_google_api_key",
		re:   regexp.MustCompile(`\bAIza[A-Za-z0-9_\-]{30,}\b`),
	},
	// Stripe live/test/restricted keys. Listed before provider_elevenlabs
	// so `sk_live_…` and `sk_test_…` are absorbed here first.
	{
		name: "provider_stripe",
		re:   regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b`),
	},
	// SendGrid keys: SG.<id>.<secret> shape.
	{
		name: "provider_sendgrid",
		re:   regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b`),
	},
	// HuggingFace tokens.
	{
		name: "provider_huggingface",
		re:   regexp.MustCompile(`\bhf_[A-Za-z0-9]{16,}\b`),
	},
	// Replicate API tokens.
	{
		name: "provider_replicate",
		re:   regexp.MustCompile(`\br8_[A-Za-z0-9]{20,}\b`),
	},
	// npm access tokens (npm_<36 alnum>).
	{
		name: "provider_npm_token",
		re:   regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
	},
	// PyPI API tokens.
	{
		name: "provider_pypi_token",
		re:   regexp.MustCompile(`\bpypi-[A-Za-z0-9_\-]{16,}\b`),
	},
	// DigitalOcean PATs and OAuth tokens (dop_v1_, doo_v1_).
	{
		name: "provider_digitalocean",
		re:   regexp.MustCompile(`\bdo[op]_v1_[A-Za-z0-9]{32,}\b`),
	},
	// Perplexity, Groq, Tavily, Exa.
	{
		name: "provider_perplexity",
		re:   regexp.MustCompile(`\bpplx-[A-Za-z0-9]{20,}\b`),
	},
	{
		name: "provider_groq",
		re:   regexp.MustCompile(`\bgsk_[A-Za-z0-9]{20,}\b`),
	},
	{
		name: "provider_tavily",
		re:   regexp.MustCompile(`\btvly-[A-Za-z0-9]{20,}\b`),
	},
	{
		name: "provider_exa",
		re:   regexp.MustCompile(`\bexa_[A-Za-z0-9]{20,}\b`),
	},
	// Lower-volume vendors with distinctive long prefixes. The 16+ char
	// alphanumeric/underscore/dash/equals tail keeps false-positive risk
	// low. Two-letter prefixes (am_, fc-) intentionally omitted — they
	// collide with too many natural identifiers.
	{
		name: "provider_misc",
		re:   regexp.MustCompile(`\b(?:fal_|bb_live_|syt_|mem0_|brv_|hsk-|retaindb_|gAAAA)[A-Za-z0-9_=\-]{16,}\b`),
	},
	// ElevenLabs TTS keys: sk_<token>. Runs after Stripe so live/test
	// variants are caught first; remaining sk_ matches ElevenLabs.
	{
		name: "provider_elevenlabs",
		re:   regexp.MustCompile(`\bsk_[A-Za-z0-9_]{20,}\b`),
	},
	// Authorization: Bearer <token>, Basic <credentials> or token <token>. The
	// value stays on the scheme word's line, so a bare `Bearer` at the end of a
	// line does not mask the next header.
	{
		name:  "bearer_token",
		re:    regexp.MustCompile(`(?i)(authorization\s*[:=]\s*"?\s*(?:bearer|basic|token)[ \t]+)([A-Za-z0-9._\-+/=]+)`),
		group: 2,
	},
	// Authorization with any other scheme word (ApiKey, Splunk) or a raw key,
	// on one line. The 16-character minimum keeps `Authorization: Bearer
	// $TOKEN`, where the only candidate value is the word Bearer. A value
	// with no digit is code or prose (`req.headers.authorization`,
	// `getAuthorizationHeader()`), not a key, and stays.
	{
		name:  "authorization_value",
		re:    regexp.MustCompile(`(?i)(authorization[ \t]*[:=][ \t]*"?[ \t]*(?:[A-Za-z][A-Za-z0-9-]*[ \t]+)?)([A-Za-z0-9._\-+/=]{16,})`),
		group: 2,
		skip:  func(_, v string) bool { return !strings.ContainsAny(v, "0123456789") },
	},
	// Standalone "Bearer <token>" outside of an Authorization header.
	{
		name:  "bearer_inline",
		re:    regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{16,})`),
		group: 2,
	},
	// npm auth tokens in .npmrc style.
	{
		name:  "npm_auth_token",
		re:    regexp.MustCompile(`(?i)(_authToken\s*=\s*)([^\s"]+)`),
		group: 2,
	},
	{
		name:  "npm_auth",
		re:    regexp.MustCompile(`(?i)(\b_auth\s*=\s*)([^\s"]+)`),
		group: 2,
	},
	// AWS secret access key style assignments.
	{
		name:  "aws_secret_access_key",
		re:    regexp.MustCompile(`(?i)(aws_secret_access_key\s*[:=]\s*"?)([A-Za-z0-9/+=]{30,})`),
		group: 2,
	},
	// JWT tokens: header.payload[.signature], always start with "eyJ"
	// (base64 for `{`). The signature segment is optional so unsigned
	// JWTs are still caught.
	{
		name: "jwt",
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]{8,})?\b`),
	},
	// Telegram bot tokens: <8-10 digit bot ID>:<35 base64-ish chars>.
	// Whole-match redaction so the bot ID does not leak.
	{
		name: "telegram_bot_token",
		re:   regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_\-]{35}\b`),
	},
	// Quoted KEY="value" and KEY='value' assignments: the whole quoted value
	// is masked, spaces included, and the quotes are kept. The shell escape
	// '\'' stays inside a single-quoted value. An unterminated quote masks to
	// the end of the text. An empty value is left alone.
	{
		name:  "secret_assignment_double_quoted",
		re:    regexp.MustCompile(secretName + `"((?:[^"\\]|\\.)+)"?`),
		group: 2,
	},
	{
		name:  "secret_assignment_single_quoted",
		re:    regexp.MustCompile(secretName + `'((?:[^']|'\\'')+)'?`),
		group: 2,
	},
	// Generic KEY=value assignments for common secret-bearing names. A
	// backslash-escaped character continues the value (`TOKEN=a\ b`), except
	// an escaped quote, which ends a value written inside a quoted string
	// (`"{\"env\":\"TOKEN=abc\",...}"`).
	{
		name:  "secret_assignment",
		re:    regexp.MustCompile(secretName + `(["']?)((?:\\[^"']|[^\s"'#\\])+)`),
		group: 3,
	},
	// JSON-shaped key/value pairs, e.g. "api_key": "abc", "SecretAccessKey": "x"
	// or "client-secret": "x". The secret word must end the name, so
	// "max_tokens" and "tokenizer" stay. A backslash before each quote matches
	// JSON written inside a double-quoted shell string.
	{
		name:  "secret_json_field",
		re:    regexp.MustCompile(`(?i)(\\?"[a-z0-9_-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization)\\?"\s*:\s*\\?")((?:\\[^"]|[^"\\])+)`),
		group: 2,
	},
	// Chat webhook URLs carry their secret in the path. Everything after the
	// fixed prefix is masked up to whitespace, a query, a fragment or a quote;
	// the scheme and host stay.
	{
		name:  "slack_webhook",
		re:    regexp.MustCompile(`(?i)(https://hooks\.slack\.com/(?:services|workflows|triggers)/)([^\s?#"']+)`),
		group: 2,
	},
	{
		name:  "discord_webhook",
		re:    regexp.MustCompile(`(?i)(https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/)([^\s?#"']+)`),
		group: 2,
	},
	{
		name:  "teams_webhook",
		re:    regexp.MustCompile(`(?i)(https://(?:[a-z0-9-]+\.)?(?:webhook|outlook)\.office\.com/)([^\s?#"']+)`),
		group: 2,
	},
	// A Telegram bot URL carries the bot token as /bot<token>/; the method
	// after it stays.
	{
		name:  "telegram_bot_token",
		re:    regexp.MustCompile(`(?i)(https://api\.telegram\.org/(?:file/)?bot)([^\s/?#"']+)`),
		group: 2,
	},
	// URL userinfo: https://user:pass@host/... — redact the userinfo
	// segment (everything between scheme:// and @). Matches any scheme.
	{
		name:  "url_userinfo",
		re:    regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/@]+)@`),
		group: 2,
	},
	// URL query-string credentials. Param name is matched with an
	// optional `<prefix>_` so suffix variants (access_token,
	// refresh_token, id_token, client_secret, jwt_signature, ...) are
	// covered. OAuth `code` and `state` are short-lived but
	// credential-grade during their window. A bare `key` is an API key
	// (`?key=`, `&access_key=`); `?monkey=` does not match, since a prefix
	// must end in `_`.
	{
		name:  "url_query_secret",
		re:    regexp.MustCompile(`(?i)([?&](?:[a-z0-9_-]*_)?(?:token|secret|signature|password|passwd|api[_-]?key|apikey|auth|sig|code|state|key)=)([^&\s#]+)`),
		group: 2,
	},
	// Long-form CLI flags carrying a secret value, e.g.
	//   `mysql --password mysecret`
	//   `kubectl --token=xyz`
	//   `mysql --password 'a quoted pass phrase'` (the whole quoted value)
	//   `mysql --password "a \" b"`, `--token 'a'\''b c'` and
	//   `sh -c "db --password \"a b\""` (shell escapes)
	// Ported from agent-api's redactSensitiveValues. Short flags (-p,
	// -u, -k, ...) are intentionally NOT included: agent-api parses
	// argv where exact-match works, but our input is free-form text
	// where short flags collide with too many natural identifiers.
	{
		name:  "cli_secret_flag",
		re:    regexp.MustCompile(`(?i)(--(?:password|passwd|pass|pwd|secret|key|token|api[-_]?key|auth|access[-_]?key|private[-_]?key|client[-_]?secret|credential)\b[ =\t]+)((?:"(?:[^"\\]|\\.)*"|'[^']*'|\\"[^"]*"|\\.|\S)+)`),
		group: 2,
	},
	// User credentials passed as `-u user:pass`, `-uuser:pass`, `--user=user:pass`,
	// `--proxy-user user:pass` or after a curl short-flag cluster
	// (`-su user:pass`, `-fsSLu user:pass`). A bare `-U` is left alone: other
	// tools use it for a user agent, a package file or a UUID. A quoted segment continues
	// the value only at its start or right after the colon (`'a:b c'`,
	// `a:"b c"`), so a quote that closes an enclosing `sh -c '...'` ends it;
	// a single-quoted segment keeps the shell's escaped apostrophe
	// (`'it'\''s'`), and a backslash-escaped character continues the value
	// (`-u admin:hello\ world`).
	// notUserCredential leaves values that are not user:password, so
	// `git push -u origin`, `sort -u -t: x`, `date -u +%H:%M`,
	// `tool -u https://x`, `python -u C:\x.py` and
	// `docker run -u "$(id -u):$(id -g)"` stay;
	// `docker run -u 1000:1000` is masked too.
	{
		name:  "cli_user_flag",
		re:    regexp.MustCompile(`(^|[\s;|&(])(-u(?:[ \t]+|=)?|--(?:proxy-)?user(?:[ \t]+|=)|-[sSkLfvi]+u[ \t]+)((?:"[^"]*"|'(?:[^']|'\\'')*'|(?:\\.|[^\s"'\\:])*)(?::(?:"[^"]*"|'(?:[^']|'\\'')*')?(?:\\.|[^\s"'\\])*)?)`),
		group: 3,
		skip:  notUserCredential,
	},
	// Discord user/role mentions: `<@id>` or `<@!id>`. Snowflake IDs
	// resolve to specific Discord accounts and are PII-grade.
	{
		name: "discord_mention",
		re:   regexp.MustCompile(`<@!?\d{17,20}>`),
	},
	// E.164 phone numbers: `+<country><number>`, 7-15 digits. Go's RE2
	// has no lookbehind, so the leading boundary is captured as group 1
	// (preserved by applyRule) while group 2 (the phone) is redacted.
	// The trailing `\b` anchors the end since the final char is a digit.
	{
		name:  "phone_e164",
		re:    regexp.MustCompile(`(^|[^A-Za-z0-9])(\+[1-9]\d{6,14})\b`),
		group: 2,
	},
}

// Sensitive path patterns. Callers consult these to decide whether a
// payload references credential material.
var sensitivePathREs = []*regexp.Regexp{
	regexp.MustCompile(`(^|/)\.env(\.|$)`),
	regexp.MustCompile(`(^|/)\.env$`),
	regexp.MustCompile(`(^|/)secrets/`),
	regexp.MustCompile(`\.pem$`),
	regexp.MustCompile(`\.key$`),
	regexp.MustCompile(`\.p12$`),
	regexp.MustCompile(`\.pfx$`),
	regexp.MustCompile(`\.cer$`),
	regexp.MustCompile(`\.crt$`),
	regexp.MustCompile(`\.jks$`),
	regexp.MustCompile(`\.kdbx$`),
	regexp.MustCompile(`(^|/)\.ssh/`),
	regexp.MustCompile(`(^|/)\.aws/`),
	regexp.MustCompile(`(^|/)\.npmrc$`),
	regexp.MustCompile(`(^|/)\.pypirc$`),
}

// String redacts secrets in s.
func String(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, r := range rules {
		out = applyRule(out, r)
	}
	out = urlQueryEntropyPass(out)
	out = entropyPass(out)
	return out
}

func applyRule(s string, r rule) string {
	if !r.re.MatchString(s) {
		return s
	}
	if r.group == 0 {
		return r.re.ReplaceAllString(s, Placeholder)
	}
	return r.re.ReplaceAllStringFunc(s, func(match string) string {
		idx := r.re.FindStringSubmatchIndex(match)
		if idx == nil || len(idx) < 2*(r.group+1) {
			return Placeholder
		}
		start := idx[2*r.group] - idx[0]
		end := idx[2*r.group+1] - idx[0]
		if start < 0 || end < 0 || start > end || end > len(match) {
			return Placeholder
		}
		if r.skip != nil && r.skip(match[:start], match[start:end]) {
			return match
		}
		return match[:start] + Placeholder + match[end:]
	})
}

var (
	schemePrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	drivePrefix  = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	attachedUser = regexp.MustCompile(`^[A-Za-z0-9._@%+$-]+:.`)
	variablePair = regexp.MustCompile(`^\$(?:\w+|\{\w+\}):\$(?:\w+|\{\w+\})["']?$`)
)

// notUserCredential reports a user flag value that is not user:password: no
// colon, another flag, a date format (+%H:%M), a URL, a Windows path, a
// command substitution ($(id -u):$(id -g)) or two variables ($UID:$GID). A
// value written straight after -u must also be a plain user name, a colon and
// a password, so -url=https://x, -ut: and the -u in $(id -u):$(id -g) stay.
func notUserCredential(before, v string) bool {
	v = strings.TrimLeft(v, `"'`)
	if strings.HasSuffix(before, "-u") && !attachedUser.MatchString(v) {
		return true
	}
	return !strings.Contains(v, ":") || strings.HasPrefix(v, "-") || strings.HasPrefix(v, "+") ||
		strings.HasPrefix(v, "$(") || strings.HasPrefix(v, "`") || variablePair.MatchString(v) ||
		schemePrefix.MatchString(v) || drivePrefix.MatchString(v)
}

// Bytes is a convenience wrapper around String for []byte data.
func Bytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(String(string(b)))
}

// Value walks an arbitrary JSON-decoded value (map[string]any, []any, string,
// numbers, etc.) and redacts any string leaves. Map keys whose lowercased
// names look secret-bearing are redacted entirely.
func Value(v any) any {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		return String(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isSecretKey(k) {
				if _, ok := val.(string); ok {
					out[k] = Placeholder
					continue
				}
				out[k] = Placeholder
				continue
			}
			out[k] = Value(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = Value(val)
		}
		return out
	default:
		return v
	}
}

func isSecretKey(k string) bool {
	lk := strings.ToLower(k)
	switch lk {
	case "password", "passwd", "secret", "token", "api_key", "apikey",
		"access_key", "accesskey", "private_key", "privatekey",
		"authorization", "_authtoken", "_auth", "api-key",
		"client_secret", "access_token", "refresh_token", "id_token",
		"bearer", "credential", "credentials", "jwt":
		return true
	}
	return strings.Contains(lk, "password") ||
		strings.Contains(lk, "secret") ||
		strings.Contains(lk, "token") ||
		strings.Contains(lk, "api_key") ||
		strings.Contains(lk, "apikey") ||
		strings.Contains(lk, "private_key") ||
		strings.Contains(lk, "authorization") ||
		strings.Contains(lk, "credential")
}

// IsSensitivePath reports whether p matches any of the credential-bearing
// path patterns.
func IsSensitivePath(p string) bool {
	if p == "" {
		return false
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	for _, re := range sensitivePathREs {
		if re.MatchString(norm) {
			return true
		}
	}
	return false
}
