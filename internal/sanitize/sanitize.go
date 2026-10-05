package sanitize

import (
	"regexp"
	"strings"
	"unicode"
)

const MaxSnippet = 1200

var (
	ansiRE       = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))`)
	jsonSecretRE = regexp.MustCompile(`(?i)"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|cookie)"\s*:\s*"(?:\\.|[^"\\])*"`)
	assignmentRE = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|cookie)\b\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)`)
	bearerRE     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	urlCredRE    = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@`)
	awsKeyRE     = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)
	longSecretRE = regexp.MustCompile(`\b[A-Za-z0-9_\-]{40,}\b`)
)

func Text(value string) string {
	value = ansiRE.ReplaceAllString(value, "")
	value = urlCredRE.ReplaceAllString(value, `${1}[REDACTED]@`)
	value = bearerRE.ReplaceAllString(value, `${1} [REDACTED]`)
	value = jsonSecretRE.ReplaceAllString(value, `"${1}":"[REDACTED]"`)
	value = assignmentRE.ReplaceAllStringFunc(value, func(match string) string {
		idx := strings.IndexAny(match, ":=")
		if idx < 0 {
			return "[REDACTED]"
		}
		return strings.TrimSpace(match[:idx]) + match[idx:idx+1] + "[REDACTED]"
	})
	value = awsKeyRE.ReplaceAllString(value, "[REDACTED]")
	value = longSecretRE.ReplaceAllString(value, "[REDACTED]")
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, value)
	value = strings.TrimSpace(value)
	if len(value) > MaxSnippet {
		value = value[:MaxSnippet] + "…"
	}
	return value
}

func Field(value string, max int) string {
	value = Text(value)
	if max > 0 && len(value) > max {
		return value[:max] + "…"
	}
	return value
}
