//go:build !windows

package access

func systemRulesDir() string {
	return "/etc/codex/rules"
}
