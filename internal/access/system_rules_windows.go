package access

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

func systemRulesDir() string {
	// Match Codex's known-folder lookup; ProgramData environment variables
	// must not redirect inspection away from machine policy.
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "OpenAI", "Codex", "rules")
}
