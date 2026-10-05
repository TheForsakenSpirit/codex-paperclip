// Package access persists user-approved grants in dedicated Codex rule files.
// Saving or removing a rule never changes an active conversation's permissions.
package access

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const header = "# Managed by Paperclip. Exact host and transport grants for future Codex sessions.\n"
const filename = "paperclip-network.rules"

type Grant struct {
	Host            string `json:"host"`
	Protocol        string `json:"protocol"`
	Scope           string `json:"scope"`
	Workspace       string `json:"workspace,omitempty"`
	File            string `json:"file"`
	EffectiveAccess string `json:"effective_access"`
}

type Service struct {
	Home string
	// Check validates generated rules with the installed Codex parser.
	Check func(context.Context, []byte) error
	// Tests substitute a temporary system layer without touching machine policy.
	systemRulesDir func() string
}

func Default() (*Service, error) {
	home := os.Getenv("CODEX_HOME")
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		home = filepath.Join(userHome, ".codex")
	}
	if !filepath.IsAbs(home) {
		return nil, errors.New("CODEX_HOME must be absolute")
	}
	return &Service{Home: filepath.Clean(home), Check: CheckRules}, nil
}

func Normalize(host, protocol string) (string, string, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if len(host) == 0 || len(host) > 253 || net.ParseIP(host) != nil {
		return "", "", errors.New("host must be an exact DNS hostname, not a URL, IP address, or wildcard")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", "", errors.New("invalid hostname label")
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", "", errors.New("use an exact ASCII or punycode hostname")
			}
		}
	}
	switch protocol {
	case "http", "https", "socks5_tcp", "socks5_udp":
	default:
		return "", "", errors.New("protocol must be http, https, socks5_tcp, or socks5_udp")
	}
	return host, protocol, nil
}

// Repository resolves a worktree root without conflating sibling worktrees.
func Repository(ctx context.Context, workspace string) (string, error) {
	if !filepath.IsAbs(workspace) {
		return "", errors.New("workspace must be an absolute repository path")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "git", "-C", workspace, "rev-parse", "--show-toplevel")
	out, err := command.Output()
	if err != nil {
		return "", errors.New("workspace must belong to a Git worktree")
	}
	root, err := filepath.EvalSymlinks(strings.TrimSpace(string(out)))
	if err != nil {
		return "", err
	}
	actual, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, actual)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("workspace is outside repository root")
	}
	return root, nil
}

func (s *Service) Target(host, protocol, scope, root string) (Grant, error) {
	host, protocol, err := Normalize(host, protocol)
	if err != nil {
		return Grant{}, err
	}
	base := s.Home
	g := Grant{Host: host, Protocol: protocol, Scope: scope, EffectiveAccess: "host"}
	switch scope {
	case "global":
	case "repository":
		if !filepath.IsAbs(root) {
			return Grant{}, errors.New("repository root must be absolute")
		}
		base = filepath.Join(root, ".codex")
		g.Workspace = root
	default:
		return Grant{}, errors.New("scope must be global or repository")
	}
	if !filepath.IsAbs(base) {
		return Grant{}, errors.New("Codex home must be absolute")
	}
	g.File = filepath.Join(base, "rules", filename)
	return g, nil
}

// safePath refuses symbolic links in the destination and its ancestors. The
// canonical system temp prefix on macOS is allowed through EvalSymlinks at the
// caller's chosen repository root, not through symlinks inside .codex.
func safePath(path string) error {
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing symlink in rules destination")
		}
		if err == nil && p == path && !info.Mode().IsRegular() {
			return errors.New("rules destination must be a regular file")
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return nil
}

var ruleRE = regexp.MustCompile(`^network_rule\(host=("[^"\\]*"), protocol=("[^"\\]*"), decision="allow"\)$`)

func read(g Grant) ([]Grant, error) {
	if err := safePath(g.File); err != nil {
		return nil, err
	}
	f, err := os.Open(g.File)
	return readOpened(g, f, err)
}

func readOpened(g Grant, f *os.File, err error) ([]Grant, error) {
	if os.IsNotExist(err) {
		return []Grant{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > 1<<20 {
		return nil, errors.New("Paperclip rules file exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("Paperclip rules file exceeds size limit")
	}
	if !strings.HasPrefix(string(data), header) {
		return nil, errors.New("Paperclip rules file was modified; refusing to overwrite it")
	}
	grants := []Grant{}
	for _, line := range strings.Split(strings.TrimPrefix(string(data), header), "\n") {
		if line == "" {
			continue
		}
		match := ruleRE.FindStringSubmatch(line)
		if match == nil {
			return nil, errors.New("unrecognized content in Paperclip rules file")
		}
		var host, protocol string
		if json.Unmarshal([]byte(match[1]), &host) != nil || json.Unmarshal([]byte(match[2]), &protocol) != nil {
			return nil, errors.New("invalid Paperclip rule")
		}
		h, p, err := Normalize(host, protocol)
		if err != nil || h != host || p != protocol {
			return nil, errors.New("invalid Paperclip rule")
		}
		item := g
		item.Host = host
		item.Protocol = protocol
		grants = append(grants, item)
	}
	return grants, nil
}

func encode(grants []Grant) []byte {
	sort.Slice(grants, func(i, j int) bool {
		return grants[i].Host+"\x00"+grants[i].Protocol < grants[j].Host+"\x00"+grants[j].Protocol
	})
	var b strings.Builder
	b.WriteString(header)
	for _, g := range grants {
		host, _ := json.Marshal(g.Host)
		protocol, _ := json.Marshal(g.Protocol)
		fmt.Fprintf(&b, "network_rule(host=%s, protocol=%s, decision=\"allow\")\n", host, protocol)
	}
	return []byte(b.String())
}

func (s *Service) List(root string) ([]Grant, error) {
	grants := []Grant{}
	scopes := []string{"global"}
	if root != "" {
		scopes = append(scopes, "repository")
	}
	for _, scope := range scopes {
		g, err := s.Target("example.com", "https", scope, root)
		if err != nil {
			return nil, err
		}
		items, err := read(g)
		if err != nil {
			return nil, err
		}
		grants = append(grants, items...)
	}
	return grants, nil
}

// Change is called only after the MCP client confirms the specific scope and
// operation. It serializes writers across processes and preserves other grants.
func (s *Service) Change(ctx context.Context, g Grant, remove bool) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	expected, err := s.Target(g.Host, g.Protocol, g.Scope, g.Workspace)
	if err != nil || expected != g {
		return false, errors.New("invalid grant destination")
	}
	if s.Check == nil {
		return false, errors.New("Codex rule compatibility check is required")
	}
	if err := safePath(g.File); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !remove {
		if err := s.checkOtherRules(g); err != nil {
			return false, err
		}
	}
	// Validate before creating any destination directories.
	if err := s.Check(ctx, encode([]Grant{g})); err != nil {
		return false, err
	}
	base, relative := filepath.Dir(s.Home), filepath.Join(filepath.Base(s.Home), "rules")
	if g.Scope == "repository" {
		base, relative = g.Workspace, filepath.Join(".codex", "rules")
	}
	anchor, err := os.OpenRoot(base)
	if err != nil {
		return false, err
	}
	defer anchor.Close()
	if err := anchor.MkdirAll(relative, 0o700); err != nil {
		return false, err
	}
	dir, err := anchor.OpenRoot(relative)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	lockPath := g.File + ".lock"
	if err := safePath(lockPath); err != nil {
		return false, err
	}
	lock, err := dir.OpenFile(filename+".lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if os.IsExist(err) {
		lock, err = dir.OpenFile(filename+".lock", os.O_RDWR, 0o600)
	}
	if err != nil {
		return false, err
	}
	defer lock.Close()
	if err := lockFile(ctx, lock); err != nil {
		return false, err
	}
	defer unlockFile(lock)
	rulesFile, readErr := dir.Open(filename)
	items, err := readOpened(g, rulesFile, readErr)
	if err != nil {
		return false, err
	}
	index := -1
	for i, item := range items {
		if item.Host == g.Host && item.Protocol == g.Protocol {
			index = i
			break
		}
	}
	if remove {
		if index < 0 {
			return false, nil
		}
		items = append(items[:index], items[index+1:]...)
	} else {
		if index >= 0 {
			return false, nil
		}
		items = append(items, g)
	}
	data := encode(items)
	if len(data) > 1<<20 {
		return false, errors.New("Paperclip rules file exceeds size limit")
	}
	if err := s.Check(ctx, data); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, err
	}
	tempName := fmt.Sprintf(".paperclip-network-%x", nonce)
	f, err := dir.OpenFile(tempName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	defer dir.Remove(tempName)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	if err := safePath(g.File); err != nil {
		return false, err
	}
	if !remove {
		if err := s.checkOtherRules(g); err != nil {
			return false, err
		}
	}
	if err := dir.Rename(tempName, filename); err != nil {
		return false, err
	}
	return true, nil
}

// Codex's saved network rules are ordered, so a later allow can replace a
// saved deny for the same host. Do not let Paperclip override those denials.
// Native-generated literal rules are understood; computed rules require manual
// review instead of trying to execute untrusted Starlark inside Paperclip.
var externalRuleRE = regexp.MustCompile(`network_rule\(\s*host\s*=\s*("(?:[^"\\]|\\.)*")\s*,\s*protocol\s*=\s*("(?:[^"\\]|\\.)*")\s*,\s*decision\s*=\s*("(?:[^"\\]|\\.)*")(?:\s*,\s*justification\s*=\s*"(?:[^"\\]|\\.)*")?\s*\)`)

// normalizeExistingRuleHost mirrors Codex 0.160.0's
// execpolicy::rule::normalize_network_rule_host. Existing rules may include
// numeric ports, bracketed IPv6, or several trailing dots even though new
// Paperclip grants accept only exact DNS hostnames.
func normalizeExistingRuleHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	invalid := errors.New("cannot safely inspect existing network rule host")
	if host == "" || strings.Contains(host, "://") || strings.ContainsAny(host, "/?#") {
		return "", invalid
	}
	numericPort := func(port string) bool {
		if port == "" {
			return false
		}
		for _, c := range port {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(host, "[") {
		inside, rest, ok := strings.Cut(host[1:], "]")
		if !ok || (rest != "" && (!strings.HasPrefix(rest, ":") || !numericPort(rest[1:]))) {
			return "", invalid
		}
		host = inside
	} else if strings.Count(host, ":") == 1 {
		candidate, port, _ := strings.Cut(host, ":")
		if candidate != "" && numericPort(port) {
			host = candidate
		}
	}
	host = strings.TrimSpace(strings.TrimRight(host, "."))
	if host == "" || strings.Contains(host, "*") || strings.ContainsFunc(host, unicode.IsSpace) {
		return "", invalid
	}
	// Codex uses ASCII lowercasing, not Unicode case folding.
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}, host), nil
}

func (s *Service) checkOtherRules(g Grant) error {
	systemDir := systemRulesDir()
	if s.systemRulesDir != nil {
		systemDir = s.systemRulesDir()
	}
	dirs := []string{systemDir, filepath.Join(s.Home, "rules")}
	if g.Scope == "repository" {
		dirs = append(dirs, filepath.Dir(g.File))
	}
	for _, dir := range dirs {
		// The fixed system directory may have a platform alias such as macOS
		// /etc -> /private/etc. Resolve that alias before checking rule files.
		if dir == systemDir {
			resolved, err := filepath.EvalSymlinks(dir)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			dir = resolved
		}
		entries, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".rules") {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if path == g.File {
				continue
			}
			if filepath.Base(path) == filename {
				if _, err := read(Grant{File: path}); err != nil {
					return err
				}
				continue
			}
			if err := safePath(path); err != nil {
				return err
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			data, readErr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
			f.Close()
			if readErr != nil {
				return readErr
			}
			if len(data) > 1<<20 {
				return errors.New("existing rules file exceeds inspection limit")
			}
			// Comments carry no network rule semantics.
			var lines []string
			for _, line := range strings.Split(string(data), "\n") {
				if !strings.HasPrefix(strings.TrimSpace(line), "#") {
					lines = append(lines, line)
				}
			}
			content := strings.Join(lines, "\n")
			for _, match := range externalRuleRE.FindAllStringSubmatch(content, -1) {
				var host, decision string
				if json.Unmarshal([]byte(match[1]), &host) != nil || json.Unmarshal([]byte(match[3]), &decision) != nil {
					return errors.New("cannot inspect existing network rule")
				}
				host, err = normalizeExistingRuleHost(host)
				if err != nil {
					return err
				}
				if host == g.Host && (decision == "deny" || decision == "forbidden") {
					return errors.New("an existing Codex rule denies this host; Paperclip will not override it")
				}
			}
			if strings.Contains(externalRuleRE.ReplaceAllString(content, ""), "network_rule") {
				return errors.New("existing computed network rules require manual review; no grant was saved")
			}
		}
	}
	return nil
}

func CheckRules(ctx context.Context, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	f, err := os.CreateTemp("", "paperclip-rule-check-*.rules")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// execpolicy check parses rules; it does not execute the supplied command.
	cmd := exec.CommandContext(ctx, "codex", "execpolicy", "check", "--rules", f.Name(), "true")
	if err := cmd.Run(); err != nil {
		return errors.New("installed Codex cannot validate network rules; no grant was saved")
	}
	return nil
}
