package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rkokhan/codex-paperclip/internal/hook"
	"github.com/rkokhan/codex-paperclip/internal/mcpserver"
	"github.com/rkokhan/codex-paperclip/internal/model"
	"github.com/rkokhan/codex-paperclip/internal/storage"
)

var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "paperclip:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usage(stderr)
	}
	store, err := storage.Default()
	if err != nil {
		return err
	}
	switch args[0] {
	case "mcp":
		return mcpserver.New(store, version).Run(context.Background(), &mcp.StdioTransport{})
	case "hook":
		if len(args) != 2 {
			return errors.New("usage: paperclip hook <session-start|post-tool-use>")
		}
		switch args[1] {
		case "session-start":
			return hook.SessionStart(stdout)
		case "post-tool-use":
			return hook.PostToolUse(stdin, stdout, store)
		default:
			return fmt.Errorf("unknown hook %q", args[1])
		}
	case "record":
		return recordCommand(store, args[1:], stdout, stderr)
	case "current":
		return currentCommand(store, args[1:], stdout, stderr)
	case "today":
		return todayCommand(store, args[1:], stdout, stderr)
	case "resolve":
		return resolveCommand(store, args[1:], stdout, stderr)
	case "version":
		_, err := fmt.Fprintf(stdout, "paperclip %s (commit %s, %s, %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return err
	case "help", "-h", "--help":
		return usage(stdout)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage(w io.Writer) error {
	_, err := fmt.Fprintln(w, "usage: paperclip <mcp|hook|record|current|today|resolve|version>")
	return err
}

func recordCommand(store *storage.Store, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var input model.RecordInput
	fs.StringVar(&input.Workspace, "workspace", "", "repository or workspace path")
	fs.StringVar(&input.Category, "category", "", "incident category")
	fs.StringVar(&input.ProblemKey, "problem-key", "", "stable problem key")
	fs.StringVar(&input.Summary, "summary", "", "brief summary")
	fs.StringVar(&input.Expected, "expected", "", "expected behavior")
	fs.StringVar(&input.Actual, "actual", "", "actual behavior")
	fs.StringVar(&input.Workaround, "workaround", "", "optional workaround")
	fs.StringVar(&input.Evidence, "evidence", "", "optional sanitized evidence")
	fs.StringVar(&input.RawSignal, "signal-id", "", "optional raw signal ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	incident, created, err := store.Record(input)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{"created": created, "incident": incident})
}

func currentCommand(store *storage.Store, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("current", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspace := fs.String("workspace", "", "optional exact workspace filter")
	if err := fs.Parse(args); err != nil {
		return err
	}
	items, err := store.Current(*workspace)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{"incidents": items})
}

func todayCommand(store *storage.Store, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("today", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspace := fs.String("workspace", "", "optional exact workspace filter")
	if err := fs.Parse(args); err != nil {
		return err
	}
	result, err := store.Today(*workspace, time.Now(), time.Local)
	if err != nil {
		return err
	}
	return writeJSON(stdout, result)
}

func resolveCommand(store *storage.Store, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	note := fs.String("note", "", "optional resolution note")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: paperclip resolve [--note text] <incident-id>")
	}
	incident, err := store.Resolve(fs.Arg(0), *note)
	if err != nil {
		return err
	}
	return writeJSON(stdout, map[string]any{"incident": incident})
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
