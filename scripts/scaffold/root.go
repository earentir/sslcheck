package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var repoRoot string

func initRoot() error {
	if repoRoot != "" {
		return nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			repoRoot = dir
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return fmt.Errorf("repo root not found (need go.mod)")
		}
		dir = parent
	}
}

func rootDir() string {
	if err := initRoot(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return repoRoot
}

func ldflags() string {
	return ldflagsFromConfig()
}

func runOut(dir string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	return cmd.Output()
}

func run(dir string, name string, args ...string) error {
	return runWithEnv(dir, nil, name, args...)
}

func runWithEnv(dir string, extraEnv []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.Run()
}

func moduleVersion(mainGo string) string {
	path := mainGo
	if !filepath.IsAbs(path) {
		path = filepath.Join(rootDir(), mainGo)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "0.0.0"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, `var appVersion = "`) {
			start := strings.Index(line, `"`) + 1
			end := strings.LastIndex(line, `"`)
			if start > 0 && end > start {
				return line[start:end]
			}
		}
	}
	return "0.0.0"
}
