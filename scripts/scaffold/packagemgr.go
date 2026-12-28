package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func packageUsage() {
	flags := splitGogetFromConfig()
	names := make([]string, 0, len(packageModules))
	for _, m := range packageModules {
		names = append(names, m.name)
	}
	fmt.Fprintf(os.Stderr, `Usage: go run ./scripts/scaffold package <subcommand> [module]

  package all              Tidy + go get -u + work sync (all modules)
  package tidy [module]    go mod tidy (all modules, or one)
  package update [module]  go get %s + tidy (all, or one)
  package sync             go work sync

Modules: %s

Flags: --goget-flags (default: -u)
`, strings.Join(flags, " "), strings.Join(names, " "))
}

func packageModuleDir(name string) (string, bool) {
	for _, m := range packageModules {
		if m.name == name {
			return m.dir, true
		}
	}
	return "", false
}

func runPackage(args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		packageUsage()
		return nil
	}
	sub := args[0]
	rest := args[1:]

	var mod string
	if len(rest) > 0 {
		if _, ok := packageModuleDir(rest[0]); ok {
			mod = rest[0]
			rest = rest[1:]
		}
	}
	if len(rest) > 0 {
		return fmt.Errorf("package: unexpected extra args: %s", strings.Join(rest, " "))
	}

	requirePackageRoot()

	switch sub {
	case "all":
		if err := packageTidy(mod); err != nil {
			return err
		}
		if err := packageUpdate(mod); err != nil {
			return err
		}
		if err := packageSync(); err != nil {
			return err
		}
		fmt.Println("package: all done")
	case "tidy":
		return packageTidy(mod)
	case "update":
		return packageUpdate(mod)
	case "sync":
		return packageSync()
	default:
		fmt.Fprintf(os.Stderr, "package: unknown subcommand: %s\n", sub)
		packageUsage()
		os.Exit(2)
	}
	return nil
}

func requirePackageRoot() {
	root := rootDir()
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		fmt.Fprintln(os.Stderr, "package: run from repo root (need go.mod)")
		os.Exit(1)
	}
}

func packageTidy(mod string) error {
	if mod != "" {
		dir, ok := packageModuleDir(mod)
		if !ok {
			fmt.Fprintf(os.Stderr, "package: unknown module: %s\n", mod)
			os.Exit(2)
		}
		return packageRunTidy(dir, mod)
	}
	for _, m := range packageModules {
		if err := packageRunTidy(m.dir, m.name); err != nil {
			return err
		}
	}
	return nil
}

func packageUpdate(mod string) error {
	if mod != "" {
		dir, ok := packageModuleDir(mod)
		if !ok {
			fmt.Fprintf(os.Stderr, "package: unknown module: %s\n", mod)
			os.Exit(2)
		}
		return packageRunUpdate(dir, mod)
	}
	for _, m := range packageModules {
		if err := packageRunUpdate(m.dir, m.name); err != nil {
			return err
		}
	}
	return nil
}

func packageRunTidy(dir, label string) error {
	root := rootDir()
	fmt.Printf("==> %s: go mod tidy (GOWORK=off)\n", label)
	workDir := root
	if dir != "." {
		workDir = filepath.Join(root, dir)
	}
	return runWithEnv(workDir, []string{"GOWORK=off"}, "go", "mod", "tidy")
}

func packageRunUpdate(dir, label string) error {
	root := rootDir()
	flags := splitGogetFlags()
	fmt.Printf("==> %s: go get %s ./...\n", label, strings.Join(flags, " "))
	workDir := root
	if dir != "." {
		workDir = filepath.Join(root, dir)
	}
	args := append([]string{"get"}, flags...)
	args = append(args, "./...")
	if err := runWithEnv(workDir, []string{"GOWORK=off"}, "go", args...); err != nil {
		return err
	}
	return runWithEnv(workDir, []string{"GOWORK=off"}, "go", "mod", "tidy")
}

func packageSync() error {
	root := rootDir()
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		fmt.Println("==> go work sync skipped (no go.work)")
		return nil
	}
	fmt.Println("==> go work sync")
	return run(root, "go", "work", "sync")
}
