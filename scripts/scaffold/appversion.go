package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var appVersionLine = regexp.MustCompile(`^var appVersion = "([^"]+)"`)

func versionUsage() {
	fmt.Fprintf(os.Stderr, `Usage: go run ./scripts/scaffold version <command>

  version list
  version get <component>
  version set <component> <semver>

Components: %s
`, productName)
}

func readAppVersion(mainGo string) (string, error) {
	path := mainGo
	if !filepath.IsAbs(path) {
		path = filepath.Join(rootDir(), mainGo)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("missing %s: %w", mainGo, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if m := appVersionLine.FindStringSubmatch(line); len(m) == 2 {
			return m[1], nil
		}
	}
	return "", fmt.Errorf("no appVersion in %s", mainGo)
}

func writeAppVersion(mainGo, ver string) error {
	if strings.TrimSpace(ver) == "" {
		return fmt.Errorf("version required")
	}
	path := mainGo
	if !filepath.IsAbs(path) {
		path = filepath.Join(rootDir(), mainGo)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("missing %s: %w", mainGo, err)
	}
	re := regexp.MustCompile(`^(var appVersion = ")[^"]+(".*)$`)
	out, ok := reReplaceLine(string(b), re, ver)
	if !ok {
		return fmt.Errorf("no appVersion in %s", mainGo)
	}
	return os.WriteFile(path, []byte(out), 0o644)
}

func reReplaceLine(s string, re *regexp.Regexp, ver string) (string, bool) {
	lines := strings.Split(s, "\n")
	changed := false
	for i, line := range lines {
		if re.MatchString(line) {
			lines[i] = re.ReplaceAllString(line, `${1}`+ver+`${2}`)
			changed = true
		}
	}
	return strings.Join(lines, "\n"), changed
}

func runVersion(args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		versionUsage()
		return nil
	}
	switch args[0] {
	case "list":
		v, err := readAppVersion(mainGoPath)
		if err != nil {
			return err
		}
		fmt.Printf("%s %s\n", productName, v)
	case "get":
		if len(args) != 2 {
			return fmt.Errorf("usage: version get <component>")
		}
		if args[1] != productName {
			return fmt.Errorf("unknown component: %s", args[1])
		}
		v, err := readAppVersion(mainGoPath)
		if err != nil {
			return err
		}
		fmt.Println(v)
	case "set":
		if len(args) != 3 {
			return fmt.Errorf("usage: version set <component> <version>")
		}
		if args[1] != productName {
			return fmt.Errorf("unknown component: %s", args[1])
		}
		if err := writeAppVersion(mainGoPath, args[2]); err != nil {
			return err
		}
		fmt.Printf("set %s %s\n", args[1], args[2])
	default:
		return fmt.Errorf("unknown command: %s", args[0])
	}
	return nil
}
