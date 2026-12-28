package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func testUsage() {
	fmt.Fprintf(os.Stderr, `Usage: go run ./scripts/scaffold test <subcommand>

  test all                 Build (make) + full CI gate
  test check-go            Require Go %s
  test fmt                 go fmt
  test vet                 go vet
  test staticcheck
  test vulncheck
  test gopls               gopls check
  test race                go test -race
`, strings.TrimPrefix(requiredGo, "go"))
}

func runTest(args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		testUsage()
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("test: unexpected extra args: %s", strings.Join(args[1:], " "))
	}
	switch args[0] {
	case "all":
		if err := testCheckGo(); err != nil {
			return err
		}
		fmt.Println("test all: build (make)")
		if err := runAPI([]string{"all"}); err != nil {
			return err
		}
		if err := testFmt(); err != nil {
			return err
		}
		if err := testVet(); err != nil {
			return err
		}
		if err := testStaticcheck(); err != nil {
			return err
		}
		if err := testVulncheck(); err != nil {
			return err
		}
		if err := runGoplsCheck(); err != nil {
			return err
		}
		if err := testRace(); err != nil {
			return err
		}
		fmt.Println("test: all done")
	case "check-go":
		return testCheckGo()
	case "fmt":
		return testFmt()
	case "vet":
		return testVet()
	case "staticcheck":
		return testStaticcheck()
	case "vulncheck":
		return testVulncheck()
	case "gopls":
		return runGoplsCheck()
	case "race":
		return testRace()
	default:
		fmt.Fprintf(os.Stderr, "test: unknown subcommand: %s\n", args[0])
		testUsage()
		os.Exit(2)
	}
	return nil
}

func testCheckGo() error {
	out, err := runOut(rootDir(), "go", "env", "GOVERSION")
	if err != nil {
		return err
	}
	got := strings.TrimSpace(string(out))
	if got != requiredGo {
		return fmt.Errorf("test check-go: requires %s (have %s)", requiredGo, got)
	}
	fmt.Printf("test check-go: %s\n", got)
	return nil
}

func testFmt() error {
	fmt.Printf("test fmt: %s\n", productName)
	return run(rootDir(), "go", "fmt", "./...")
}

func testVet() error {
	fmt.Printf("test vet: %s\n", productName)
	return run(rootDir(), "go", "vet", "./...")
}

func testStaticcheck() error {
	root := rootDir()
	cache := filepath.Join(root, ".cache/staticcheck")
	_ = os.MkdirAll(cache, 0o755)
	fmt.Printf("test staticcheck: %s\n", productName)
	return run(root, "go", "run", "honnef.co/go/tools/cmd/staticcheck@v0.8.2", "./...")
}

func testVulncheck() error {
	fmt.Printf("test vulncheck: %s\n", productName)
	return run(rootDir(), "go", "run", "golang.org/x/vuln/cmd/govulncheck@v1.2.0", "./...")
}

func testRace() error {
	fmt.Printf("test race: %s\n", productName)
	return runRaceTests(rootDir())
}
