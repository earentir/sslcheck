package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func apiUsage() {
	fmt.Fprintf(os.Stderr, `Usage: go run ./scripts/scaffold api <name>

  api all            Build bin/%s
  api %s             Build bin/%s

Flags: --version --ldflags
`, binaryName, productName, binaryName)
}

func runAPI(args []string) error {
	if len(args) == 0 || isHelpArg(args[0]) {
		apiUsage()
		return nil
	}
	switch args[0] {
	case "all", productName:
		return apiBuild()
	default:
		return fmt.Errorf("api: unknown target: %s", args[0])
	}
}

func apiBuild() error {
	root := rootDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		return err
	}
	out := filepath.Join(root, "bin", binaryName)
	if err := goBuild(root, out, "."); err != nil {
		return err
	}
	fmt.Printf("api %s: bin/%s\n", productName, binaryName)
	return nil
}
