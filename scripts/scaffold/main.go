package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	applyBuildConfig(defaultBuildConfig())

	var err error
	switch os.Args[1] {
	case "package":
		rest, bc := parseBuildArgs(os.Args[2:])
		applyBuildConfig(bc)
		err = runPackage(rest)
	case "api":
		rest, bc := parseBuildArgs(os.Args[2:])
		applyBuildConfig(bc)
		err = runAPI(rest)
	case "test":
		err = runTest(os.Args[2:])
	case "version":
		err = runVersion(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: go run ./scripts/scaffold <command> [args] [flags]")
	fmt.Fprintln(os.Stderr, "  api package test version")
	fmt.Fprintln(os.Stderr, "  go run ./scripts/scaffold api all --version 1.2.3")
}
