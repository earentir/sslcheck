package main

import (
	"os"
	"os/exec"
	"runtime"
)

func goBuild(dir, out, pkg string, extraEnv ...string) error {
	args := []string{"build", "-trimpath", "-ldflags", ldflags(), "-o", out, pkg}
	return goBuildArgs(dir, args, extraEnv...)
}

func goBuildArgs(dir string, args []string, extraEnv ...string) error {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	cmd.Env = append(os.Environ(), extraEnv...)
	return cmd.Run()
}

func numJobs() int {
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 4
}

func isHelpArg(s string) bool {
	return s == "help" || s == "-h" || s == "--help"
}

func splitGogetFlags() []string {
	return splitGogetFromConfig()
}
