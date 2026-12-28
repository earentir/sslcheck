package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type testEvent struct {
	Action  string   `json:"Action"`
	Package string   `json:"Package"`
	Test    string   `json:"Test"`
	Elapsed *float64 `json:"Elapsed"`
	Output  string   `json:"Output"`
}

func runRaceTests(cwd string) error {
	args := []string{"test", "./...", "-race", "-count=1", "-json"}
	fmt.Printf("go test -race: %s (%s)\n", cwd, strings.Join(args, " "))

	cmd := exec.Command("go", args...)
	cmd.Dir = cwd
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	pkgFail := false
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		var ev testEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			fmt.Println(line)
			continue
		}
		short := ev.Package
		if i := strings.LastIndex(short, "/"); i >= 0 {
			short = short[i+1:]
		}

		switch ev.Action {
		case "start":
			fmt.Printf("go test: start %s\n", ev.Package)
		case "run":
			if ev.Test != "" {
				fmt.Printf("go test:   %s %s\n", short, ev.Test)
			}
		case "pass", "skip":
			if ev.Test == "" {
				el := ""
				if ev.Elapsed != nil {
					el = fmt.Sprintf(" %.1fs", *ev.Elapsed)
				}
				fmt.Printf("go test: %s %s%s\n", ev.Action, ev.Package, el)
			}
		case "fail":
			if ev.Test == "" {
				el := ""
				if ev.Elapsed != nil {
					el = fmt.Sprintf(" %.1fs", *ev.Elapsed)
				}
				fmt.Printf("go test: fail %s%s\n", ev.Package, el)
				pkgFail = true
			} else {
				fmt.Printf("go test: FAIL %s %s\n", short, ev.Test)
				pkgFail = true
			}
		case "output":
			out := ev.Output
			if strings.HasPrefix(out, "--- FAIL") ||
				strings.HasPrefix(out, "panic:") ||
				strings.Contains(out, "\nFAIL\t") ||
				strings.HasPrefix(out, "FAIL\t") {
				fmt.Print(out)
			} else if ev.Test != "" && (strings.HasPrefix(out, "    ") ||
				strings.Contains(out, "Error Trace") ||
				strings.Contains(out, "Error:")) {
				fmt.Print(out)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if err := cmd.Wait(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			os.Exit(exit.ExitCode())
		}
		return err
	}
	if pkgFail {
		return fmt.Errorf("race tests failed")
	}
	return nil
}
