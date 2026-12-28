package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

func runGoplsCheck() error {
	if _, err := exec.LookPath("gopls"); err != nil {
		fmt.Fprintln(os.Stderr, "gopls not found; install: go install golang.org/x/tools/gopls@latest")
		os.Exit(1)
	}

	root := rootDir()
	byDir := map[string][]string{}
	fileCount := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			base := filepath.Base(path)
			if base == ".git" || base == ".cache" || base == "vendor" || base == "node_modules" || base == ".deps" || base == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") {
			dir := filepath.Dir(path)
			byDir[dir] = append(byDir[dir], path)
			fileCount++
		}
		return nil
	})
	if err != nil {
		return err
	}

	dirs := make([]string, 0, len(byDir))
	for dir, files := range byDir {
		sort.Strings(files)
		byDir[dir] = files
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	pkgCount := len(dirs)
	jobs := numJobs()
	fmt.Printf("gopls check: %d packages, %d .go files (%d parallel)\n", pkgCount, fileCount, jobs)

	var progress atomic.Int64
	var failMu sync.Mutex
	var failBuf bytes.Buffer
	var wg sync.WaitGroup
	sem := make(chan struct{}, jobs)

	for _, dir := range dirs {
		wg.Add(1)
		sem <- struct{}{}
		go func(pkgDir string) {
			defer wg.Done()
			defer func() { <-sem }()

			args := append([]string{"check", "-severity=error"}, byDir[pkgDir]...)
			cmd := exec.Command("gopls", args...)
			out, _ := cmd.CombinedOutput()
			n := progress.Add(1)
			if n%10 == 0 || int(n) == pkgCount {
				fmt.Printf("gopls check: %d/%d packages\n", n, pkgCount)
			}
			if len(out) > 0 {
				failMu.Lock()
				failBuf.WriteString(pkgDir)
				failBuf.WriteByte('\n')
				failBuf.Write(out)
				if out[len(out)-1] != '\n' {
					failBuf.WriteByte('\n')
				}
				failMu.Unlock()
			}
		}(dir)
	}
	wg.Wait()

	if failBuf.Len() > 0 {
		os.Stdout.Write(failBuf.Bytes())
		return fmt.Errorf("gopls check failed")
	}
	fmt.Printf("gopls check: ok (%d packages, %d files)\n", pkgCount, fileCount)
	return nil
}
