package main

import (
	"strings"
)

type parsedArgs struct {
	Positional []string
	String     map[string]string
	Bool       map[string]bool
}

func parseArgs(args []string) parsedArgs {
	out := parsedArgs{
		String: map[string]string{},
		Bool:   map[string]bool{},
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			out.Positional = append(out.Positional, a)
			continue
		}
		key := strings.TrimPrefix(a, "--")
		if eq := strings.IndexByte(key, '='); eq >= 0 {
			out.String[key[:eq]] = key[eq+1:]
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			out.String[key] = args[i+1]
			i++
			continue
		}
		out.Bool[key] = true
	}
	return out
}

func (p parsedArgs) str(key, def string) string {
	if v := strings.TrimSpace(p.String[key]); v != "" {
		return v
	}
	return def
}

func parseBuildArgs(args []string) (positional []string, bc buildConfig) {
	p := parseArgs(args)
	bc = defaultBuildConfig()
	if v := p.str("version", ""); v != "" {
		bc.version = v
	}
	if v := p.str("ldflags", ""); v != "" {
		bc.ldflags = v
	}
	if v := p.str("goget-flags", ""); v != "" {
		bc.gogetFlags = v
	}
	return p.Positional, bc
}

type buildConfig struct {
	version    string
	ldflags    string
	gogetFlags string
}

func defaultBuildConfig() buildConfig {
	return buildConfig{
		ldflags:    "-s -w",
		gogetFlags: "-u",
	}
}

func applyBuildConfig(bc buildConfig) {
	activeBuild = bc
}

var activeBuild = buildConfig{}

func ldflagsFromConfig() string {
	flags := activeBuild.ldflags
	if flags == "" {
		flags = "-s -w"
	}
	if activeBuild.version != "" {
		flags += " -X main.appVersion=" + activeBuild.version
	}
	return flags
}

func splitGogetFromConfig() []string {
	flags := activeBuild.gogetFlags
	if flags == "" {
		return []string{"-u"}
	}
	return strings.Fields(flags)
}
