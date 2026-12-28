package main

const (
	productName = "sslcheck"
	binaryName  = "sslcheck"
	mainGoPath  = "main.go"
	requiredGo  = "go1.27.5"
)

var packageModules = []struct {
	name string
	dir  string
}{
	{"sslcheck", "."},
}
