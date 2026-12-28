# Make

Implementation: **`go run ./scripts/scaffold`**. Bare **`make`** builds the binary. CI / pre-push: **`make test all`**.

Quick help: **`make help`** · per-menu help: **`make api help`**, **`make package help`**, etc.

## Top-level targets

| Target | What it does |
|--------|----------------|
| **`make`** | Build `bin/sslcheck` |
| **`make help`** | Print target list |
| **`make api`** | Build binary (`make api all`) |
| **`make test`** | CI checks (`make test help`) |
| **`make package`** | Go modules (`make package help`) |
| **`make version`** | `appVersion` (`make version help`) |

Make flags: **`VERSION=`** · **`GOGET_FLAGS`**. Do not pass **`GOOS`/`GOARCH`** on the make line (breaks `go run ./scripts/scaffold`).

---

## API — `make api …`

| Command | Output / action |
|---------|-----------------|
| **`make api`** / **`make api help`** | List subcommands |
| **`make api all`** | `bin/sslcheck` |
| **`make api sslcheck`** | `bin/sslcheck` |

---

## Test — `make test …`

Requires Go **1.27.5** for **`make test all`**

| Command | Action |
|---------|--------|
| **`make test`** / **`make test help`** | List subcommands |
| **`make test all`** | **`make`** + check-go + fmt + vet + staticcheck + vulncheck + gopls + race |
| **`make test check-go`** | Require `go1.27.5` |
| **`make test fmt`** | `go fmt` |
| **`make test vet`** | `go vet` |
| **`make test staticcheck`** | staticcheck |
| **`make test vulncheck`** | govulncheck |
| **`make test gopls`** | gopls check all `.go` files, one package per process |
| **`make test race`** | `go test -race` |

---

## Package — `make package …`

| Command | Action |
|---------|--------|
| **`make package`** / **`make package help`** | List subcommands |
| **`make package all`** | Tidy + `go get -u` + `go work sync` |
| **`make package tidy`** | `go mod tidy` |
| **`make package update`** | `go get -u` + tidy |
| **`make package sync`** | `go work sync` |

---

## Version — `make version …`

| Command | Action |
|---------|--------|
| **`make version list`** | List `appVersion` |
| **`make version get sslcheck`** | Print version |
| **`make version set sslcheck <ver>`** | Update main.go literal |
