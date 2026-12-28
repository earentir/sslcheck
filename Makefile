.PHONY: \
	help api package test version

.DEFAULT_GOAL := default

# Make exports GOOS/GOARCH from the CLI; clear them for `go run`.
SCAFFOLD = GOOS= GOARCH= go run ./scripts/scaffold

VERSION ?=
LDFLAGS := -s -w
ifneq ($(strip $(VERSION)),)
LDFLAGS += -X main.appVersion=$(VERSION)
endif
SCAFFOLD_BUILD_FLAGS :=
ifneq ($(strip $(VERSION)),)
SCAFFOLD_BUILD_FLAGS += --version $(VERSION)
endif
ifneq ($(strip $(LDFLAGS)),-s -w)
SCAFFOLD_BUILD_FLAGS += --ldflags "$(LDFLAGS)"
endif
GOGET_FLAGS ?= -u
SCAFFOLD_PACKAGE_FLAGS := --goget-flags "$(GOGET_FLAGS)"

help:
	@if [ -z "$(filter-out help,$(MAKECMDGOALS))" ]; then \
	printf "%s\n" \
	"make                    Build binary (default goal)" \
	"api                     Build binary (make api help)" \
	"test                    CI checks (make test help)" \
	"package                 Go modules (make package help)" \
	"version                 List/get/set appVersion (make version help)" \
	"See MAKE.md for full reference"; \
	fi

default:
	$(SCAFFOLD) api all $(SCAFFOLD_BUILD_FLAGS)

API_ARGS := $(filter-out api help -h --help,$(MAKECMDGOALS))

.PHONY: api
api:
	@if [ -z "$(API_ARGS)" ]; then $(SCAFFOLD) api help; else $(SCAFFOLD) api $(API_ARGS) $(SCAFFOLD_BUILD_FLAGS); fi

ifneq ($(filter api,$(MAKECMDGOALS)),)
ifneq ($(strip $(API_ARGS)),)
.PHONY: $(API_ARGS)
$(API_ARGS):
	@:
endif
endif

TEST_ARGS := $(filter-out test help -h --help,$(MAKECMDGOALS))

.PHONY: test
test:
	@if [ -z "$(TEST_ARGS)" ]; then $(SCAFFOLD) test help; else $(SCAFFOLD) test $(TEST_ARGS); fi

ifneq ($(filter test,$(MAKECMDGOALS)),)
ifneq ($(strip $(TEST_ARGS)),)
.PHONY: $(TEST_ARGS)
$(TEST_ARGS):
	@:
endif
endif

PACKAGE_ARGS := $(filter-out package help -h --help,$(MAKECMDGOALS))

.PHONY: package
package:
	@if [ -z "$(PACKAGE_ARGS)" ]; then $(SCAFFOLD) package help; else $(SCAFFOLD) package $(PACKAGE_ARGS) $(SCAFFOLD_PACKAGE_FLAGS); fi

ifneq ($(filter package,$(MAKECMDGOALS)),)
ifneq ($(strip $(PACKAGE_ARGS)),)
.PHONY: $(PACKAGE_ARGS)
$(PACKAGE_ARGS):
	@:
endif
endif

VERSION_ARGS := $(filter-out version help -h --help,$(MAKECMDGOALS))

.PHONY: version
version:
	@if [ -z "$(VERSION_ARGS)" ]; then $(SCAFFOLD) version help; else $(SCAFFOLD) version $(VERSION_ARGS); fi

ifneq ($(filter version,$(MAKECMDGOALS)),)
ifneq ($(strip $(VERSION_ARGS)),)
.PHONY: $(VERSION_ARGS)
$(VERSION_ARGS):
	@:
endif
endif

.PHONY: build
build:
	$(MAKE) default

%:
	@:
