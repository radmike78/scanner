.PHONY: all build test lint fmt demo clean

all: fmt test build

build:
	go build -o bin/krino ./cmd/krino

test:
	go test ./...

# lint fails when any file needs gofmt. The previous recipe piped into
# `(! read)`, which errors under /bin/sh and therefore always passed.
lint:
	@test -z "$$(gofmt -l .)" || { echo "these files need gofmt -w:"; gofmt -l .; exit 1; }
	go vet ./...

fmt:
	gofmt -w .

# demo runs the pipeline over the shipped examples: a Linux workload with an
# agent reporting, and a Windows estate with no sensor deployed. The third run
# is the fast lane over the same Linux bundle — the ordinary queue and the
# 24-hour clock answer different questions and read differently.
demo: build
	./bin/krino triage --bundle testdata/example-bundle.json
	@echo
	./bin/krino triage --bundle testdata/windows-bundle.json
	@echo
	./bin/krino urgent --bundle testdata/example-bundle.json

clean:
	rm -rf bin
