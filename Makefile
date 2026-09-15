.PHONY: all build test lint fmt demo clean

all: fmt test build

build:
	go build -o bin/scanctl ./cmd/scanctl

test:
	go test ./...

lint:
	gofmt -l . | tee /dev/stderr | (! read)
	go vet ./...

fmt:
	gofmt -w .

# demo runs the pipeline over the shipped examples: a Linux workload with an
# agent reporting, and a Windows estate with no sensor deployed.
demo: build
	./bin/scanctl score --bundle testdata/example-bundle.json
	@echo
	./bin/scanctl score --bundle testdata/windows-bundle.json

clean:
	rm -rf bin
