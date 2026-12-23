CLANG ?= clang

.PHONY: all bpf test e2e
all:
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...

# Needs clang and libbpf-dev. The object is committed so that building the Go
# code needs neither.
bpf:
	$(CLANG) -O2 -g -Wall -Werror -target bpf -fdebug-prefix-map=$(CURDIR)=. \
		-I/usr/include/$(shell uname -m)-linux-gnu \
		-c bpf/hostward.bpf.c -o internal/bpf/hostward.bpf.o
	llvm-strip -g internal/bpf/hostward.bpf.o

test:
	go vet ./...
	go test -race ./...

e2e: all
	sudo scripts/e2e.py
