.PHONY: build test install

build:
	CGO_ENABLED=1 go build -o bin/skillgate ./cmd/skillgate

test:
	CGO_ENABLED=1 go test -race ./...

install: build
	mkdir -p $(HOME)/.local/bin
	cp bin/skillgate $(HOME)/.local/bin/skillgate.tmp && mv -f $(HOME)/.local/bin/skillgate.tmp $(HOME)/.local/bin/skillgate
