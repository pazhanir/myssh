.PHONY: test build build-all install-local clean

CGO := CGO_ENABLED=0
LDFLAGS := -s -w

test:
	go test -v -race ./...

build:
	mkdir -p bin
	$(CGO) go build -ldflags "$(LDFLAGS)" -o bin/myssh ./cmd/myssh
	$(CGO) go build -ldflags "$(LDFLAGS)" -o bin/mysshd ./cmd/mysshd
	ln -sf myssh bin/ssh
	ln -sf myssh bin/scp
	ln -sf myssh bin/sftp

build-all: build
	$(CGO) GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/myssh-darwin-arm64 ./cmd/myssh
	$(CGO) GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/myssh-darwin-amd64 ./cmd/myssh
	$(CGO) GOOS=linux  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o bin/mysshd-linux-amd64 ./cmd/mysshd
	$(CGO) GOOS=linux  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o bin/mysshd-linux-arm64 ./cmd/mysshd

install-local: build
	./scripts/install-client.sh

clean:
	rm -rf bin/
