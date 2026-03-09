default:
    @just --list

build:
    go build -o utf8 .

test:
    go test -v ./...

install: build
    cp utf8 /usr/local/bin/utf8 && echo "success"

clean:
    rm -f utf8
