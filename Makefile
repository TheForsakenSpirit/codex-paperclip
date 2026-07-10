.PHONY: test vet race build-local release-matrix validate

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

build-local:
	./scripts/build-local.sh

release-matrix:
	./scripts/build-all.sh

validate:
	./scripts/validate.sh
