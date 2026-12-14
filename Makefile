.DEFAULT_GOAL := help

.PHONY: generate test help

generate: ## Regenerate the Rust compatibility vectors and Go wire definitions
	cd reference && cargo run --locked --release --target aarch64-apple-darwin -- target/concatenation.json
	cd reference && cargo run --locked --release --target aarch64-apple-darwin --features snark -- target/concatenation.json ../testdata/compatibility.json ../wire_generated.go
	gofmt -w wire_generated.go

test: ## Run tests with coverage
	go test -v -race -cover ./...

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'
