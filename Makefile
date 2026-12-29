.PHONY: help build test lint vuln docker clean

help: ## Display this help message
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

build: ## Build the binary
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o deco-stats .

test: ## Run tests
	go test -v ./...

lint: ## Run go vet linter
	go vet ./...

vuln: ## Run vulnerability scanner
	govulncheck ./...

docker: ## Build docker image
	docker build -t deco-stats:local .

clean: ## Remove build artifacts and temporary files
	rm -f deco-stats coverage.out
