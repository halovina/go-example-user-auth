.PHONY: all test coverage coverage-html clean build run docker-up docker-down help

# Default target
all: help

## help: Show this help message
help:
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

## test: Run all unit tests in the project
test:
	go test -v ./...

## coverage: Run tests and show total coverage summary in console
coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

## coverage-html: Run tests, generate coverage HTML file, and open in browser
coverage-html:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Opening coverage.html in browser..."
	@open coverage.html || xdg-open coverage.html || start coverage.html || echo "Please open coverage.html manually."

## build: Compile the Go application
build:
	go build -o bin/main cmd/api/main.go

## run: Run the Go application locally
run:
	go run cmd/api/main.go

## docker-up: Spin up all services in Docker Compose (App, DB, Cache, Broker, Mailer)
docker-up:
	docker compose up --build -d

## docker-down: Tear down all containers in Docker Compose
docker-down:
	docker compose down -v

## clean: Remove build binaries and test/coverage reports
clean:
	rm -f coverage.out coverage.html
	rm -rf bin/
