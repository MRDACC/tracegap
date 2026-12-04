.PHONY: build build-release fmt clippy test check demo-offline sarif lab-up-naive lab-up-hardened lab-down

build:
	cargo build

build-release:
	cargo build --release

fmt:
	cargo fmt --check

clippy:
	cargo clippy --all-targets -- -D warnings

test:
	cargo test

check: fmt clippy test

demo-offline:
	@echo "=== Naive Policy Fixture ==="
	cargo run --quiet -- correlate --input testdata/naive_policy_tetragon.jsonl
	@echo ""
	@echo "=== Hardened Policy Fixture ==="
	cargo run --quiet -- correlate --input testdata/hardened_policy_tetragon.jsonl

sarif:
	mkdir -p reports
	cargo run --quiet -- correlate --input testdata/naive_policy_tetragon.jsonl --format sarif --output reports/tracegap.sarif
	@echo "Wrote reports/tracegap.sarif"

lab-up-naive:
	TETRAGON_POLICY_DIR=../policies/naive docker compose -f deploy/docker-compose.yml up -d

lab-up-hardened:
	TETRAGON_POLICY_DIR=../policies/hardened docker compose -f deploy/docker-compose.yml up -d --force-recreate

lab-down:
	docker compose -f deploy/docker-compose.yml down
