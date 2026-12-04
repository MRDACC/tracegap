.PHONY: build build-release fmt clippy test check demo-offline sarif lab-up-naive lab-up-hardened lab-up-lsm lab-down check-tracepoints test-scripts bench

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

check: fmt clippy test test-scripts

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
	scripts/lab.sh up naive

lab-up-hardened:
	scripts/lab.sh up hardened

lab-up-lsm:
	scripts/lab.sh up lsm

lab-down:
	scripts/lab.sh down

check-tracepoints:
	scripts/check_tracepoints.py --docker tracegap-tetragon policies/*/*.yaml

test-scripts:
	python3 -m unittest discover -s scripts -p 'test_*.py'

bench:
	scripts/bench.py
