# Build: make         Run: make run IFACE=eth0 BLOCK=203.0.113.7         Lint: make lint
# Needs (on Linux): stable + nightly Rust with rust-src, bpf-linker. See references/rust-aya.md.
IFACE ?= eth0
BLOCK ?=
EBPF_LINT ?= ../../scripts/ebpf_lint.py

.PHONY: all ebpf user run lint clean
all: user

ebpf:
	cd myapp-ebpf && cargo build --release

user: ebpf
	cargo build --release

run: user
	sudo RUST_LOG=info ./target/release/myapp --iface $(IFACE) $(foreach b,$(BLOCK),--block $(b))

lint:
	python3 $(EBPF_LINT) myapp-ebpf --strict

clean:
	cargo clean
	cd myapp-ebpf && cargo clean
