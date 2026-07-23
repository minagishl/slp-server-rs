.PHONY: fmt fmt-check

## Format Rust + Markdown/JSON/TOML
fmt:
	cargo fmt
	dprint fmt

## Check formatting without writing (CI)
fmt-check:
	cargo fmt -- --check
	dprint check
