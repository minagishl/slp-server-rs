# AGENTS.md

Guidelines for AI coding agents working in this repository.

## Project

`slp-server-rs` is a Rust rewrite of the switch-lan-play server (crate `slp_server_rs`, binary
`slpserver`). Source lives in `src/`, integration tests in `tests/`.

## Before committing

Run every check below and make sure they all pass. These are the same checks CI runs, so a commit
that fails any of them will fail CI.

1. Format: `make fmt` (runs `cargo fmt` and `dprint fmt`)
2. Format check: `make fmt-check`
3. Lint: `cargo clippy --all-targets -- -D warnings`
4. Test: `cargo test --all-targets`

Rules:

- Do not commit if any check fails. Fix the cause instead of skipping or disabling the check.
- Do not silence warnings with `#[allow(...)]` unless there is a clear reason, and explain it in a
  comment.
- If a check cannot be run (for example `dprint` is not installed), say so explicitly instead of
  assuming it passes.
- Stage formatter changes together with the code change they belong to.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `<type>: <description>` or
`<type>(<scope>): <description>`.

- The whole message must be lowercase, including the type, scope, and description.
- The whole message must be 20 to 50 characters long.
- Use an imperative, concise description with no trailing period.
- Common types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`.

Examples:

- `feat: add relay traffic metrics`
- `fix: handle empty users.json file`
- `docs: add agents guidelines`
