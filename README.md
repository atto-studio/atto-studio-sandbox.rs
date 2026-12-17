# atto-studio-sandbox.rs

Secure tool execution for [Atto Studio](https://github.com/atto-studio), a native Rust IDE and model-independent AI coding harness.

## Status

**Rust prototype.** The trusted host can bind a single-use approval to an exact document, revision and replacement. This library provides no OS sandbox or authentication. The broader capabilities and acceptance criteria below remain design goals.

## Local checks

With stable Rust and Cargo installed, run `cargo test --offline --all-targets` from the repository root. The initial tests use only the standard library.

## Scope and ownership

Enforces capabilities at execution boundaries; deny by default.

## Planned capabilities

- Filesystem, process and network policy
- Resource limits and cancellation
- Symlink escape defense and audit records

## Security and correctness requirements

Enforce authorization at the OS execution boundary; canonicalize paths and defend against symlink races, subprocess escape and unauthorized network access. Unsupported isolation must fail closed.

## Qualification criteria

Test traversal, symlink swaps, child processes, resource exhaustion and cancellation. Record exact revisions, commands, platform and actual outcomes. Unexecuted checks remain NOT_EXECUTED.

## First implementation milestone

Negative tests deny traversal, unauthorized network and subprocess escape.

## Ecosystem

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs): first-class source, agent chat and terminal tabs.
- [Harness](https://github.com/atto-studio/atto-harness.rs) and [agent runtime](https://github.com/atto-studio/atto-agent.rs): reusable headless execution.
- [Protocol](https://github.com/atto-studio/atto-studio-protocol.rs): versioned internal contracts.
- [Atto language and tooling](https://github.com/atto-lang): canonical syntax, compiler, indexing and developer services.

## Engineering principles

Local-first, model-independent, explicit permissions, bounded resources, recoverable state and reproducible evidence. Keep desktop components in one Rust workspace. Target macOS, Linux and Windows where applicable; platform support must be demonstrated by tests.

## Development roadmap

1. Establish repository documentation (this pass).
2. Define interfaces, architecture, fixtures and minimal buildable scaffolding.
3. Implement and qualify the first milestone with executable positive and negative tests.

## Contributing

Use focused pull requests with tests and documented limitations. Do not claim support without execution evidence. Licensing and contribution policies will be established separately. Public visibility is not a license grant. Report suspected vulnerabilities privately to maintainers; a dedicated disclosure channel is pending. Never commit credentials or private source.
