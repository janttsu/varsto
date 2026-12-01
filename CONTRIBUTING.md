# Contributing

Thanks for your interest. Varsto is alpha (0.0.1-alpha.16) and the contribution process is still being defined.

## Rules that already apply

- **Language:** everything in this repository is written in English: code comments, identifiers, commit messages, issues, pull requests and documentation.
- **No personal data.** Never commit real personal data, real file names, real device or server names, credentials, keys or addresses. Test fixtures must be invented and generic (for example `IMG_0001.jpg`, `laptop`, `usb-a`, `cloud`).
- **No secrets.** Do not commit credentials, tokens, private keys or recovery phrases.
- **Tests.** New behaviour needs tests. See [TESTING.md](TESTING.md) (the multi-device VM lab: [docs/testing/lab.md](docs/testing/lab.md)).
- **Builds.** How to build every platform locally, what CI builds and which workflow runs when: [BUILDING.md](BUILDING.md). CI runs on pushes to `main`, on tags and on pull requests; a branch without a pull request starts nothing.
- **Security first.** Do not implement your own cryptographic primitives. Use reviewed libraries and document every choice.
- **Logging.** Never log secrets, keys, file names or paths in clear text. Use the sanctioned logging macros and the secret wrapper types; see [docs/architecture/logging.md](docs/architecture/logging.md).
- **One name in one place.** The product name lives in `brand/brand.toml`; do not hard-code it where it can be avoided, because the working name may change.
- **Licence headers.** Every source file (Rust, shell, JavaScript, CSS) starts with `SPDX-License-Identifier: AGPL-3.0-only`. Markdown, JSON, YAML and HTML files carry no header.
- **Rust.** Stable toolchain (see `rust-version` in `Cargo.toml`). `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` must pass before a pull request. CI runs them, and also `cargo audit` and `cargo deny check` (`deny.toml`: permissive licences only, no known vulnerabilities); a new dependency with another licence, or an advisory without a fix, needs an entry there with its reason.

## Licence of contributions

Varsto is licensed under the GNU AGPL-3.0 only ([LICENSE](LICENSE)) with the additional terms in [LICENSE-ADDITIONAL-TERMS.md](LICENSE-ADDITIONAL-TERMS.md). Contributions are accepted under the same licence and terms, and under the [Contributor Licence Agreement](CLA.md): you keep the copyright in your contribution and give the project owner a licence to use it, including under other terms (for example to publish the apps on the Apple App Store). To agree, write `I agree to CLA.md` in the description of your pull request; once is enough for all your later contributions. Please open an issue before sending large changes.

## Send improvements back

The AGPL asks you to offer the source of a modified version to the people you give it to or serve it to. It does not ask you to send your changes to this project, so this is a request instead: if you fix a bug or improve Varsto in a fork, please open a pull request or an issue here as well, so that everyone who uses Varsto gets it.

## Workflow

1. Create a branch from `main`.
2. Keep commits small and described in the imperative mood.
3. Open a pull request and describe what changed and why.
