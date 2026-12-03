# Contributing to TimENC

Thanks for wanting to help. Bug reports, ideas, translations and pull requests
are all welcome.

## Before you start

* **Security problems** go through [SECURITY.md](SECURITY.md), never a public
  issue.
* **Bugs:** open an issue with your TimENC version, your operating system, what
  you did, and what happened. Never attach a real `.timenc` file together with
  its password; build a small example instead.
* **Bigger changes** (new features, anything touching the crypto or the file
  format): open an issue first, so we can agree on the approach before you
  spend time on it.

## Setting up

You only need a [Rust toolchain](https://rustup.rs/).

```bash
git clone https://github.com/SnowTimSwiss/TimENC.git
cd TimENC
cargo build                        # library and command-line tool
cd gui && cargo run                # GUI
```

The repository has two crates: the library and CLI in the root (`src/`), and
the GUI in `gui/`. The GUI uses the library and keeps no crypto of its own.

## Before you open a pull request

CI runs these, so run them locally first:

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
(cd gui && cargo test --locked && cargo clippy --locked --all-targets -- -D warnings)
```

If you changed `gui/Cargo.lock`, regenerate the Flatpak sources too:

```bash
python3 flatpak/generate-cargo-sources.py gui/Cargo.lock flatpak/cargo-sources.json > flatpak/cargo-sources.json.new
mv flatpak/cargo-sources.json.new flatpak/cargo-sources.json
```

Fuzzing and the dependency audit are described in [SECURITY.md](SECURITY.md).

## Guidelines

* **Crypto and format:** no new primitives, no home-made constructions, and no
  change to the file format without an issue first. Every file TimENC ever
  wrote must stay readable.
* **Safety first:** never overwrite existing files, never leave plaintext
  behind on failure, and wipe secrets from memory (`zeroize`). Changes in these
  areas need a test.
* **Tests:** a bug fix comes with a test that fails without it. Hostile input
  (corrupted, truncated, crafted files) belongs in the tests too.
* **Dependencies:** add one only when it is really needed, and say why in the
  pull request. Every crate is attack surface.
* **UI text:** every string goes into `gui/src/i18n.rs` in English and German.
* **Code and docs** are in English. Comments explain why, not what.
* **Commits:** small and focused, with a short message in the imperative
  ("Fix truncated keyfile check").

## AI-assisted contributions

Using AI tools is fine, but you are responsible for every line you submit: you
must understand it, have tested it, and be able to explain it in review. Say in
the pull request if a substantial part was generated. Reports and pull requests
that were clearly generated without being checked will be closed. More in
[AI_DISCLOSURE.md](AI_DISCLOSURE.md).

## Releases

Maintainers write the release notes in [`docs/releases/`](docs/releases/) using
[the template](docs/RELEASE_TEMPLATE.md).

## License

TimENC is licensed under GPL-3.0. By submitting a contribution, you agree that
it is published under the same license.

Everyone taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
