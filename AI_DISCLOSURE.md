# AI disclosure

TimENC is developed with the help of AI coding assistants. This page says what
that means, so you can judge the project with that in mind.

## How AI is used

* Writing and changing code, tests and documentation
* Reviewing code and looking for bugs and security problems
* Researching approaches, for example how a file manager integration works

## What stays with the maintainer

* Every change is read, tested and merged by the maintainer, who is responsible
  for it, whoever or whatever wrote the first draft.
* Decisions on design, the file format and security trade-offs are the
  maintainer's.
* No AI-generated text is published as a security finding or test result
  without being checked.

## What keeps this safe

* **No home-made cryptography.** TimENC uses standard, reviewed primitives
  (ChaCha20-Poly1305, Argon2id, BLAKE2b) from the RustCrypto crates. The
  project's own code is the file format and file handling around them.
* **Tests and fuzzing:** corrupted, truncated and crafted files are part of the
  test suite, and the parsers are fuzzed. CI runs the tests, Clippy and a
  dependency audit on every change.
* **Open source:** all code is public, so you can check it yourself. See
  [SECURITY.md](SECURITY.md) for the threat model, past reviews, and how to
  report a problem.

## Contributions

AI-assisted contributions are welcome under the rules in
[CONTRIBUTING.md](CONTRIBUTING.md#ai-assisted-contributions): you have to
understand, test and be able to explain what you submit.
