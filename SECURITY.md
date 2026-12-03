# Security

## Reporting a problem

Use GitHub's private
[security advisory form](https://github.com/SnowTimSwiss/TimENC/security/advisories/new),
not a public issue. Tell us the version, how to reproduce it, and what an
attacker gets out of it.

## Try to break it

TimENC has not been audited by anyone outside the project, so please try.
There is no bounty, but you get credit in the release notes if you want.

These count as a break (for files from the current format, v6):

* getting the contents, file name or folder structure without the password
  and keyfile, or faster than by guessing the password
* changing, cutting off, reordering or extending a file without decryption
  failing
* a file that opens with two different passwords and shows different content
* making TimENC write outside the output folder, run out of memory while
  reading a header, or crash on a broken file
* a flaw in how keys are derived and split (see [docs/DESIGN.md](docs/DESIGN.md)
  and `src/format/mod.rs`)

These don't: guessing a weak password, malware on the computer running TimENC,
what the file system shows (name, size, dates), and the limits listed below.

## What TimENC protects against

Someone who gets hold of a `.timenc` file, for example from a stolen laptop or
a cloud backup, and can try as many passwords as they like:

* They can't read the contents, the file name or the folder structure.
* Any change to the file is detected.
* A wrong password is rejected right away, and no file opens with two different
  passwords.
* A crafted file can't make TimENC write outside the folder you chose, use
  unlimited memory, or crash.

## What it doesn't protect against

* **Weak passwords.** Argon2id makes guessing slow, not impossible. Use a long
  passphrase, a keyfile, or both.
* **A compromised computer.** Malware or a keylogger sees the password and the
  data. TimENC wipes secrets from memory and turns off core dumps, but it can't
  defend against the machine it runs on.
* **File system metadata.** The `.timenc` file's name, size (unless you use
  `--pad`) and dates are visible.
* **Deleting the original for good.** `--delete-source` overwrites the file
  before removing it, but SSDs, copy-on-write file systems and backups can keep
  old copies. Use full-disk encryption.
* **Files from someone you don't trust.** If you get a file together with its
  password, it decrypts fine whatever is in it. TimENC refuses dangerous
  archive entries, but a folder can still contain symlinks pointing anywhere
  (as with `tar`), and a small file can unpack to more than your disk holds.

## Known limits

* Old formats (v3, v4, v4.5) can't detect a file cut off at a chunk boundary.
  They still open, with a warning; encrypt the result again to upgrade it.
* The password is used exactly as typed. The same password typed on another
  system can differ in Unicode form (`é` as one or two code points). Plain
  ASCII avoids this.
* Password and keyfile are joined with a text separator instead of length
  prefixes. That gives an attacker nothing without the keyfile, but the next
  format version will fix it.
* Argon2 costs from a file header are capped at 4 GiB and 64 passes. A crafted
  file can still make opening it slow.
* While decrypting, data is written into the output folder (a temporary file or
  a hidden `.timenc-*` folder) before the whole file is verified. Every part
  written has passed its check, and nothing is moved into place until the end.
  On failure it is deleted, not overwritten.
* The text preview and "Show" on a password field put a copy of the text in
  egui's display cache until it is evicted. The CLI's `-p` puts the password in
  the process list.
* Memory isn't locked, so keys can end up in swap unless swap is encrypted.
* Core dumps are only turned off on Unix, and the extra protection against
  debuggers is Linux only.
* `cargo audit` flags `zvariant` (used by `zbus`) and `ttf-parser` as
  unmaintained. Neither ever sees data from a `.timenc` file.

## Past reviews

Both reviews were done by the project itself, not by an independent auditor.
If you rely on TimENC for something important, have the format reviewed
externally first.

**4.0.0** (new GUI, no format change)
* Fixed: decrypting a single file could replace a file or dangling symlink that
  appeared at the target in the meantime. Files are now linked into place,
  which fails if anything is there.
* Documented: a file that unpacks to more than the disk holds.

**3.1.0** (whole crate, plus fuzzing and a dependency audit). No way was found
to forge, reorder, cut off or change a v6 file. The problems were in the code
around the encryption:
* `generate-keyfile` created keyfiles readable by every user and followed
  symlinks. Now created with mode `0600`.
* Archives could contain FIFOs, devices and hard links. Now only files, folders
  and symlinks are extracted.
* Keyfiles had no size limit, and empty ones were accepted. Now capped at
  16 MiB, empty ones refused.
* The Argon2 working memory and GUI passwords weren't wiped; the GUI could log
  passwords and trimmed spaces from them; a crash could write a core dump.
  All fixed.
* Outdated dependencies with known advisories, and no CI. Both fixed.

## Checking it yourself

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo audit --file gui/Cargo.lock

# Fuzzing (nightly toolchain and cargo-fuzz)
cd fuzz
cargo +nightly fuzz run parse_headers -- -max_len=512
cargo +nightly fuzz run v6_roundtrip  -- -max_len=300000
cargo +nightly fuzz run decrypt_file  -- -max_len=4096
```

CI runs the tests on Linux, Windows and macOS, and the audit and a short fuzz
run on every push and once a week.
