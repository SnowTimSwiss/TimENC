# TimENC

TimENC encrypts files and folders with a password, and optionally a keyfile.
It is written in Rust, has a small native GUI and a command-line tool, and runs
on Windows, macOS and Linux.

![TimENC encrypting a file](Images/Screenshot-Encrypt.png)

Under the hood: **ChaCha20-Poly1305** for encryption and **Argon2id** to turn
your password into a key. No public-key crypto, so nothing for a quantum
computer to break with Shor's algorithm.

**Want to try and break it?** [SECURITY.md](SECURITY.md) has the scope, the
threat model and how to report something.

## What it does

* Encrypts a file or a whole folder into one `.timenc` file, names and folder
  structure included
* Password, or password + keyfile
* Any change to the file (flipped bits, cut-off end, reordered or appended
  chunks) is detected. A wrong password is rejected before anything is
  decrypted.
* Optional zstd compression and padding to hide the exact size; two
  key-derivation strengths, `balanced` (256 MB RAM) and `paranoid` (1 GB)
* Look inside without decrypting to disk: list the contents, extract only the
  files you pick, or preview a text file in memory
* Never overwrites an existing file and never leaves half-written output behind.
  Your original is only deleted if you ask for it, after the result has been
  checked.
* Encrypting and decrypting make no unencrypted temp copies (opening a file
  from the folder view does, see below); passwords and keys are wiped from
  memory after use
* Safe with archives from others: no path traversal, hard links, devices or
  FIFOs, and nothing is written through a symlink the archive planted

## Download

**https://github.com/SnowTimSwiss/TimENC/releases/latest**

Windows (installer or portable `.exe`), macOS (`.dmg`), Linux (`.AppImage`,
`.deb`, `.rpm`, `.flatpak`).

## The GUI

Drawn natively with [egui](https://github.com/emilk/egui): no embedded browser,
about 12 MB, no CPU use while idle. English and German, follows the system
light/dark setting.

* Drag & drop, native file dialogs, built-in keyfile generator
* Password strength indicator and a repeat field, so a typo can't lock you out
* "Show contents" on the Decrypt page: tick files or folders and extract just
  those, or preview a text file (up to 1 MB) straight from memory
* Double-click a `.timenc` file to open it (on Linux it goes to the window that
  is already open)
* Right-click a file or folder > "Encrypt with TimENC"
* "Open as folder" on the Decrypt page, see below

### Open as folder

Browse an encrypted file, open things with your usual programs, add and delete
files. When a program saves, TimENC writes the change back into the `.timenc`
file: the new version is written next to it, checked, and only then replaces the
old one.

Other programs need a real file, so **each file you open is written out
unencrypted** into a private temporary folder, which is removed when you close
the view. On Linux that folder is in RAM (which can still be swapped to disk);
on Windows and macOS it is on your disk. A crash or power cut can leave it
behind (`timenc-open-*` in the temp folder). Your programs may also keep their
own backups or "recent files" entries.

Every save rewrites the whole `.timenc` file, so large ones take a while.

The right-click entry comes with the Windows installer and with the `.deb` and
`.rpm` packages for Dolphin, Nemo and GNOME Files (GNOME Files needs
nautilus-python, then `nautilus -q`). On Windows 11 it is under "Show more
options". Not yet on macOS, in the AppImage or the Flatpak. Behind it is
`timenc-gui --encrypt <path>`, which works in your own scripts too.

## Command line

```bash
# Asks for the password (twice when encrypting)
timenc encrypt secret.pdf -o secret.timenc
timenc decrypt secret.timenc -o ./out

# Without a terminal: read the password from the first line of a file
timenc encrypt photos/ -o photos.timenc --password-file ~/.timenc-pass --compress

# See what is inside, then take out a single file
timenc list photos.timenc
timenc decrypt photos.timenc -o ./out --only photos/2024/beach.jpg

# Make a keyfile, then use it
timenc generate-keyfile my.key
timenc encrypt secret.pdf -o secret.timenc -k my.key
```

| Option | What it does |
|--------|--------------|
| `-o, --output` | Output file (encrypt) or folder (decrypt) |
| `--password-file <path>` | Read the password from the first line of a file |
| `-p, --password` | Password on the command line. Insecure: it shows up in the process list and your shell history. |
| `-k, --keyfile` | Use a keyfile as well |
| `-c, --compress` | Compress with zstd first (encrypt) |
| `--pad` | Hide the exact size, at most about 12% bigger (encrypt) |
| `--kdf-profile` | `balanced` (default) or `paranoid` (encrypt) |
| `--only <path>` | Decrypt only this entry, as `list` shows it. Repeatable. (decrypt) |
| `--delete-source` | Delete the input afterwards. When encrypting, the new file is verified first. |

`timenc --help` lists everything. `TIMENC_THREADS=<n>` limits the worker
threads (default: all cores, at most 8).

## How it works

1. A folder is packed as a TAR stream (symlinks stay links); with compression,
   it goes through zstd.
2. Argon2id turns the password (plus keyfile) into a master key, which keyed
   BLAKE2b splits into subkeys for the metadata, the data and a key commitment.
3. The commitment in the header is checked first on decryption, so a wrong
   password fails right after key derivation.
4. The metadata (name, folder flag, compression, true length) is encrypted
   under its own key.
5. The data is encrypted in 64 KiB chunks. Each chunk authenticates the header,
   its position and whether it is the last one, which catches truncation,
   reordering, duplication and appended data.
6. Decryption streams straight into the output folder, but nothing becomes
   visible until the whole file, final chunk included, has been authenticated.

Listing, partial extraction and the preview read the whole file the same way,
so they take about as long as a full decryption.

Algorithms, the file format, quantum computers and speed measurements are in
[docs/DESIGN.md](docs/DESIGN.md). Files from older versions (v3, v4, v4.5) still
open, with a warning that they can't detect truncation.

## Building

You only need a [Rust toolchain](https://rustup.rs/); X11, Wayland and OpenGL
are loaded at run time.

```bash
git clone https://github.com/SnowTimSwiss/TimENC.git
cd TimENC
cargo build --release              # command-line tool
cd gui && cargo run --release      # GUI
```

Tests, packaging and how to send a change: [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

Bug reports, ideas and pull requests are welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Security problems go through [SECURITY.md](SECURITY.md), not public issues.
How AI tools are used in this project: [AI_DISCLOSURE.md](AI_DISCLOSURE.md).

## License

GPL-3.0, see [LICENSE](LICENSE). You can use, study, modify and share TimENC. If
you distribute a modified version, it has to stay under the GPL with its source
available.
