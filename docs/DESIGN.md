# How TimENC works

The short version is in the [README](../README.md#how-it-works). This page has
the details: algorithms, the file format, speed, and how files are handled on
disk. For the threat model and the security reviews, see
[SECURITY.md](../SECURITY.md).

## Algorithms

| Part | What is used |
|------|--------------|
| Cipher | ChaCha20-Poly1305 (256-bit key, 96-bit nonce, 16-byte tag) |
| Key derivation | Argon2id, parameters stored in the header |
| Subkeys | Keyed BLAKE2b, one per purpose |
| Key commitment | 32-byte BLAKE2b-based tag |
| Padding | Padmé (optional) |
| Keyfile | 32 random bytes, appended to the password before Argon2 |

| Profile | Passes | Memory | Lanes |
|---------|--------|--------|-------|
| `balanced` (default) | 3 | 256 MiB | 4 |
| `paranoid` | 4 | 1 GiB | 4 |

The profile is recorded in the header, so old files keep opening whatever you
choose later. When reading a file, the parameters are range-checked (8 MiB to
4 GiB, 1 to 64 passes) so a crafted header can't make TimENC allocate
unbounded memory.

## Quantum computers

There is no RSA, Diffie-Hellman or signature scheme in TimENC, which are the
things Shor's algorithm breaks. What is left is symmetric:

* ChaCha20 with a 256-bit key: Grover's algorithm cuts that to about 128 bits
  of security, which is still out of reach.
* Argon2id is memory-hard, so a quantum computer gains almost nothing against
  it.
* Poly1305 and BLAKE2b are unaffected as well.

If TimENC ever gets public-key features (encrypting for someone else's key),
they will use a hybrid of X25519 and ML-KEM, never post-quantum alone.

## File format (v6)

```
Header, 71 bytes, fixed size
├─ Magic "TIMENC"             6
├─ Version 0x06               1
├─ Salt                      16
├─ Argon2 passes (u32 BE)     4
├─ Argon2 memory KiB (u32)    4
├─ Argon2 lanes (u32)         4
├─ Metadata length (u32)      4
└─ Key commitment            32

Encrypted metadata (ciphertext + 16-byte tag)
├─ is_dir          1 byte
├─ name length     u16 BE
├─ name            UTF-8
├─ compressed      1 byte
└─ payload length  u64 BE (before padding)

Data: 64 KiB chunks, each ciphertext + 16-byte tag,
      ended by a chunk marked final (it may be empty)
```

Older files (v3, v4, v4.5) can still be decrypted but not created. They cannot
detect truncation at a chunk boundary, so TimENC warns you when you open one.
Encrypt the result again to upgrade it.

Version byte `0x05` was already taken by the small v4.5 metadata change, so the
first real crypto change after v4 got `0x06` and is simply called v6.

| What changed in v6 | Why |
|--------------------|-----|
| Chunks are numbered and the last one is marked | v4 read until end of file, so cutting a file at a chunk boundary still decrypted, just shorter |
| Key commitment in the header | ChaCha20-Poly1305 alone doesn't commit to its key, so a file could be built that opens under two passwords with different content |
| Separate subkeys per purpose | v4 used one key everywhere. It also means Argon2 now runs once per file instead of twice. |
| Argon2 parameters in the header are used | v4 stored them but ignored them, which made `paranoid` impossible |
| Optional Padmé padding | Otherwise the file size gives away the plaintext size almost exactly |
| No panics on bad input | Header parsing and key derivation return errors; release builds abort on panic |

## Speed

Chunks are processed in batches of 4 MiB across all cores (up to 8), for
ChaCha20-Poly1305 and for zstd. The file format doesn't depend on the thread
count: files from any version open with any other.

Measured on a 4-core cloud VM, data in the page cache, median of several runs,
including about 0.6 s of Argon2id per operation:

| Case | Time |
|------|-----:|
| 1 GiB random file, encrypt | 2.4 s |
| 1 GiB random file, decrypt | 2.3 s |
| 512 MiB text, encrypt with `--compress` | 3.0 s |
| Folder with 20,000 files (320 MiB), encrypt | 1.5 s |
| Folder with 20,000 files (320 MiB), decrypt | 2.0 s |

Much of what remains is the `fsync` before the output is moved into place
(about a second per GiB on that VM). Your disk will matter more than the cipher.

## Safe file handling

* Encryption writes to a temporary file next to the destination, syncs it, and
  only then moves it into place, without replacing anything that already
  exists. A crash never leaves a truncated `.timenc` file.
* With delete-source, the new file is decrypted again and compared to what was
  read. Only if they match is the original overwritten with zeros and removed.
  Overwriting is best effort: SSDs and copy-on-write file systems can keep old
  copies.
* Decryption keeps the `.timenc` file unless you ask otherwise, and syncs the
  output before deleting it.
