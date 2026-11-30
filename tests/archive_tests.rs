//! Streaming decryption of folders, listing, partial extraction and reading a
//! single file into memory.
//!
//! Files are built through the format API with the cheapest legal Argon2
//! parameters, as in the hardening tests.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use timenc::crypto::{self, KdfParams};
use timenc::format::v6;
use timenc::{decrypt, extract, list, read_file, Credentials, DecryptOptions, EntryKind, Error};

const PASSWORD: &str = "correct horse battery staple";

fn cheap_kdf() -> KdfParams {
    KdfParams::new(1, crypto::MIN_MEMORY_KIB, 1)
}

fn build_v6(payload: &[u8], name: &str, is_dir: bool, compress: bool) -> Vec<u8> {
    let payload = if compress {
        zstd::encode_all(payload, 3).unwrap()
    } else {
        payload.to_vec()
    };
    let salt = crypto::generate_salt();
    let keys = v6::derive_file_keys(PASSWORD.as_bytes(), None, &salt, cheap_kdf()).unwrap();
    let metadata = v6::Metadata::new(name.to_string(), is_dir, compress, payload.len() as u64);
    let mut out = Vec::new();
    v6::encrypt_streaming(
        &mut Cursor::new(&payload),
        &mut out,
        salt,
        cheap_kdf(),
        &metadata,
        &keys,
        false,
    )
    .unwrap();
    out
}

fn file_entry(builder: &mut tar::Builder<Vec<u8>>, path: &str, contents: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(contents.len() as u64);
    header.set_mode(0o644);
    header.set_path(path).unwrap();
    header.set_cksum();
    builder.append(&header, contents).unwrap();
}

fn dir_entry(builder: &mut tar::Builder<Vec<u8>>, path: &str) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    header.set_path(path).unwrap();
    header.set_cksum();
    builder.append(&header, std::io::empty()).unwrap();
}

/// A big file (several chunks) so truncation can cut it in the middle.
fn big() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 251) as u8).collect()
}

/// photos/ { a.txt, sub/ { b.txt, big.bin } }
fn sample_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    dir_entry(&mut builder, "photos/");
    file_entry(&mut builder, "photos/a.txt", b"alpha");
    dir_entry(&mut builder, "photos/sub/");
    file_entry(&mut builder, "photos/sub/b.txt", b"bravo");
    file_entry(&mut builder, "photos/sub/big.bin", &big());
    builder.into_inner().unwrap()
}

fn write_sample(dir: &Path, compress: bool) -> PathBuf {
    let path = dir.join("photos.timenc");
    fs::write(&path, build_v6(&sample_tar(), "photos", true, compress)).unwrap();
    path
}

fn options(output_dir: &Path) -> DecryptOptions {
    DecryptOptions {
        password: PASSWORD.to_string(),
        keyfile_path: None,
        output_dir: output_dir.to_path_buf(),
        delete_source: false,
    }
}

fn credentials() -> Credentials {
    Credentials::new(PASSWORD.to_string(), None)
}

/// Everything below `dir`, relative and sorted.
fn tree(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries {
            let path = entry.unwrap().path();
            out.push(path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                walk(base, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

#[test]
fn folder_is_unpacked_without_leftovers() {
    for compress in [false, true] {
        let work = tempdir().unwrap();
        let file = write_sample(work.path(), compress);
        let out = work.path().join("out");

        decrypt(&file, options(&out)).unwrap();

        assert_eq!(
            tree(&out),
            ["photos", "photos/a.txt", "photos/sub", "photos/sub/b.txt", "photos/sub/big.bin"]
        );
        assert_eq!(fs::read(out.join("photos/sub/big.bin")).unwrap(), big());
    }
}

#[test]
fn truncated_folder_leaves_nothing_behind() {
    let work = tempdir().unwrap();
    let mut bytes = build_v6(&sample_tar(), "photos", true, false);
    // Cut on a chunk boundary in the middle of big.bin: every remaining chunk
    // still authenticates, only the missing final chunk gives it away.
    let (header, header_len) = v6::Header::read_from(&mut Cursor::new(&bytes)).unwrap();
    let data_start = header_len + header.metadata_len as usize;
    bytes.truncate(data_start + 3 * (64 * 1024 + 16));
    let file = work.path().join("cut.timenc");
    fs::write(&file, bytes).unwrap();
    let out = work.path().join("out");

    let result = decrypt(&file, options(&out));
    assert!(matches!(result, Err(Error::TruncatedFile)), "{result:?}");
    assert!(tree(&out).is_empty(), "left behind: {:?}", tree(&out));
}

#[test]
fn merges_into_an_existing_folder() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let out = work.path().join("out");
    fs::create_dir_all(out.join("photos/sub")).unwrap();
    fs::write(out.join("photos/mine.txt"), b"keep").unwrap();

    decrypt(&file, options(&out)).unwrap();

    assert_eq!(fs::read(out.join("photos/mine.txt")).unwrap(), b"keep");
    assert_eq!(fs::read(out.join("photos/sub/b.txt")).unwrap(), b"bravo");
    assert!(!tree(&out).iter().any(|p| p.contains(".timenc-")));
}

#[test]
fn conflict_moves_nothing_and_replaces_nothing() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let out = work.path().join("out");
    fs::create_dir_all(out.join("photos/sub")).unwrap();
    fs::write(out.join("photos/sub/b.txt"), b"mine").unwrap();

    let result = decrypt(&file, options(&out));

    assert!(matches!(result, Err(Error::FileExists { .. })), "{result:?}");
    assert_eq!(fs::read(out.join("photos/sub/b.txt")).unwrap(), b"mine");
    // Checked before anything moved: a.txt did not arrive either.
    assert_eq!(tree(&out), ["photos", "photos/sub", "photos/sub/b.txt"]);
}

#[cfg(unix)]
#[test]
fn existing_symlink_is_a_conflict_not_a_way_out() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let outside = work.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let out = work.path().join("out");
    fs::create_dir(&out).unwrap();
    std::os::unix::fs::symlink(&outside, out.join("photos")).unwrap();

    assert!(matches!(decrypt(&file, options(&out)), Err(Error::FileExists { .. })));
    assert!(tree(&outside).is_empty());
}

#[test]
fn lists_entries() {
    for compress in [false, true] {
        let work = tempdir().unwrap();
        let file = write_sample(work.path(), compress);

        let listing = list(&file, &credentials()).unwrap();

        assert_eq!(listing.name, "photos");
        assert!(listing.is_dir);
        let summary: Vec<_> = listing
            .entries
            .iter()
            .map(|e| (e.path.to_string_lossy().replace('\\', "/"), e.kind, e.size))
            .collect();
        assert_eq!(
            summary,
            [
                ("photos".to_string(), EntryKind::Directory, 0),
                ("photos/a.txt".to_string(), EntryKind::File, 5),
                ("photos/sub".to_string(), EntryKind::Directory, 0),
                ("photos/sub/b.txt".to_string(), EntryKind::File, 5),
                ("photos/sub/big.bin".to_string(), EntryKind::File, 300_000),
            ]
        );
    }
}

#[test]
fn lists_a_single_file() {
    let work = tempdir().unwrap();
    let file = work.path().join("doc.timenc");
    fs::write(&file, build_v6(b"hello", "doc.pdf", false, true)).unwrap();

    let listing = list(&file, &credentials()).unwrap();

    assert!(!listing.is_dir);
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].path, Path::new("doc.pdf"));
    assert_eq!(listing.entries[0].size, 5);
}

#[test]
fn listing_with_a_wrong_password_fails() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let wrong = Credentials::new("wrong".to_string(), None);
    assert!(matches!(list(&file, &wrong), Err(Error::DecryptionFailed)));
}

#[test]
fn listing_a_truncated_file_fails() {
    let work = tempdir().unwrap();
    let mut bytes = build_v6(&sample_tar(), "photos", true, false);
    bytes.truncate(bytes.len() - 100);
    let file = work.path().join("cut.timenc");
    fs::write(&file, bytes).unwrap();
    assert!(list(&file, &credentials()).is_err());
}

#[test]
fn extracts_only_the_picked_file() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), true);
    let out = work.path().join("out");

    extract(&file, options(&out), &[PathBuf::from("photos/sub/b.txt")]).unwrap();

    assert_eq!(tree(&out), ["photos", "photos/sub", "photos/sub/b.txt"]);
    assert_eq!(fs::read(out.join("photos/sub/b.txt")).unwrap(), b"bravo");
}

#[test]
fn extracting_a_folder_brings_its_contents() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let out = work.path().join("out");

    extract(&file, options(&out), &[PathBuf::from("photos/sub")]).unwrap();

    assert_eq!(tree(&out), ["photos", "photos/sub", "photos/sub/b.txt", "photos/sub/big.bin"]);
}

#[test]
fn extracting_a_missing_entry_fails_cleanly() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let out = work.path().join("out");

    let result = extract(
        &file,
        options(&out),
        &[PathBuf::from("photos/a.txt"), PathBuf::from("photos/nope.txt")],
    );

    assert!(matches!(result, Err(Error::EntryNotFound(_))), "{result:?}");
    assert!(tree(&out).is_empty(), "left behind: {:?}", tree(&out));
}

#[test]
fn extracting_from_a_single_file() {
    let work = tempdir().unwrap();
    let file = work.path().join("doc.timenc");
    fs::write(&file, build_v6(b"hello", "doc.pdf", false, false)).unwrap();
    let out = work.path().join("out");

    assert!(matches!(
        extract(&file, options(&out), &[PathBuf::from("other.pdf")]),
        Err(Error::EntryNotFound(_))
    ));
    assert!(tree(&out).is_empty());

    extract(&file, options(&out), &[PathBuf::from("doc.pdf")]).unwrap();
    assert_eq!(fs::read(out.join("doc.pdf")).unwrap(), b"hello");
}

#[test]
fn partial_extraction_never_deletes_the_source() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let mut opts = options(&work.path().join("out"));
    opts.delete_source = true;

    let result = extract(&file, opts, &[PathBuf::from("photos/a.txt")]);

    assert!(matches!(result, Err(Error::DeleteSourceWithSelection)));
    assert!(file.exists());
}

#[test]
fn reads_a_file_into_memory() {
    for compress in [false, true] {
        let work = tempdir().unwrap();
        let file = write_sample(work.path(), compress);
        let before = tree(work.path());

        let small = read_file(&file, &credentials(), Path::new("photos/sub/b.txt"), 1024).unwrap();
        assert_eq!(&small[..], b"bravo");
        let large =
            read_file(&file, &credentials(), Path::new("photos/sub/big.bin"), 1 << 20).unwrap();
        assert_eq!(&large[..], &big()[..]);

        // Nothing was written anywhere.
        assert_eq!(tree(work.path()), before);
    }
}

#[test]
fn reading_refuses_too_large_folders_and_missing_files() {
    let work = tempdir().unwrap();
    let file = write_sample(work.path(), false);
    let creds = credentials();

    assert!(matches!(
        read_file(&file, &creds, Path::new("photos/sub/big.bin"), 1000),
        Err(Error::EntryTooLarge { limit: 1000, .. })
    ));
    assert!(matches!(
        read_file(&file, &creds, Path::new("photos/sub"), 1000),
        Err(Error::EntryNotFound(_))
    ));
    assert!(matches!(
        read_file(&file, &creds, Path::new("photos/missing"), 1000),
        Err(Error::EntryNotFound(_))
    ));
}

#[test]
fn reads_a_single_file_payload() {
    let work = tempdir().unwrap();
    let file = work.path().join("doc.timenc");
    let contents = big();
    fs::write(&file, build_v6(&contents, "notes.txt", false, true)).unwrap();

    let read = read_file(&file, &credentials(), Path::new("notes.txt"), 1 << 20).unwrap();
    assert_eq!(&read[..], &contents[..]);
    assert!(matches!(
        read_file(&file, &credentials(), Path::new("notes.txt"), 1000),
        Err(Error::EntryTooLarge { .. })
    ));
}

#[test]
fn credentials_debug_output_redacts_the_password() {
    let debug = format!("{:?}", credentials());
    assert!(!debug.contains(PASSWORD));
}
