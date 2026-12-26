//! Editing the contents of an encrypted file in place.

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use timenc::{
    decrypt, encrypt, Change, Credentials, DecryptOptions, EncryptOptions, Error, Session,
};

const PASSWORD: &str = "correct horse";

fn creds() -> Credentials {
    Credentials::new(PASSWORD.into(), None)
}

/// An encrypted folder `docs` with a small file, a big one and a subfolder.
fn archive(compress: bool, pad: bool) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let docs = dir.path().join("docs");
    fs::create_dir_all(docs.join("sub")).unwrap();
    fs::write(docs.join("a.txt"), "alpha").unwrap();
    fs::write(docs.join("sub/big.bin"), vec![7u8; 300_000]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", docs.join("link")).unwrap();
    let out = dir.path().join("docs.timenc");
    let mut options = EncryptOptions::new(PASSWORD.into(), out.clone());
    options.compress = compress;
    options.pad = pad;
    encrypt(&docs, options).unwrap();
    (dir, out)
}

fn unpack(file: &Path) -> TempDir {
    let out = TempDir::new().unwrap();
    let options = DecryptOptions {
        password: PASSWORD.into(),
        keyfile_path: None,
        output_dir: out.path().into(),
        delete_source: false,
    };
    decrypt(file, options).unwrap();
    out
}

#[test]
fn changes_are_saved_and_everything_else_is_kept() {
    for (compress, pad) in [(false, false), (true, false), (false, true)] {
        let (dir, file) = archive(compress, pad);
        let new = dir.path().join("new");
        fs::write(&new, "beta, longer than before").unwrap();
        let long = format!("docs/sub/{}.txt", "n".repeat(150));

        let mut session = Session::open(&file, creds()).unwrap();
        session
            .apply(&[
                Change::Write {
                    path: "docs/a.txt".into(),
                    source: new.clone(),
                },
                Change::CreateDir {
                    path: "docs/empty".into(),
                },
                Change::Write {
                    path: long.clone().into(),
                    source: new.clone(),
                },
            ])
            .unwrap();

        let out = unpack(&file);
        let root = out.path().join("docs");
        assert_eq!(
            fs::read(root.join("a.txt")).unwrap(),
            fs::read(&new).unwrap()
        );
        assert_eq!(
            fs::read(root.join("sub/big.bin")).unwrap(),
            vec![7u8; 300_000]
        );
        assert!(root.join("empty").is_dir());
        assert!(out.path().join(&long).is_file());
        #[cfg(unix)]
        assert_eq!(
            fs::read_link(root.join("link")).unwrap(),
            Path::new("a.txt")
        );

        session
            .apply(&[Change::Remove {
                path: "docs/sub".into(),
            }])
            .unwrap();
        assert!(!unpack(&file).path().join("docs/sub").exists());
        assert!(session
            .entries()
            .iter()
            .all(|e| !e.path.starts_with("docs/sub")));
    }
}

#[test]
fn one_file_can_be_taken_out() {
    let (dir, file) = archive(false, false);
    let session = Session::open(&file, creds()).unwrap();
    let dest = dir.path().join("taken");
    session
        .extract_file(Path::new("docs/a.txt"), &dest)
        .unwrap();
    assert_eq!(fs::read_to_string(&dest).unwrap(), "alpha");

    let missing = dir.path().join("missing");
    assert!(session
        .extract_file(Path::new("docs/nope"), &missing)
        .is_err());
    assert!(!missing.exists());
}

#[test]
fn a_refused_or_failed_save_leaves_the_file_alone() {
    let (dir, file) = archive(false, false);
    let new = dir.path().join("new");
    fs::write(&new, "x").unwrap();
    let before = fs::read(&file).unwrap();
    let mut session = Session::open(&file, creds()).unwrap();
    for path in ["../out", "other/a", "docs", "docs/a.txt/inside", "docs/sub"] {
        let change = Change::Write {
            path: path.into(),
            source: new.clone(),
        };
        assert!(session.apply(&[change]).is_err(), "{path}");
    }
    let gone = Change::Write {
        path: "docs/a.txt".into(),
        source: dir.path().join("does-not-exist"),
    };
    assert!(session.apply(&[gone]).is_err());
    assert_eq!(fs::read(&file).unwrap(), before);
    // No temporary file left behind: docs, docs.timenc and new.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
}

#[test]
fn a_file_changed_by_someone_else_is_not_overwritten() {
    let (_dir, file) = archive(false, false);
    let mut session = Session::open(&file, creds()).unwrap();
    let mut other = fs::read(&file).unwrap();
    other.push(0);
    fs::write(&file, &other).unwrap();
    let change = Change::CreateDir {
        path: "docs/more".into(),
    };
    assert!(matches!(
        session.apply(&[change]),
        Err(Error::ChangedOnDisk)
    ));
    assert_eq!(fs::read(&file).unwrap(), other);
}

#[test]
fn a_single_file_can_be_edited() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("note.txt");
    fs::write(&input, "old").unwrap();
    let file = dir.path().join("note.timenc");
    encrypt(&input, EncryptOptions::new(PASSWORD.into(), file.clone())).unwrap();
    fs::write(&input, "new text").unwrap();

    let mut session = Session::open(&file, creds()).unwrap();
    assert!(session
        .apply(&[Change::CreateDir {
            path: "folder".into()
        }])
        .is_err());
    session
        .apply(&[Change::Write {
            path: "note.txt".into(),
            source: input,
        }])
        .unwrap();
    assert_eq!(
        fs::read_to_string(unpack(&file).path().join("note.txt")).unwrap(),
        "new text"
    );
}
