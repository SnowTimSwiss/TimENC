//! Path helpers shared by the UI and the launch-argument handling.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub fn is_timenc_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("timenc"))
        && path.is_file()
}

/// What a launch (or a second launch handed to the running window) asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenRequest {
    /// "Encrypt with TimENC" from a file manager's context menu.
    Encrypt(PathBuf),
    /// Double-click or "Open with TimENC" on a `.timenc` file.
    Decrypt(PathBuf),
}

/// Flag the context-menu entries pass before the file or folder to encrypt.
pub const ENCRYPT_FLAG: &str = "--encrypt";

/// Reads the launch arguments: `--encrypt <path>` for an existing file or
/// folder, otherwise the first existing `.timenc` file. Anything else is
/// ignored, so a stray argument just opens the normal window.
pub fn parse_launch_args<I>(args: I) -> Option<OpenRequest>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == ENCRYPT_FLAG {
            if let Some(request) = args.next().and_then(|path| encrypt_request(PathBuf::from(path))) {
                return Some(request);
            }
            continue;
        }
        let path = PathBuf::from(arg);
        if is_timenc_file(&path) {
            return Some(OpenRequest::Decrypt(path));
        }
    }
    None
}

/// An encrypt request for `path` if it exists, made absolute so it still
/// points at the same thing when handed to a window with another working
/// directory.
pub fn encrypt_request(path: PathBuf) -> Option<OpenRequest> {
    if !(path.is_file() || path.is_dir()) {
        return None;
    }
    let path = std::path::absolute(&path).unwrap_or(path);
    Some(OpenRequest::Encrypt(path))
}

fn trim_separators(input: &str) -> &str {
    input.trim().trim_end_matches(['/', '\\'])
}

/// `dir/name.ext` -> `dir/name.timenc`; a folder `dir/name` -> `dir/name.timenc`.
pub fn suggest_encrypted_output(input: &str) -> String {
    let norm = trim_separators(input);
    if norm.is_empty() {
        return String::new();
    }
    let name_start = norm.rfind(['/', '\\']).map_or(0, |i| i + 1);
    let name = &norm[name_start..];
    let stem = match name.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < name.len() => &name[..dot],
        _ => name,
    };
    let stem = if stem.is_empty() { "encrypted" } else { stem };
    format!("{}{}.timenc", &norm[..name_start], stem)
}

/// The folder an encrypted file sits in, as the default output folder.
pub fn suggest_decrypted_output(input: &str) -> String {
    let norm = trim_separators(input);
    if norm.is_empty() {
        return String::new();
    }
    match norm.rfind(['/', '\\']) {
        Some(0) => "/".to_string(),
        Some(i) => norm[..i].to_string(),
        None => ".".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_output_names() {
        assert_eq!(
            suggest_encrypted_output("/home/a/doc.pdf"),
            "/home/a/doc.timenc"
        );
        assert_eq!(
            suggest_encrypted_output("/home/a/photos/"),
            "/home/a/photos.timenc"
        );
        assert_eq!(
            suggest_encrypted_output("/home/a/archive.tar.gz"),
            "/home/a/archive.tar.timenc"
        );
        assert_eq!(
            suggest_encrypted_output("/home/a/.bashrc"),
            "/home/a/.bashrc.timenc"
        );
        assert_eq!(
            suggest_encrypted_output(r"C:\Users\a\x.txt"),
            r"C:\Users\a\x.timenc"
        );
        assert_eq!(suggest_encrypted_output("file"), "file.timenc");
        assert_eq!(suggest_encrypted_output("  "), "");
    }

    #[test]
    fn launch_args() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("doc.pdf");
        let enc = dir.path().join("doc.timenc");
        std::fs::write(&plain, b"x").unwrap();
        std::fs::write(&enc, b"x").unwrap();
        let args = |list: &[&std::ffi::OsStr]| {
            parse_launch_args(list.iter().map(|a| a.to_os_string()))
        };

        assert_eq!(args(&[enc.as_os_str()]), Some(OpenRequest::Decrypt(enc.clone())));
        assert_eq!(args(&[plain.as_os_str()]), None);
        assert_eq!(
            args(&["--encrypt".as_ref(), plain.as_os_str()]),
            Some(OpenRequest::Encrypt(plain.clone()))
        );
        assert_eq!(
            args(&["--encrypt".as_ref(), dir.path().as_os_str()]),
            Some(OpenRequest::Encrypt(dir.path().to_path_buf()))
        );
        // A .timenc file can be encrypted again when asked explicitly.
        assert_eq!(
            args(&["--encrypt".as_ref(), enc.as_os_str()]),
            Some(OpenRequest::Encrypt(enc.clone()))
        );
        let missing = dir.path().join("missing");
        assert_eq!(args(&["--encrypt".as_ref(), missing.as_os_str()]), None);
        assert_eq!(args(&["--encrypt".as_ref()]), None);
        assert_eq!(
            args(&["--encrypt".as_ref(), missing.as_os_str(), enc.as_os_str()]),
            Some(OpenRequest::Decrypt(enc.clone()))
        );
    }

    #[test]
    fn decrypted_output_folders() {
        assert_eq!(suggest_decrypted_output("/home/a/x.timenc"), "/home/a");
        assert_eq!(suggest_decrypted_output("/x.timenc"), "/");
        assert_eq!(suggest_decrypted_output("x.timenc"), ".");
        assert_eq!(suggest_decrypted_output(r"C:\a\x.timenc"), r"C:\a");
    }
}
