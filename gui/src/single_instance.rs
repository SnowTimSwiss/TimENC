//! Keeps one window: a second launch hands its file to the running instance.
//!
//! The running instance listens on a Unix socket in the user's private
//! runtime directory (mode 0700, so only the same user can connect). A new
//! launch first tries to connect; if that works it sends what it was opened
//! for (a `.timenc` path, `--encrypt` plus a path, or nothing, meaning "just
//! come to the front") and exits.
//!
//! Other platforms start a separate window, as there is no runtime directory
//! to put the socket in.

#[cfg(not(unix))]
use crate::paths::OpenRequest;

pub enum Startup {
    /// Run the app. `None` when no socket could be set up (then every launch
    /// gets its own window, which still works).
    Primary(Option<Server>),
    /// Another instance has the request; exit.
    #[cfg_attr(not(unix), allow(dead_code))]
    Forwarded,
}

#[cfg(unix)]
pub use unix::{start, Server};

#[cfg(not(unix))]
pub struct Server;

#[cfg(not(unix))]
pub fn start(_open: Option<&OpenRequest>) -> Startup {
    Startup::Primary(None)
}

#[cfg(not(unix))]
impl Server {
    pub fn serve(self, _on_request: impl Fn(Option<OpenRequest>) + Send + 'static) -> Guard {
        Guard
    }
}

#[cfg(not(unix))]
pub struct Guard;

#[cfg(unix)]
pub use unix::Guard;

#[cfg(unix)]
mod unix {
    use super::Startup;
    use crate::paths::{encrypt_request, is_timenc_file, OpenRequest, ENCRYPT_FLAG};
    use std::ffi::{OsStr, OsString};
    use std::io::{Read, Write};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::time::Duration;

    /// Paths are short; anything longer is not a request from TimENC.
    const MAX_REQUEST: u64 = 16 * 1024;

    pub struct Server {
        listener: UnixListener,
        path: PathBuf,
    }

    /// Removes the socket when the app exits normally.
    pub struct Guard {
        path: PathBuf,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn socket_path() -> Option<PathBuf> {
        let mut dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
        if !dir.is_absolute() {
            return None;
        }
        // Inside Flatpak each instance gets its own runtime directory; this
        // subdirectory is the one all instances of the app share.
        if let Some(app_id) = std::env::var_os("FLATPAK_ID") {
            dir = dir.join("app").join(app_id);
        }
        dir.is_dir().then(|| dir.join("timenc-gui.sock"))
    }

    /// Wire format: the bare path of a `.timenc` file to open, or
    /// `--encrypt`, a NUL byte and the path to encrypt. (A path cannot
    /// contain NUL, so the two can't be confused.)
    fn encode(request: Option<&OpenRequest>) -> Vec<u8> {
        match request {
            None => Vec::new(),
            Some(OpenRequest::Decrypt(path)) => path.as_os_str().as_bytes().to_vec(),
            Some(OpenRequest::Encrypt(path)) => {
                let mut out = ENCRYPT_FLAG.as_bytes().to_vec();
                out.push(0);
                out.extend_from_slice(path.as_os_str().as_bytes());
                out
            }
        }
    }

    /// The other side of `encode`. Checks the path again: anything that is
    /// not an existing file (or folder, for encryption) is dropped.
    fn decode(request: Vec<u8>) -> Option<OpenRequest> {
        if request.is_empty() {
            return None;
        }
        let mut prefix = ENCRYPT_FLAG.as_bytes().to_vec();
        prefix.push(0);
        if let Some(path) = request.strip_prefix(prefix.as_slice()) {
            return encrypt_request(PathBuf::from(OsStr::from_bytes(path)));
        }
        let path = PathBuf::from(OsString::from_vec(request));
        is_timenc_file(&path).then_some(OpenRequest::Decrypt(path))
    }

    pub fn start(open: Option<&OpenRequest>) -> Startup {
        let Some(path) = socket_path() else {
            return Startup::Primary(None);
        };

        if let Ok(mut stream) = UnixStream::connect(&path) {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            return if stream.write_all(&encode(open)).is_ok() {
                Startup::Forwarded
            } else {
                Startup::Primary(None)
            };
        }

        // Nobody is listening: a socket left behind by a crash, or none at all.
        let _ = std::fs::remove_file(&path);
        match UnixListener::bind(&path) {
            Ok(listener) => Startup::Primary(Some(Server { listener, path })),
            Err(_) => Startup::Primary(None),
        }
    }

    impl Server {
        /// Handles requests on a background thread. `on_request` gets what to
        /// open, or `None` for "come to the front".
        pub fn serve(self, on_request: impl Fn(Option<OpenRequest>) + Send + 'static) -> Guard {
            let guard = Guard {
                path: self.path.clone(),
            };
            let listener = self.listener;
            let _ = std::thread::Builder::new()
                .name("timenc-instance".into())
                .spawn(move || {
                    for stream in listener.incoming() {
                        let Ok(stream) = stream else { continue };
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut request = Vec::new();
                        if stream.take(MAX_REQUEST).read_to_end(&mut request).is_err() {
                            continue;
                        }
                        on_request(decode(request));
                    }
                });
            guard
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn requests_survive_the_socket() {
            let dir = tempfile::tempdir().unwrap();
            let plain = dir.path().join("a b.txt");
            let enc = dir.path().join("x.timenc");
            std::fs::write(&plain, b"x").unwrap();
            std::fs::write(&enc, b"x").unwrap();

            for request in [
                OpenRequest::Encrypt(plain.clone()),
                OpenRequest::Encrypt(dir.path().to_path_buf()),
                OpenRequest::Encrypt(enc.clone()),
                OpenRequest::Decrypt(enc.clone()),
            ] {
                assert_eq!(decode(encode(Some(&request))), Some(request));
            }
            assert_eq!(decode(encode(None)), None);
            // Not a .timenc file: a bare path is only ever a decrypt request.
            assert_eq!(decode(encode(Some(&OpenRequest::Decrypt(plain)))), None);
            assert_eq!(decode(b"--encrypt\0/does/not/exist".to_vec()), None);
        }
    }
}
