//! Runs encryption, decryption and keyfile generation off the UI thread.
//!
//! Argon2id alone takes around a second (several in paranoid mode), so every
//! operation runs on its own thread. The UI polls the result channel once per
//! frame, and the worker wakes the UI when it is done; nothing repaints in a
//! loop while waiting.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use timenc::{Credentials, DecryptOptions, EncryptOptions, Listing};
use zeroize::{Zeroize, Zeroizing};

/// Largest file the preview reads into memory.
pub const PREVIEW_LIMIT: u64 = 1024 * 1024;

pub enum Job {
    Encrypt {
        input: PathBuf,
        options: EncryptOptions,
    },
    Decrypt {
        input: PathBuf,
        options: DecryptOptions,
    },
    Keyfile {
        output: PathBuf,
    },
    /// Show what is inside an encrypted file.
    List {
        input: PathBuf,
        credentials: Credentials,
    },
    /// Decrypt only the picked entries.
    Extract {
        input: PathBuf,
        options: DecryptOptions,
        entries: Vec<PathBuf>,
    },
    /// Read one file into memory for the preview.
    Preview {
        input: PathBuf,
        credentials: Credentials,
        entry: PathBuf,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JobKind {
    Encrypt,
    Decrypt,
    Keyfile,
    List,
    Extract,
    Preview,
}

pub enum Outcome {
    Success {
        path: PathBuf,
        /// Set when a decrypted file used a pre-v6 format.
        legacy_version: Option<u8>,
    },
    Listing {
        /// The encrypted file the listing belongs to.
        input: PathBuf,
        listing: Listing,
    },
    Preview {
        entry: PathBuf,
        /// Wiped when the preview is closed.
        data: Zeroizing<Vec<u8>>,
    },
    Failure(String),
}

pub struct Running {
    pub kind: JobKind,
    receiver: Receiver<Outcome>,
}

pub enum Poll {
    Pending,
    Done(Outcome),
    /// The worker thread went away without reporting (it panicked).
    Lost,
}

impl Running {
    pub fn poll(&self) -> Poll {
        match self.receiver.try_recv() {
            Ok(outcome) => Poll::Done(outcome),
            Err(TryRecvError::Empty) => Poll::Pending,
            Err(TryRecvError::Disconnected) => Poll::Lost,
        }
    }
}

/// Starts `job` on a new thread; `wake` is called once it has finished.
pub fn spawn(job: Job, wake: impl FnOnce() + Send + 'static) -> Running {
    let kind = match &job {
        Job::Encrypt { .. } => JobKind::Encrypt,
        Job::Decrypt { .. } => JobKind::Decrypt,
        Job::Keyfile { .. } => JobKind::Keyfile,
        Job::List { .. } => JobKind::List,
        Job::Extract { .. } => JobKind::Extract,
        Job::Preview { .. } => JobKind::Preview,
    };
    let (sender, receiver) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name("timenc-worker".into())
        .spawn(move || {
            let outcome = run(job);
            let _ = sender.send(outcome);
            wake();
        });
    if let Err(e) = spawned {
        // Report it through the same channel the UI is already watching.
        let (sender, failed) = mpsc::channel();
        let _ = sender.send(Outcome::Failure(e.to_string()));
        return Running {
            kind,
            receiver: failed,
        };
    }
    Running { kind, receiver }
}

fn run(job: Job) -> Outcome {
    match job {
        Job::Encrypt { input, options } => outcome(timenc::encrypt(&input, options), None),
        Job::Decrypt { input, options } => decrypt(input, options),
        Job::Keyfile { output } => outcome(timenc::generate_keyfile(&output), None),
        Job::List { input, credentials } => {
            let result = retry_trimmed(&credentials.password, |password| {
                let attempt = Credentials::new(password, credentials.keyfile_path.clone());
                timenc::list(&input, &attempt)
            });
            match result {
                Ok(listing) => Outcome::Listing { input, listing },
                Err(e) => Outcome::Failure(e.to_string()),
            }
        }
        Job::Extract {
            input,
            options,
            entries,
        } => {
            let result = retry_trimmed(&options.password, |password| {
                let mut attempt = options.clone();
                attempt.password.zeroize();
                attempt.password = password;
                timenc::extract(&input, attempt, &entries)
            });
            outcome(result, None)
        }
        Job::Preview {
            input,
            credentials,
            entry,
        } => {
            let result = retry_trimmed(&credentials.password, |password| {
                let attempt = Credentials::new(password, credentials.keyfile_path.clone());
                timenc::read_file(&input, &attempt, &entry, PREVIEW_LIMIT)
            });
            match result {
                Ok(data) => Outcome::Preview { entry, data },
                Err(e) => Outcome::Failure(e.to_string()),
            }
        }
    }
}

/// Earlier GUI versions trimmed whitespace off the password, so a file
/// encrypted there with a password like "secret " was really encrypted with
/// "secret". Keep those files readable by retrying trimmed.
pub(crate) fn retry_trimmed<T>(
    password: &str,
    mut attempt: impl FnMut(String) -> timenc::Result<T>,
) -> timenc::Result<T> {
    let result = attempt(password.to_string());
    if matches!(result, Err(timenc::Error::DecryptionFailed)) && password != password.trim() {
        return attempt(password.trim().to_string());
    }
    result
}

fn outcome(result: timenc::Result<PathBuf>, legacy_version: Option<u8>) -> Outcome {
    match result {
        Ok(path) => Outcome::Success {
            path,
            legacy_version,
        },
        Err(e) => Outcome::Failure(e.to_string()),
    }
}

fn decrypt(input: PathBuf, options: DecryptOptions) -> Outcome {
    // Checked up front: the file may be deleted by the decryption itself.
    let legacy_version = timenc::operations::file_format_version(&input)
        .ok()
        .filter(|version| timenc::operations::is_legacy_version(*version));

    // Earlier GUI versions trimmed whitespace off the password, so a file
    // encrypted there with a password like "secret " was really encrypted with
    // "secret". Keep those files readable by retrying trimmed.
    let trimmed_retry = (options.password != options.password.trim()).then(|| {
        let mut retry = options.clone();
        let trimmed = retry.password.trim().to_string();
        retry.password.zeroize();
        retry.password = trimmed;
        retry
    });

    let mut result = timenc::decrypt(&input, options);
    if let (Err(timenc::Error::DecryptionFailed), Some(retry)) = (&result, trimmed_retry) {
        result = timenc::decrypt(&input, retry);
    }
    outcome(result, legacy_version)
}
