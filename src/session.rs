//! Working inside an encrypted file: take single files out, put changes back.
//!
//! The file format is unchanged. A change rewrites the whole file next to the
//! original, verifies it and only then renames it over the original, so a crash
//! leaves either the old or the new version, never a mix. Nothing but the files
//! asked for with [`Session::extract_file`] is ever written out in plaintext.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tempfile::NamedTempFile;

use crate::archive::{
    check_entry, has_unsafe_path_components, stream_payload, Credentials, Entry, EntryKind,
    PayloadInfo,
};
use crate::error::{Error, Result};
use crate::format::{self, sanitize_output_name};
use crate::operations::{
    read_keyfile, sync_dir, verify_encrypted_file, CountingWriter, HashingWriter,
};
use crate::{crypto, KdfProfile};

const IO_BUFFER: usize = 1024 * 1024;

/// One modification of the contents. Paths are as [`Session::entries`] lists
/// them.
#[derive(Debug, Clone)]
pub enum Change {
    /// Creates or replaces the file at `path` with the contents of `source`.
    Write { path: PathBuf, source: PathBuf },
    /// Adds an empty folder.
    CreateDir { path: PathBuf },
    /// Removes an entry, and for a folder everything in it.
    Remove { path: PathBuf },
}

/// Size and modification time, to notice that someone else wrote the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp(u64, Option<SystemTime>);

impl Stamp {
    fn of(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self(meta.len(), meta.modified().ok()))
    }
}

/// An encrypted file that is being worked in.
#[derive(Debug)]
pub struct Session {
    path: PathBuf,
    credentials: Credentials,
    is_dir: bool,
    name: String,
    entries: Vec<Entry>,
    stamp: Stamp,
}

impl Session {
    /// Reads and authenticates the whole file and remembers what is in it.
    pub fn open(path: &Path, credentials: Credentials) -> Result<Self> {
        // Through a symlink, so that saving replaces the file and not the link.
        let path = fs::canonicalize(path).map_err(|_| Error::FileNotFound {
            path: path.to_string_lossy().to_string(),
        })?;
        let stamp = Stamp::of(&path)?;
        let listing = crate::archive::list(&path, &credentials)?;
        Ok(Self {
            path,
            credentials,
            is_dir: listing.is_dir,
            name: listing.name,
            entries: listing.entries,
            stamp,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// False if the encrypted file holds a single file, which can be edited
    /// but not joined by others.
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Writes one file to `dest`, which must not exist yet and is readable by
    /// its owner only. Removed again if the encrypted file fails to verify.
    pub fn extract_file(&self, entry: &Path, dest: &Path) -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(dest)?;

        let result = stream_payload(
            &self.path,
            &self.credentials.password,
            self.credentials.keyfile_path.as_deref(),
            |info, reader| {
                if !info.is_dir {
                    if entry != Path::new(sanitize_output_name(&info.name)?) {
                        return Ok(false);
                    }
                    io::copy(reader, &mut out)?;
                    return Ok(true);
                }
                let mut archive = tar::Archive::new(reader);
                for item in archive.entries()? {
                    let mut item = item?;
                    let Some((path, kind)) = check_entry(&item)? else {
                        continue;
                    };
                    if path == entry && kind == EntryKind::File {
                        io::copy(&mut item, &mut out)?;
                        return Ok(true);
                    }
                }
                Ok(false)
            },
        )
        .and_then(|found| {
            found
                .then_some(())
                .ok_or_else(|| Error::EntryNotFound(entry.display().to_string()))
        });
        drop(out);
        if result.is_err() {
            let _ = fs::remove_file(dest);
        }
        result
    }

    /// Applies `changes` and saves. On any error the encrypted file is left
    /// exactly as it was.
    pub fn apply(&mut self, changes: &[Change]) -> Result<()> {
        if Stamp::of(&self.path)? != self.stamp {
            return Err(Error::ChangedOnDisk);
        }
        self.check_changes(changes)?;

        // Both passes below must produce the same bytes, so they share a clock.
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        // v6 records the payload length ahead of the payload, so the new
        // archive is built once just to measure it.
        let (settings, (counter, _)) = self.rewrite(changes, now, |_, compressed| {
            Ok(Payload::new(CountingWriter::default(), compressed)?)
        })?;
        let payload_len = counter.count;

        let keyfile = self
            .credentials
            .keyfile_path
            .as_deref()
            .map(read_keyfile)
            .transpose()?;
        let salt = crypto::generate_salt();
        let keys = format::v6::derive_file_keys(
            self.credentials.password.as_bytes(),
            keyfile.as_ref().map(|k| k.as_slice()),
            &salt,
            settings.kdf,
        )?;
        let metadata = format::v6::Metadata::new(
            self.name.clone(),
            self.is_dir,
            settings.compressed,
            payload_len,
        );

        let parent = self
            .path
            .parent()
            .ok_or_else(|| Error::Io("the file has no parent folder".into()))?;
        let temp = NamedTempFile::new_in(parent)?;
        let encryptor = format::v6::EncryptWriter::new(
            BufWriter::with_capacity(IO_BUFFER, temp.as_file().try_clone()?),
            salt,
            settings.kdf,
            &metadata,
            &keys,
            settings.padded,
        )?;
        let header = encryptor.header().clone();

        let mut encryptor = Some(encryptor);
        let (_, (hashing, entries)) = self.rewrite(changes, now, |_, compressed| {
            let encryptor = encryptor.take().ok_or(Error::SourceChanged)?;
            Ok(Payload::new(
                HashingWriter::new(encryptor, true),
                compressed,
            )?)
        })?;
        let (encryptor, hash) = hashing.into_parts();
        encryptor
            .finish()
            .map_err(|e| match e {
                Error::PayloadLengthMismatch { .. } => Error::SourceChanged,
                other => other,
            })?
            .into_inner()
            .map_err(|e| e.into_error())?;

        temp.as_file()
            .set_permissions(fs::metadata(&self.path)?.permissions())?;
        temp.as_file().sync_all()?;
        verify_encrypted_file(
            temp.path(),
            &header,
            &metadata,
            &keys,
            &hash.unwrap_or_default(),
        )
        .map_err(|e| Error::VerificationFailed(e.to_string()))?;

        if Stamp::of(&self.path)? != self.stamp {
            return Err(Error::ChangedOnDisk);
        }
        temp.persist(&self.path).map_err(|e| Error::from(e.error))?;
        sync_dir(parent);
        self.stamp = Stamp::of(&self.path)?;
        self.entries = entries;
        Ok(())
    }

    fn kind_of(&self, path: &Path) -> Option<EntryKind> {
        self.entries.iter().find(|e| e.path == path).map(|e| e.kind)
    }

    /// Refuses changes that would produce an archive that cannot be unpacked.
    fn check_changes(&self, changes: &[Change]) -> Result<()> {
        let refuse = |path: &Path| Error::UnsafeArchiveEntry(path.display().to_string());
        let root = PathBuf::from(&self.name);
        for change in changes {
            let (Change::Write { path, .. } | Change::CreateDir { path } | Change::Remove { path }) =
                change;
            if has_unsafe_path_components(path) {
                return Err(Error::PathTraversal);
            }
            if !self.is_dir {
                let only_file = self.entries.first().map(|e| e.path.as_path());
                if !matches!(change, Change::Write { .. }) || only_file != Some(path) {
                    return Err(refuse(path));
                }
                continue;
            }
            if !path.starts_with(&root) || *path == root {
                return Err(refuse(path));
            }
            // Nothing may be placed under a file or a link.
            let under_non_folder = path.ancestors().skip(1).any(|parent| {
                matches!(
                    self.kind_of(parent),
                    Some(EntryKind::File | EntryKind::Symlink)
                )
            });
            let allowed = match change {
                Change::Write { .. } => {
                    matches!(self.kind_of(path), None | Some(EntryKind::File))
                }
                Change::CreateDir { .. } => self.kind_of(path).is_none(),
                Change::Remove { .. } => true,
            };
            if under_non_folder || !allowed {
                return Err(refuse(path));
            }
        }
        Ok(())
    }

    /// Streams the current contents, with `changes` applied, into the writer
    /// `make` returns.
    fn rewrite<W: Write>(
        &self,
        changes: &[Change],
        now: u64,
        make: impl FnOnce(&PayloadInfo, bool) -> Result<Payload<W>>,
    ) -> Result<(Settings, (W, Vec<Entry>))> {
        stream_payload(
            &self.path,
            &self.credentials.password,
            self.credentials.keyfile_path.as_deref(),
            |info, reader| {
                let settings = Settings::of(info, &self.path)?;
                let mut out = make(info, settings.compressed)?;
                let entries = if info.is_dir {
                    write_folder(reader, changes, now, &mut out)?
                } else {
                    write_single(reader, changes, &info.name, &mut out)?
                };
                Ok((settings, (out.finish()?, entries)))
            },
        )
    }
}

/// How the file was written, to write it the same way again.
struct Settings {
    compressed: bool,
    padded: bool,
    kdf: crate::KdfParams,
}

impl Settings {
    fn of(info: &PayloadInfo, path: &Path) -> Result<Self> {
        match &info.v6 {
            Some(v6) => {
                // Padding is not recorded; it shows as more ciphertext than the
                // payload needs.
                let data = fs::metadata(path)?.len().saturating_sub(v6.data_start);
                let chunks = data / format::ENC_CHUNK_SIZE as u64 + 1;
                let plain = data.saturating_sub(chunks * crypto::TAG_SIZE as u64);
                Ok(Self {
                    compressed: v6.compressed,
                    padded: plain > v6.payload_len,
                    kdf: v6.kdf,
                })
            }
            // Older formats are saved in the current one.
            None => Ok(Self {
                compressed: info.compressed,
                padded: false,
                kdf: KdfProfile::Balanced.params(),
            }),
        }
    }
}

/// The payload writer, with or without compression.
enum Payload<W: Write> {
    Plain(W),
    Compressed(zstd::stream::write::Encoder<'static, W>),
}

impl<W: Write> Payload<W> {
    fn new(out: W, compressed: bool) -> io::Result<Self> {
        if !compressed {
            return Ok(Self::Plain(out));
        }
        let mut encoder = zstd::stream::write::Encoder::new(out, 0)?;
        // Same settings in the measuring and the writing pass.
        encoder.multithread(crypto::worker_threads() as u32)?;
        Ok(Self::Compressed(encoder))
    }

    fn finish(self) -> io::Result<W> {
        match self {
            Self::Plain(out) => Ok(out),
            Self::Compressed(encoder) => encoder.finish(),
        }
    }
}

impl<W: Write> Write for Payload<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(out) => out.write(buf),
            Self::Compressed(out) => out.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(out) => out.flush(),
            Self::Compressed(out) => out.flush(),
        }
    }
}

fn write_single(
    reader: &mut dyn Read,
    changes: &[Change],
    name: &str,
    out: &mut dyn Write,
) -> Result<Vec<Entry>> {
    let size = match changes.last() {
        Some(Change::Write { source, .. }) => io::copy(&mut File::open(source)?, out)?,
        _ => io::copy(reader, out)?,
    };
    Ok(vec![Entry {
        path: PathBuf::from(sanitize_output_name(name)?),
        kind: EntryKind::File,
        size,
    }])
}

fn mtime_of(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// A tar header for a new entry.
fn new_header(kind: tar::EntryType, mode: u32, size: u64, mtime: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(kind);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_size(size);
    header.set_mtime(mtime);
    header
}

/// Appends the file at `source` as `path`, keeping `header` apart from size and
/// time.
fn append_file<W: Write>(
    builder: &mut tar::Builder<W>,
    mut header: tar::Header,
    path: &Path,
    source: &Path,
) -> Result<u64> {
    let file = File::open(source)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::UnsafeArchiveEntry(source.display().to_string()));
    }
    header.set_size(meta.len());
    header.set_mtime(mtime_of(&meta));
    let mut limited = file.take(meta.len());
    builder.append_data(&mut header, path, &mut limited)?;
    // A file that shrank would leave the archive short of what the header says.
    if limited.limit() != 0 {
        return Err(Error::SourceChanged);
    }
    Ok(meta.len())
}

fn write_folder(
    reader: &mut dyn Read,
    changes: &[Change],
    now: u64,
    out: &mut dyn Write,
) -> Result<Vec<Entry>> {
    let mut builder = tar::Builder::new(out);
    let mut entries = Vec::new();
    // Changes that have found their entry in the old archive.
    let mut done = vec![false; changes.len()];

    let mut archive = tar::Archive::new(reader);
    for item in archive.entries()? {
        let mut item = item?;
        let Some((path, kind)) = check_entry(&item)? else {
            continue;
        };
        let removed = changes
            .iter()
            .any(|c| matches!(c, Change::Remove { path: gone } if path.starts_with(gone)));
        if removed {
            continue;
        }
        let replacement = changes.iter().enumerate().rev().find_map(|(i, c)| match c {
            Change::Write { path: p, source } if *p == path => Some((i, source)),
            _ => None,
        });

        let mut header = item.header().clone();
        let size = if let Some((index, source)) = replacement {
            done[index] = true;
            append_file(&mut builder, header, &path, source)?
        } else if kind == EntryKind::Symlink {
            let target = item.link_name()?.ok_or(Error::InvalidFormat)?.into_owned();
            builder.append_link(&mut header, &path, target)?;
            0
        } else {
            let size = item.size();
            header.set_size(size);
            builder.append_data(&mut header, &path, &mut item)?;
            if kind == EntryKind::File {
                size
            } else {
                0
            }
        };
        entries.push(Entry { path, kind, size });
    }

    for (change, done) in changes.iter().zip(done) {
        let (path, kind, size) = match change {
            Change::Write { path, source } if !done => {
                // Written twice in one batch: only once into the archive.
                if entries.iter().any(|e| e.path == *path) {
                    continue;
                }
                let header = new_header(tar::EntryType::Regular, 0o644, 0, 0);
                let size = append_file(&mut builder, header, path, source)?;
                (path, EntryKind::File, size)
            }
            Change::CreateDir { path } => {
                let mut header = new_header(tar::EntryType::Directory, 0o755, 0, now);
                builder.append_data(&mut header, path, io::empty())?;
                (path, EntryKind::Directory, 0)
            }
            _ => continue,
        };
        entries.push(Entry {
            path: path.clone(),
            kind,
            size,
        });
    }
    builder.finish()?;
    Ok(entries)
}
