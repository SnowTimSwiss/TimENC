//! Streaming access to what is inside a `.timenc` file: listing it, extracting
//! some or all of it, and reading a single file into memory.
//!
//! The decryptor runs on a helper thread and hands its plaintext through a
//! small in-memory pipe to whatever consumes it here (the tar reader, or a
//! plain copy for a single file). Nothing is staged on disk as a whole: a
//! folder is unpacked entry by entry as the data arrives.
//!
//! That is safe because the decryptor only ever passes on chunks whose
//! authentication tag has verified, and each chunk is bound to its position.
//! What it cannot know until the end is whether the stream is complete, so
//! every operation here reads the payload to the very end and only reports
//! success (and only then makes its output visible) once the decryptor has
//! confirmed the final chunk.

use crate::error::{Error, Result};
use crate::format::{self, Header};
use crate::operations::read_keyfile;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use zeroize::{Zeroize, Zeroizing};

/// Blocks in flight between the decryptor and the consumer. The decryptor
/// writes one block per 64 KiB chunk, so this bounds the pipe to about 1 MiB.
const PIPE_DEPTH: usize = 16;

/// Password and keyfile for operations that write nothing to disk.
#[derive(Clone)]
pub struct Credentials {
    /// Wiped from memory when dropped.
    pub password: String,
    pub keyfile_path: Option<PathBuf>,
}

impl Credentials {
    pub fn new(password: String, keyfile_path: Option<PathBuf>) -> Self {
        Self {
            password,
            keyfile_path,
        }
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("password", &"<redacted>")
            .field("keyfile_path", &self.keyfile_path)
            .finish()
    }
}

/// What kind of thing an archive entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

/// One entry of an encrypted file, as [`list`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path inside the archive, starting with the folder that was encrypted
    /// (or the file name, for an encrypted single file). Pass it to
    /// [`crate::operations::extract`] or [`read_file`] as it is.
    pub path: PathBuf,
    pub kind: EntryKind,
    /// Size in bytes; 0 for folders and links.
    pub size: u64,
}

/// The contents of an encrypted file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// Name of the file or folder that was encrypted.
    pub name: String,
    pub is_dir: bool,
    pub entries: Vec<Entry>,
}

// ----- the pipe between decryptor and consumer -------------------------------

/// The decryptor's end of the pipe. Every block is wiped when the consumer
/// is done with it.
struct PipeWriter {
    sender: SyncSender<Zeroizing<Vec<u8>>>,
    /// Set when the consumer hung up, which it only does after failing.
    hung_up: bool,
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // The consumer only hangs up when it has failed; stop decrypting then.
        if self.sender.send(Zeroizing::new(buf.to_vec())).is_err() {
            self.hung_up = true;
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The consumer's end. Reports end of file once the decryptor has stopped,
/// whether it finished or failed: which of the two it was comes from the
/// decryptor's own result, never from here.
struct PipeReader {
    receiver: Receiver<Zeroizing<Vec<u8>>>,
    block: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos == self.block.len() {
            match self.receiver.recv() {
                // Replacing the block drops (and wipes) the previous one.
                Ok(block) => {
                    self.block = block;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.block.len() - self.pos);
        buf[..n].copy_from_slice(&self.block[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

// ----- opening the payload ---------------------------------------------------

/// What the metadata says about the payload.
pub(crate) struct PayloadInfo {
    pub name: String,
    pub is_dir: bool,
    pub compressed: bool,
    /// Set for current-format files only.
    pub v6: Option<V6Info>,
}

pub(crate) struct V6Info {
    pub compressed: bool,
    pub kdf: crate::KdfParams,
    pub payload_len: u64,
    /// Offset of the first data chunk.
    pub data_start: u64,
}

/// A parsed file, ready to have its payload decrypted.
enum Source {
    V3(Header),
    V4(format::v4::Header),
    V6(
        format::v6::Header,
        format::v6::Metadata,
        format::v6::FileKeys,
    ),
}

impl Source {
    /// Reads the header (and the metadata, where there is any) from `file`,
    /// which is left at the start of the payload. For v6 this is also where a
    /// wrong password or keyfile is rejected, before anything is decrypted.
    fn open(
        file: &mut File,
        password: &[u8],
        keyfile: Option<&[u8]>,
    ) -> Result<(Self, PayloadInfo, bool)> {
        let mut prefix = [0u8; 7];
        file.read_exact(&mut prefix)
            .map_err(|_| Error::InvalidFormat)?;
        if &prefix[0..6] != crate::crypto::MAGIC {
            return Err(Error::InvalidFormat);
        }
        let version = prefix[6];
        file.seek(io::SeekFrom::Start(0))?;

        match version {
            3 => {
                let (header, _) = Header::read_from(file)?;
                let info = PayloadInfo {
                    name: header.original_name.clone(),
                    is_dir: header.is_dir,
                    compressed: false,
                    v6: None,
                };
                Ok((Source::V3(header), info, false))
            }
            4 | 5 => {
                let (header, _) = format::v4::Header::read_from(file)?;
                let mut encrypted_metadata = vec![0u8; header.metadata_len as usize];
                file.read_exact(&mut encrypted_metadata)?;
                let metadata =
                    format::v4::decrypt_metadata(&encrypted_metadata, &header, password, keyfile)?;
                let info = PayloadInfo {
                    name: metadata.original_name,
                    is_dir: metadata.is_dir,
                    compressed: metadata.compressed,
                    v6: None,
                };
                Ok((Source::V4(header), info, metadata.compressed))
            }
            6 => {
                let (header, _) = format::v6::Header::read_from(file)?;
                let keys =
                    format::v6::derive_file_keys(password, keyfile, &header.salt, header.kdf)?;
                // Rejects a wrong password or keyfile before any ciphertext is
                // touched, and pins the file to exactly one key.
                header.verify_commitment(&keys)?;
                let mut encrypted_metadata = vec![0u8; header.metadata_len as usize];
                file.read_exact(&mut encrypted_metadata)?;
                let metadata = format::v6::decrypt_metadata(&encrypted_metadata, &header, &keys)?;
                let info = PayloadInfo {
                    name: metadata.original_name.clone(),
                    is_dir: metadata.is_dir,
                    compressed: metadata.compressed,
                    v6: Some(V6Info {
                        compressed: metadata.compressed,
                        kdf: header.kdf,
                        payload_len: metadata.payload_len,
                        data_start: format::v6::HEADER_LEN as u64 + u64::from(header.metadata_len),
                    }),
                };
                let compressed = metadata.compressed;
                Ok((Source::V6(header, metadata, keys), info, compressed))
            }
            _ => Err(Error::UnsupportedVersion { version }),
        }
    }

    fn decrypt<W: Write>(
        self,
        input: &mut File,
        output: &mut W,
        password: &[u8],
        keyfile: Option<&[u8]>,
    ) -> Result<()> {
        match self {
            Source::V3(header) => {
                format::v3::decrypt_streaming(input, output, &header, password, keyfile)
            }
            Source::V4(header) => {
                format::v4::decrypt_streaming(input, output, &header, password, keyfile)
            }
            Source::V6(header, metadata, keys) => {
                format::v6::decrypt_streaming(input, output, &header, &metadata, &keys)
            }
        }
    }
}

/// Decrypts the payload of `input_path` and hands it, decompressed, to
/// `consume` as a stream.
///
/// Whatever `consume` leaves unread is read and discarded, so the whole file
/// is always authenticated. The result is `consume`'s value only if the
/// decryptor confirmed the complete, untampered stream; otherwise its error.
/// Callers must not make anything visible before this returns `Ok`.
pub(crate) fn stream_payload<T>(
    input_path: &Path,
    password: &str,
    keyfile_path: Option<&Path>,
    consume: impl FnOnce(&PayloadInfo, &mut dyn Read) -> Result<T>,
) -> Result<T> {
    if !input_path.exists() {
        return Err(Error::FileNotFound {
            path: input_path.to_string_lossy().to_string(),
        });
    }
    let mut file = File::open(input_path)?;
    let keyfile = keyfile_path.map(read_keyfile).transpose()?;
    let keyfile = keyfile.as_ref().map(|bytes| bytes.as_slice());
    let password = password.as_bytes();

    let (source, info, compressed) = Source::open(&mut file, password, keyfile)?;

    std::thread::scope(|scope| {
        let (sender, receiver) = sync_channel(PIPE_DEPTH);
        let producer = std::thread::Builder::new()
            .name("timenc-decrypt".into())
            .spawn_scoped(scope, move || {
                let mut pipe = PipeWriter {
                    sender,
                    hung_up: false,
                };
                let result = source.decrypt(&mut file, &mut pipe, password, keyfile);
                (result, pipe.hung_up)
            })?;

        let consumed = {
            let mut reader = PipeReader {
                receiver,
                block: Zeroizing::new(Vec::new()),
                pos: 0,
            };
            consume_all(&info, compressed, &mut reader, consume)
            // The reader is dropped here, so a decryptor still waiting to hand
            // over a block stops instead of blocking forever.
        };

        let (produced, hung_up) = match producer.join() {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        match (produced, consumed) {
            // The decryptor only stopped because the consumer gave up first:
            // the consumer's error is the real one.
            (Err(_), Err(consumer_error)) if hung_up => Err(consumer_error),
            // Otherwise a failed decryption explains whatever the consumer
            // made of the stream it cut short, so it takes precedence.
            (Err(e), _) => Err(e),
            (Ok(()), consumed) => consumed,
        }
    })
}

fn consume_all<T>(
    info: &PayloadInfo,
    compressed: bool,
    reader: &mut PipeReader,
    consume: impl FnOnce(&PayloadInfo, &mut dyn Read) -> Result<T>,
) -> Result<T> {
    let value = if compressed {
        let mut decoder = zstd::stream::read::Decoder::new(&mut *reader)?;
        let value = consume(info, &mut decoder)?;
        io::copy(&mut decoder, &mut io::sink())?;
        value
    } else {
        consume(info, reader)?
    };
    io::copy(reader, &mut io::sink())?;
    Ok(value)
}

// ----- archive entries --------------------------------------------------------

/// Returns true if an archive entry path could escape the output directory.
///
/// Rejects absolute paths, root or drive prefixes, and `..` segments, and also
/// rejects paths that contain no normal component at all.
pub(crate) fn has_unsafe_path_components(path: &Path) -> bool {
    let mut has_normal = false;

    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
        }
    }

    !has_normal
}

/// Accepts only the entry types TimENC itself writes: regular files,
/// directories and symlinks.
///
/// Anything else a hostile archive could carry - hard links (which alias files
/// outside the output directory), FIFOs, character and block devices - is
/// refused rather than recreated on the victim's machine.
fn ensure_supported_entry_type(kind: tar::EntryType) -> Result<()> {
    if kind.is_file() || kind.is_dir() || kind.is_symlink() || kind.is_pax_global_extensions() {
        return Ok(());
    }
    Err(Error::UnsafeArchiveEntry(format!("{kind:?}")))
}

/// `a/./b/` -> `a/b`: only the normal components, for comparing paths.
fn normalize(path: &Path) -> PathBuf {
    path.components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .collect()
}

/// A validated archive entry: its normalised path and kind, or `None` for
/// entries that carry no file (pax global headers).
pub(crate) fn check_entry<R: Read>(entry: &tar::Entry<'_, R>) -> Result<Option<(PathBuf, EntryKind)>> {
    let entry_type = entry.header().entry_type();
    ensure_supported_entry_type(entry_type)?;
    let path = entry.path()?;
    if has_unsafe_path_components(&path) {
        return Err(Error::PathTraversal);
    }
    let kind = if entry_type.is_file() {
        EntryKind::File
    } else if entry_type.is_dir() {
        EntryKind::Directory
    } else if entry_type.is_symlink() {
        EntryKind::Symlink
    } else {
        return Ok(None);
    };
    Ok(Some((normalize(&path), kind)))
}

/// The entries the user picked, and which of them matched anything.
pub(crate) struct Selection {
    paths: Vec<PathBuf>,
    matched: Vec<bool>,
}

impl Selection {
    pub(crate) fn new(paths: &[PathBuf]) -> Self {
        Self {
            paths: paths.iter().map(|p| normalize(p)).collect(),
            matched: vec![false; paths.len()],
        }
    }

    /// True if `path` is a picked entry or inside a picked folder.
    pub(crate) fn wants(&mut self, path: &Path) -> bool {
        let mut wanted = false;
        for (picked, matched) in self.paths.iter().zip(self.matched.iter_mut()) {
            if path.starts_with(picked) {
                *matched = true;
                wanted = true;
            }
        }
        wanted
    }

    /// Fails for the first picked path that is not in the archive.
    pub(crate) fn ensure_all_found(&self) -> Result<()> {
        match self.paths.iter().zip(&self.matched).find(|(_, &m)| !m) {
            Some((path, _)) => Err(Error::EntryNotFound(path.display().to_string())),
            None => Ok(()),
        }
    }
}

/// Unpacks a tar stream into `dest`, a fresh directory nobody else writes to.
/// With a selection, only the picked entries (and whatever is inside picked
/// folders) are written; every entry is still validated. Returns the regular
/// files that were written.
pub(crate) fn unpack(
    reader: &mut dyn Read,
    dest: &Path,
    mut selection: Option<&mut Selection>,
) -> Result<Vec<PathBuf>> {
    let mut archive = tar::Archive::new(reader);
    archive.set_overwrite(false);

    let mut written = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let Some((path, kind)) = check_entry(&entry)? else {
            continue;
        };
        if let Some(selection) = selection.as_deref_mut() {
            if !selection.wants(&path) {
                continue;
            }
        }
        // unpack_in also refuses to write through a symlink an earlier entry
        // created, by checking where the parent directory really is.
        if !entry.unpack_in(dest)? {
            return Err(Error::PathTraversal);
        }
        if kind == EntryKind::File {
            written.push(dest.join(&path));
        }
    }
    Ok(written)
}

// ----- moving unpacked output into place -----------------------------------

/// Moves everything in `staging` into `dest`, merging into folders that
/// already exist there but never replacing a file, link or folder.
///
/// All conflicts are looked for first, so on a conflict nothing has been
/// moved and the caller can throw the staging directory away whole.
pub(crate) fn move_into(staging: &Path, dest: &Path) -> Result<()> {
    find_conflict(staging, dest)?;
    merge(staging, dest)
}

fn find_conflict(src: &Path, dest: &Path) -> Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dest.join(entry.file_name());
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            // symlink_metadata does not follow links, so a link to a folder
            // counts as a conflict: nothing is ever written through it.
            Ok(existing) if existing.is_dir() && entry.file_type()?.is_dir() => {
                find_conflict(&entry.path(), &target)?;
            }
            Ok(_) => {
                return Err(Error::FileExists {
                    path: target.to_string_lossy().to_string(),
                })
            }
        }
    }
    Ok(())
}

fn merge(src: &Path, dest: &Path) -> Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let target = dest.join(entry.file_name());
        let is_dir = entry.file_type()?.is_dir();
        if is_dir && fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
            merge(&from, &target)?;
        } else {
            rename_no_replace(&from, &target)?;
        }
    }
    Ok(())
}

/// Renames `from` to `to`, failing if anything appeared at `to` since the
/// conflict check.
fn rename_no_replace(from: &Path, to: &Path) -> Result<()> {
    let exists = || Error::FileExists {
        path: to.to_string_lossy().to_string(),
    };

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let from_c = CString::new(from.as_os_str().as_bytes()).map_err(|_| Error::InvalidFormat)?;
        let to_c = CString::new(to.as_os_str().as_bytes()).map_err(|_| Error::InvalidFormat)?;
        // SAFETY: both paths are valid NUL-terminated strings that outlive
        // the call.
        let rc = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from_c.as_ptr(),
                libc::AT_FDCWD,
                to_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => return Err(exists()),
            // File systems without RENAME_NOREPLACE fall through to the
            // portable version below.
            Some(libc::EINVAL) | Some(libc::ENOSYS) => {}
            _ => return Err(err.into()),
        }
    }

    // A hard link fails if the target exists, unlike a rename, which would
    // replace a file that appeared in the meantime.
    if fs::symlink_metadata(from).is_ok_and(|m| m.is_file()) {
        match fs::hard_link(from, to) {
            Ok(()) => {
                fs::remove_file(from)?;
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(exists()),
            // No hard links here (FAT, some network shares): check and rename.
            Err(_) => {}
        }
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(exists());
    }
    fs::rename(from, to)?;
    Ok(())
}

// ----- public operations ------------------------------------------------------

/// Lists what is inside an encrypted file, without writing anything to disk.
///
/// Reads and authenticates the whole file, so it takes about as long as
/// decrypting it.
pub fn list(input_path: &Path, credentials: &Credentials) -> Result<Listing> {
    stream_payload(
        input_path,
        &credentials.password,
        credentials.keyfile_path.as_deref(),
        |info, reader| {
            let entries = if info.is_dir {
                let mut entries = Vec::new();
                let mut archive = tar::Archive::new(reader);
                for entry in archive.entries()? {
                    let entry = entry?;
                    if let Some((path, kind)) = check_entry(&entry)? {
                        let size = if kind == EntryKind::File { entry.size() } else { 0 };
                        entries.push(Entry { path, kind, size });
                    }
                }
                entries
            } else {
                let name = format::sanitize_output_name(&info.name)?;
                let size = io::copy(reader, &mut io::sink())?;
                vec![Entry {
                    path: PathBuf::from(name),
                    kind: EntryKind::File,
                    size,
                }]
            };
            Ok(Listing {
                name: info.name.clone(),
                is_dir: info.is_dir,
                entries,
            })
        },
    )
}

/// Reads one file from an encrypted file into memory, without writing
/// anything to disk. `path` is as [`list`] reports it.
///
/// Files larger than `max_len` are refused with [`Error::EntryTooLarge`]
/// rather than read. The returned buffer is wiped when dropped. The whole
/// encrypted file is still read and authenticated before this returns.
pub fn read_file(
    input_path: &Path,
    credentials: &Credentials,
    path: &Path,
    max_len: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let wanted = normalize(path);
    let found = stream_payload(
        input_path,
        &credentials.password,
        credentials.keyfile_path.as_deref(),
        |info, reader| {
            if !info.is_dir {
                let name = format::sanitize_output_name(&info.name)?;
                if wanted != Path::new(name) {
                    return Ok(None);
                }
                return read_limited(reader, 0, max_len, &wanted).map(Some);
            }
            let mut archive = tar::Archive::new(reader);
            for entry in archive.entries()? {
                let mut entry = entry?;
                let Some((entry_path, kind)) = check_entry(&entry)? else {
                    continue;
                };
                if entry_path == wanted && kind == EntryKind::File {
                    let size = entry.size();
                    if size > max_len {
                        return Err(Error::EntryTooLarge {
                            path: wanted.display().to_string(),
                            limit: max_len,
                        });
                    }
                    return read_limited(&mut entry, size, max_len, &wanted).map(Some);
                }
            }
            Ok(None)
        },
    )?;
    found.ok_or_else(|| Error::EntryNotFound(wanted.display().to_string()))
}

/// Reads at most `max_len` bytes into a buffer that is wiped when dropped,
/// growing it by copying into a fresh wiped buffer so no unwiped copy of the
/// contents is left behind by a reallocation.
fn read_limited(
    reader: &mut dyn Read,
    size_hint: u64,
    max_len: u64,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>> {
    let too_large = || Error::EntryTooLarge {
        path: path.display().to_string(),
        limit: max_len,
    };
    let initial = size_hint.clamp(4096, max_len.max(4096)) as usize;
    let mut buf = Zeroizing::new(vec![0u8; initial]);
    let mut filled = 0usize;
    loop {
        if filled == buf.len() {
            if filled as u64 > max_len {
                return Err(too_large());
            }
            let mut bigger = Zeroizing::new(vec![0u8; buf.len() * 2]);
            bigger[..filled].copy_from_slice(&buf[..filled]);
            buf = bigger;
        }
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    if filled as u64 > max_len {
        return Err(too_large());
    }
    // Shrinking only lowers the length; the capacity, and the wipe on drop,
    // stay as they are.
    buf.truncate(filled);
    Ok(buf)
}
