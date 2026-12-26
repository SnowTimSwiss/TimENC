//! Browsing and editing the contents of an encrypted file like a folder.
//!
//! Only files the user opens are written out, into a private temporary folder
//! (in RAM where the system offers that). Their editor saves there, TimENC
//! notices and writes the change back into the encrypted file. The temporary
//! folder is removed when the view is closed.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, vec2, Align, Layout, RichText, ScrollArea, Sense, Ui};
use tempfile::TempDir;
use timenc::{Change, Credentials, Entry, EntryKind, Session};

use crate::i18n::Strings;
use crate::theme::Palette;
use crate::widgets::{self, StatusKind};
use crate::worker;

/// How often opened files are checked for changes. A change is saved once two
/// checks in a row see the same thing, so a half-written file is not.
const POLL: Duration = Duration::from_millis(1000);

/// Opening one of these with "the default program" would run it.
const PROGRAMS: &[&str] = &[
    "action",
    "app",
    "appimage",
    "application",
    "bat",
    "bin",
    "cmd",
    "com",
    "command",
    "cpl",
    "desktop",
    "exe",
    "hta",
    "inf",
    "jar",
    "js",
    "jse",
    "lnk",
    "msc",
    "msi",
    "msp",
    "pif",
    "ps1",
    "reg",
    "run",
    "scr",
    "sh",
    "url",
    "vb",
    "vbe",
    "vbs",
    "wsf",
    "wsh",
];

/// Size and modification time of an opened file.
type Stamp = (u64, Option<SystemTime>);

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

struct Opened {
    entry: PathBuf,
    disk: PathBuf,
    /// The version the encrypted file holds.
    saved: Stamp,
    /// The version at the last check.
    seen: Stamp,
    /// A version that could not be saved, so it is not retried every second.
    failed: Option<Stamp>,
}

enum Action {
    Open(PathBuf),
    Apply {
        changes: Vec<Change>,
        /// Versions of opened files that this save writes.
        writes: Vec<(PathBuf, Stamp)>,
    },
}

enum Done {
    Ready,
    Extracted { entry: PathBuf, disk: PathBuf },
}

struct Finished {
    session: Option<Session>,
    result: Result<Done, String>,
}

struct Job {
    action: Option<Action>,
    receiver: Receiver<Finished>,
}

/// What the window should do after a frame.
pub enum Event {
    Stay,
    /// The view is finished; drop it.
    Close,
    /// Opening failed; drop it and show why.
    Failed(String),
}

pub struct Explorer {
    title: String,
    /// `None` while a job has it.
    session: Option<Session>,
    entries: Vec<Entry>,
    is_dir: bool,
    cwd: PathBuf,
    selected: Option<PathBuf>,
    job: Option<Job>,
    queue: VecDeque<Action>,
    opened: Vec<Opened>,
    workspace: Option<TempDir>,
    next_folder: usize,
    last_poll: Instant,
    message: Option<(StatusKind, String)>,
    new_folder: Option<String>,
    confirm_delete: Option<PathBuf>,
    confirm_close: bool,
    confirm_discard: bool,
    closing: bool,
    /// Set when the whole window is waiting for this view to finish.
    pub exit_after: bool,
    done: bool,
    dialog: Option<Receiver<Vec<PathBuf>>>,
}

impl Explorer {
    /// Starts reading `input`; the view shows a spinner until that is done.
    pub fn open(ctx: &egui::Context, input: PathBuf, credentials: Credentials) -> Self {
        let title = input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut explorer = Self {
            title,
            session: None,
            entries: Vec::new(),
            is_dir: false,
            cwd: PathBuf::new(),
            selected: None,
            job: None,
            queue: VecDeque::new(),
            opened: Vec::new(),
            workspace: None,
            next_folder: 0,
            last_poll: Instant::now(),
            message: None,
            new_folder: None,
            confirm_delete: None,
            confirm_close: false,
            confirm_discard: false,
            closing: false,
            exit_after: false,
            done: false,
            dialog: None,
        };
        explorer.spawn(ctx, None, move || {
            let result = worker::retry_trimmed(&credentials.password, |password| {
                let attempt = Credentials::new(password, credentials.keyfile_path.clone());
                Session::open(&input, attempt)
            });
            match result {
                Ok(session) => Finished {
                    session: Some(session),
                    result: Ok(Done::Ready),
                },
                Err(e) => Finished {
                    session: None,
                    result: Err(e.to_string()),
                },
            }
        });
        explorer
    }

    fn spawn(
        &mut self,
        ctx: &egui::Context,
        action: Option<Action>,
        work: impl FnOnce() -> Finished + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        let ctx = ctx.clone();
        // If the thread cannot start the sender is dropped, which `tick`
        // reports like a crashed worker.
        let _ = std::thread::Builder::new()
            .name("timenc-explorer".into())
            .spawn(move || {
                let _ = sender.send(work());
                ctx.request_repaint();
            });
        self.job = Some(Job { action, receiver });
    }

    fn saving(&self) -> bool {
        let is_apply = |a: &Action| matches!(a, Action::Apply { .. });
        self.queue.iter().any(is_apply)
            || self
                .job
                .as_ref()
                .is_some_and(|j| j.action.as_ref().is_some_and(is_apply))
    }

    fn unsaved(&self) -> bool {
        self.saving()
            || self
                .opened
                .iter()
                .any(|o| stamp(&o.disk).is_some_and(|now| now != o.saved))
    }

    /// True if the window can simply be closed.
    pub fn can_exit(&self) -> bool {
        // Quitting while a file is being written out would leave it behind.
        let working =
            !self.queue.is_empty() || self.job.as_ref().is_some_and(|j| j.action.is_some());
        self.done || (self.opened.is_empty() && !working)
    }

    pub fn request_close(&mut self) {
        if self.opened.is_empty() {
            self.closing = true;
        } else if !self.closing {
            self.confirm_close = true;
        }
    }

    /// Picks up finished work, notices saved files and starts the next job.
    /// Runs even while the window is hidden.
    pub fn tick(&mut self, ctx: &egui::Context, s: &Strings) -> Event {
        if let Some(event) = self.receive(s) {
            return event;
        }
        if let Some(dialog) = &self.dialog {
            match dialog.try_recv() {
                Ok(files) => {
                    self.dialog = None;
                    self.add_files(&files, s);
                }
                Err(TryRecvError::Disconnected) => self.dialog = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        if !self.opened.is_empty() {
            if self.last_poll.elapsed() >= POLL {
                self.last_poll = Instant::now();
                self.check_files(false);
            }
            ctx.request_repaint_after(POLL);
        }
        self.start_next(ctx);

        if self.closing && self.job.is_none() && self.queue.is_empty() {
            // Something may have been saved by an editor while the last save
            // was running.
            self.check_files(true);
            if !self.queue.is_empty() {
                ctx.request_repaint();
                return Event::Stay;
            }
            if self.unsaved() {
                self.closing = false;
                self.confirm_discard = true;
            } else {
                self.done = true;
                return Event::Close;
            }
        }
        Event::Stay
    }

    fn receive(&mut self, s: &Strings) -> Option<Event> {
        let job = self.job.as_ref()?;
        let finished = match job.receiver.try_recv() {
            Ok(finished) => finished,
            Err(TryRecvError::Empty) => return None,
            // The session went down with the thread; nothing can be saved.
            Err(TryRecvError::Disconnected) => {
                return Some(Event::Failed(s.worker_crashed.to_string()));
            }
        };
        let action = self.job.take().and_then(|job| job.action);
        self.session = finished.session;
        let Some(session) = &self.session else {
            return Some(Event::Failed(finished.result.err().unwrap_or_default()));
        };
        if action.is_none() {
            self.is_dir = session.is_dir();
            if self.is_dir {
                // The archive's own top folder is where the view starts.
                self.cwd = session
                    .entries()
                    .first()
                    .and_then(|e| e.path.components().next())
                    .map(|c| PathBuf::from(c.as_os_str()))
                    .unwrap_or_default();
            }
        }
        self.entries = session.entries().to_vec();

        match finished.result {
            Ok(Done::Ready) => {
                if let Some(Action::Apply { changes, writes }) = action {
                    for (disk, version) in writes {
                        if let Some(o) = self.opened.iter_mut().find(|o| o.disk == disk) {
                            o.saved = version;
                            o.failed = None;
                        }
                    }
                    for change in changes {
                        if let Change::Remove { path } = change {
                            self.forget(&path);
                        }
                    }
                    self.message = Some((StatusKind::Success, s.open_saved.to_string()));
                }
            }
            Ok(Done::Extracted { entry, disk }) => {
                let version = stamp(&disk)?;
                self.opened.push(Opened {
                    entry,
                    disk: disk.clone(),
                    saved: version,
                    seen: version,
                    failed: None,
                });
                self.message = None;
                self.launch(&disk, s);
            }
            Err(error) => {
                if let Some(Action::Apply { writes, .. }) = action {
                    for (disk, version) in writes {
                        if let Some(o) = self.opened.iter_mut().find(|o| o.disk == disk) {
                            o.failed = Some(version);
                        }
                    }
                }
                self.message = Some((StatusKind::Error, error));
                // Keep the view, so the error can be read.
                if self.opened.is_empty() {
                    self.closing = false;
                    self.exit_after = false;
                }
            }
        }
        None
    }

    /// Queues a save for every opened file that changed. Unless `now` is set, a
    /// file has to have stopped changing first.
    fn check_files(&mut self, now: bool) {
        if self.saving() {
            return;
        }
        let mut changes = Vec::new();
        let mut writes = Vec::new();
        for o in &mut self.opened {
            // Editors replace files when saving; try again if it is gone.
            let Some(version) = stamp(&o.disk) else {
                continue;
            };
            let settled = now || version == o.seen;
            o.seen = version;
            if settled && version != o.saved && o.failed != Some(version) {
                changes.push(Change::Write {
                    path: o.entry.clone(),
                    source: o.disk.clone(),
                });
                writes.push((o.disk.clone(), version));
            }
        }
        if !changes.is_empty() {
            self.queue.push_back(Action::Apply { changes, writes });
        }
    }

    fn start_next(&mut self, ctx: &egui::Context) {
        if self.job.is_some() || self.session.is_none() {
            return;
        }
        let Some(action) = self.queue.pop_front() else {
            return;
        };
        let Some(mut session) = self.session.take() else {
            return;
        };
        match action {
            Action::Open(entry) => {
                let disk = match self.disk_path(&entry) {
                    Ok(disk) => disk,
                    Err(e) => {
                        self.session = Some(session);
                        self.message = Some((StatusKind::Error, e.to_string()));
                        return;
                    }
                };
                let action = Action::Open(entry.clone());
                self.spawn(ctx, Some(action), move || {
                    let result = session
                        .extract_file(&entry, &disk)
                        .map(|()| Done::Extracted { entry, disk })
                        .map_err(|e| e.to_string());
                    Finished {
                        session: Some(session),
                        result,
                    }
                });
            }
            Action::Apply { changes, writes } => {
                let work = changes.clone();
                self.spawn(ctx, Some(Action::Apply { changes, writes }), move || {
                    let result = session
                        .apply(&work)
                        .map(|()| Done::Ready)
                        .map_err(|e| e.to_string());
                    Finished {
                        session: Some(session),
                        result,
                    }
                });
            }
        }
    }

    /// A place for `entry` in the workspace, under its own file name. Each gets
    /// a folder of its own so that equal names do not collide.
    fn disk_path(&mut self, entry: &Path) -> std::io::Result<PathBuf> {
        if self.workspace.is_none() {
            self.workspace = Some(new_workspace()?);
        }
        let root = self
            .workspace
            .as_ref()
            .map(TempDir::path)
            .unwrap_or(Path::new(""));
        self.next_folder += 1;
        let folder = root.join(self.next_folder.to_string());
        fs::create_dir(&folder)?;
        let name = entry.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(folder.join(name))
    }

    /// Drops the temporary copies of everything at or below `path`.
    fn forget(&mut self, path: &Path) {
        self.opened.retain(|o| {
            let gone = o.entry.starts_with(path);
            if gone {
                let _ = fs::remove_file(&o.disk);
            }
            !gone
        });
    }

    fn launch(&mut self, disk: &Path, s: &Strings) {
        #[cfg(target_os = "windows")]
        let program = "explorer";
        #[cfg(target_os = "macos")]
        let program = "open";
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let program = "xdg-open";
        match Command::new(program).arg(disk).spawn() {
            Ok(mut child) => {
                // Collect the exit status so no zombie is left behind.
                std::thread::spawn(move || child.wait());
            }
            Err(e) => {
                self.message = Some((StatusKind::Error, format!("{}: {e}", s.open_no_program)));
            }
        }
    }

    fn open_entry(&mut self, entry: &Entry, s: &Strings) {
        match entry.kind {
            EntryKind::Directory => {
                self.cwd = entry.path.clone();
                self.selected = None;
            }
            EntryKind::Symlink => {}
            EntryKind::File => {
                let program = entry
                    .path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| PROGRAMS.iter().any(|p| e.eq_ignore_ascii_case(p)));
                if program {
                    self.message = Some((StatusKind::Error, s.open_is_program.to_string()));
                } else if let Some(disk) = self
                    .opened
                    .iter()
                    .find(|o| o.entry == entry.path)
                    .map(|o| o.disk.clone())
                {
                    self.launch(&disk, s);
                } else {
                    self.message = None;
                    self.queue.push_back(Action::Open(entry.path.clone()));
                }
            }
        }
    }

    pub fn add_files(&mut self, files: &[PathBuf], s: &Strings) {
        if !self.is_dir || self.closing {
            return;
        }
        let mut changes = Vec::new();
        for source in files {
            let Some(name) = source.file_name() else {
                continue;
            };
            let path = self.cwd.join(name);
            if !source.is_file() {
                self.message = Some((StatusKind::Error, s.open_only_files.to_string()));
            } else if self.entries.iter().any(|e| e.path == path) {
                self.message = Some((StatusKind::Error, s.open_exists.to_string()));
            } else {
                changes.push(Change::Write {
                    path,
                    source: source.clone(),
                });
            }
        }
        if !changes.is_empty() {
            self.queue.push_back(Action::Apply {
                changes,
                writes: Vec::new(),
            });
        }
    }

    fn pick_files(&mut self, ctx: &egui::Context) {
        if self.dialog.is_some() {
            return;
        }
        let future = rfd::AsyncFileDialog::new().pick_files();
        let (sender, receiver) = mpsc::channel();
        let ctx = ctx.clone();
        let _ = std::thread::Builder::new()
            .name("timenc-dialog".into())
            .spawn(move || {
                let picked = pollster::block_on(future).unwrap_or_default();
                let _ = sender.send(picked.iter().map(|f| f.path().to_path_buf()).collect());
                ctx.request_repaint();
            });
        self.dialog = Some(receiver);
    }

    fn change(&mut self, change: Change) {
        self.queue.push_back(Action::Apply {
            changes: vec![change],
            writes: Vec::new(),
        });
    }

    // ----- drawing ------------------------------------------------------

    pub fn ui(&mut self, ui: &mut Ui, p: &Palette, s: &Strings) {
        let ctx = ui.ctx().clone();
        let loading =
            self.entries.is_empty() && self.job.as_ref().is_some_and(|j| j.action.is_none());
        let in_root = self.cwd.components().count() <= 1;

        ui.horizontal(|ui| {
            widgets::page_title(ui, &self.title);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::secondary_button(ui, s.open_close).clicked() {
                    self.request_close();
                }
            });
        });
        if loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(s.working);
            });
            return;
        }
        widgets::page_hint(ui, p, s.open_hint);

        ui.add_enabled_ui(!self.closing, |ui| {
            ui.horizontal(|ui| {
                if self.is_dir {
                    ui.add_enabled_ui(!in_root, |ui| {
                        if widgets::secondary_button(ui, s.open_up).clicked() {
                            self.cwd.pop();
                            self.selected = None;
                        }
                    });
                    if widgets::secondary_button(ui, s.open_add).clicked() {
                        self.pick_files(&ctx);
                    }
                    if widgets::secondary_button(ui, s.open_new_folder).clicked() {
                        self.new_folder = Some(String::new());
                    }
                }
                let chosen = self.selected.as_ref().and_then(|selected| {
                    self.entries.iter().find(|e| e.path == *selected).cloned()
                });
                ui.add_enabled_ui(chosen.is_some(), |ui| {
                    if widgets::secondary_button(ui, s.open_open).clicked() {
                        if let Some(entry) = &chosen {
                            self.open_entry(entry, s);
                        }
                    }
                    if self.is_dir && widgets::secondary_button(ui, s.open_delete).clicked() {
                        self.confirm_delete = chosen.as_ref().map(|e| e.path.clone());
                    }
                });
            });
            ui.add_space(4.0);
            ui.label(RichText::new(format!("{}/", self.cwd.display())).color(p.text_weak));
            self.list(ui, p, s);
        });

        ui.add_space(6.0);
        if self.saving() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(s.open_saving);
            });
        } else if let Some((kind, message)) = &self.message {
            let color = match kind {
                StatusKind::Error => p.danger,
                StatusKind::Success => p.success,
                _ => p.text_weak,
            };
            ui.label(RichText::new(message).color(color));
        } else if self.job.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(s.working);
            });
        }
        self.dialogs(&ctx, s);
    }

    fn list(&mut self, ui: &mut Ui, p: &Palette, s: &Strings) {
        let mut rows: Vec<Entry> = self
            .entries
            .iter()
            .filter(|e| e.path.parent() == Some(self.cwd.as_path()))
            .cloned()
            .collect();
        rows.sort_by_key(|e| {
            let name = e
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase());
            (e.kind != EntryKind::Directory, name)
        });
        widgets::card(ui, p, |ui| {
            ui.set_width(ui.available_width());
            // Compact rows, so name and size share a line.
            let spacing = ui.spacing_mut();
            spacing.interact_size.y = 22.0;
            spacing.item_spacing.y = 2.0;
            spacing.button_padding = vec2(8.0, 2.0);
            let height = (ui.ctx().content_rect().height() - 300.0).max(120.0);
            ScrollArea::vertical()
                .max_height(height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    if rows.is_empty() {
                        widgets::small_text(ui, s.open_empty, p.text_weak);
                    }
                    for entry in &rows {
                        let mut name = entry
                            .path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        match entry.kind {
                            EntryKind::Directory => name.push('/'),
                            EntryKind::Symlink => name.push_str(" ->"),
                            EntryKind::File => {}
                        }
                        let selected = self.selected.as_ref() == Some(&entry.path);
                        let size = vec2(ui.available_width(), 24.0);
                        ui.allocate_ui_with_layout(
                            size,
                            Layout::right_to_left(Align::Center),
                            |ui| {
                                if entry.kind == EntryKind::File {
                                    ui.label(
                                        RichText::new(crate::app::format_size(entry.size))
                                            .color(p.text_weak)
                                            .monospace(),
                                    );
                                }
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    let row = ui.add_sized(
                                        vec2(ui.available_width(), 22.0),
                                        egui::Button::selectable(selected, name.as_str())
                                            .right_text("")
                                            .sense(Sense::click()),
                                    );
                                    if row.double_clicked() {
                                        self.open_entry(entry, s);
                                    } else if row.clicked() {
                                        self.selected = Some(entry.path.clone());
                                    }
                                });
                            },
                        );
                    }
                });
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context, s: &Strings) {
        if let Some(mut name) = self.new_folder.take() {
            let mut keep = true;
            question(ctx, "timenc-new-folder", s.open_new_folder, |ui| {
                let field = ui.text_edit_singleline(&mut name);
                field.request_focus();
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                let valid = !name.trim().is_empty() && !name.contains(['/', '\\']);
                ui.horizontal(|ui| {
                    let create = ui
                        .add_enabled(valid, egui::Button::new(s.create_btn))
                        .clicked();
                    if valid && (create || enter) {
                        self.change(Change::CreateDir {
                            path: self.cwd.join(name.trim()),
                        });
                        keep = false;
                    }
                    if ui.button(s.open_cancel).clicked() {
                        keep = false;
                    }
                });
            });
            if keep {
                self.new_folder = Some(name);
            }
        }
        if let Some(path) = self.confirm_delete.clone() {
            question(ctx, "timenc-delete", s.open_delete, |ui| {
                ui.label(
                    s.open_delete_question
                        .replace("{name}", &path.display().to_string()),
                );
                ui.horizontal(|ui| {
                    if ui.button(s.open_delete).clicked() {
                        self.confirm_delete = None;
                        self.selected = None;
                        self.change(Change::Remove { path: path.clone() });
                    }
                    if ui.button(s.open_cancel).clicked() {
                        self.confirm_delete = None;
                    }
                });
            });
        }
        if self.confirm_close {
            question(ctx, "timenc-close", s.open_close, |ui| {
                ui.label(s.open_close_question);
                ui.horizontal(|ui| {
                    if ui.button(s.open_close).clicked() {
                        self.confirm_close = false;
                        self.closing = true;
                        // Closing is a reason to try a failed save again.
                        self.opened.iter_mut().for_each(|o| o.failed = None);
                        self.check_files(true);
                    }
                    if ui.button(s.open_cancel).clicked() {
                        self.confirm_close = false;
                        self.exit_after = false;
                    }
                });
            });
        }
        if self.confirm_discard {
            question(ctx, "timenc-discard", s.open_discard, |ui| {
                ui.label(s.open_discard_question);
                if let Some((StatusKind::Error, message)) = &self.message {
                    ui.label(message);
                }
                ui.horizontal(|ui| {
                    if ui.button(s.open_discard).clicked() {
                        self.confirm_discard = false;
                        self.opened.clear();
                        self.closing = true;
                    }
                    if ui.button(s.open_cancel).clicked() {
                        self.confirm_discard = false;
                        self.exit_after = false;
                    }
                });
            });
        }
    }
}

fn question(ctx: &egui::Context, id: &str, title: &str, add: impl FnOnce(&mut Ui)) {
    egui::Window::new(title)
        .id(egui::Id::unique(id))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.set_max_width(420.0);
            add(ui);
        });
}

/// A temporary folder only this user can read, in RAM if there is such a place.
fn new_workspace() -> std::io::Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("timenc-open-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    #[cfg(target_os = "linux")]
    {
        let in_ram = [
            std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            Some(PathBuf::from("/dev/shm")),
        ];
        for base in in_ram.into_iter().flatten().filter(|p| p.is_dir()) {
            if let Ok(dir) = builder.tempdir_in(base) {
                return Ok(dir);
            }
        }
    }
    builder.tempdir()
}

#[cfg(test)]
mod tests {
    use super::*;
    use timenc::EncryptOptions;

    /// Runs frames until `ready` holds.
    fn run(explorer: &mut Explorer, ctx: &egui::Context, ready: impl Fn(&Explorer) -> bool) {
        let s = crate::i18n::Language::English.strings();
        let start = Instant::now();
        while !ready(explorer) {
            assert!(start.elapsed() < Duration::from_secs(60), "timed out");
            assert!(matches!(explorer.tick(ctx, s), Event::Stay));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn an_edited_file_is_saved_back_and_the_copy_removed() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir(&docs).unwrap();
        fs::write(docs.join("a.txt"), "old").unwrap();
        let file = dir.path().join("docs.timenc");
        timenc::encrypt(&docs, EncryptOptions::new("pw".into(), file.clone())).unwrap();

        let ctx = egui::Context::default();
        let s = crate::i18n::Language::English.strings();
        let credentials = Credentials::new("pw".into(), None);
        let mut explorer = Explorer::open(&ctx, file.clone(), credentials);
        run(&mut explorer, &ctx, |e| e.session.is_some());
        assert_eq!(explorer.cwd, Path::new("docs"));

        // What a double click does, without starting a real program.
        explorer.queue.push_back(Action::Open("docs/a.txt".into()));
        explorer.start_next(&ctx);
        let finished = explorer.job.take().unwrap().receiver.recv().unwrap();
        explorer.session = finished.session;
        let Ok(Done::Extracted { entry, disk }) = finished.result else {
            panic!("not extracted");
        };
        let version = stamp(&disk).unwrap();
        explorer.opened.push(Opened {
            entry,
            disk: disk.clone(),
            saved: version,
            seen: version,
            failed: None,
        });

        fs::write(&disk, "new contents").unwrap();
        assert!(explorer.unsaved());
        run(&mut explorer, &ctx, |e| !e.unsaved() && e.job.is_none());

        // Saved once more on closing, before the check above would have run.
        fs::write(&disk, "last words").unwrap();
        explorer.request_close();
        assert!(explorer.confirm_close);
        explorer.closing = true;
        explorer.check_files(true);
        let start = Instant::now();
        while !matches!(explorer.tick(&ctx, s), Event::Close) {
            assert!(start.elapsed() < Duration::from_secs(60), "timed out");
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(explorer);
        assert!(!disk.exists());

        let saved = timenc::read_file(
            &file,
            &Credentials::new("pw".into(), None),
            Path::new("docs/a.txt"),
            100,
        )
        .unwrap();
        assert_eq!(&saved[..], b"last words");
    }
}
