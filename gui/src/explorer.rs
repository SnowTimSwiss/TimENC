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

use eframe::egui::text::{LayoutJob, TextWrapping};
use eframe::egui::{
    self, pos2, vec2, Align, Align2, Color32, FontId, Frame, Key, Layout, Margin, Painter, Pos2,
    Rect, RichText, Role, ScrollArea, Sense, Stroke, StrokeKind, Ui, WidgetInfo,
};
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

        self.header(ui, p, s);
        if loading {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.add(egui::Spinner::new().size(28.0));
                ui.add_space(6.0);
                ui.label(RichText::new(s.working).color(p.text_weak));
            });
            return;
        }
        ui.add_space(10.0);
        ui.add_enabled_ui(!self.closing, |ui| {
            self.toolbar(ui, p, s);
            ui.add_space(2.0);
            self.table(ui, p, s);
        });
        self.footer(ui, p, s);
        self.keys(&ctx, s);
        self.dialogs(&ctx, p, s);
    }

    fn header(&mut self, ui: &mut Ui, p: &Palette, s: &Strings) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            ui.painter()
                .rect_filled(rect, 10, p.accent.gamma_multiply(0.16));
            paint_lock(ui.painter(), rect.center(), p.accent);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.set_max_width((ui.available_width() - 130.0).max(100.0));
                ui.add(egui::Label::new(RichText::new(&self.title).size(18.0).strong()).truncate());
                ui.add(
                    egui::Label::new(RichText::new(s.open_hint).size(12.0).color(p.text_weak))
                        .truncate(),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::secondary_button(ui, s.open_close).clicked() {
                    self.request_close();
                }
            });
        });
    }

    fn chosen(&self) -> Option<Entry> {
        let selected = self.selected.as_ref()?;
        self.entries.iter().find(|e| e.path == *selected).cloned()
    }

    fn go_to(&mut self, folder: PathBuf) {
        self.cwd = folder;
        self.selected = None;
    }

    fn toolbar(&mut self, ui: &mut Ui, p: &Palette, s: &Strings) {
        let ctx = ui.ctx().clone();
        let chosen = self.chosen();
        ui.horizontal(|ui| {
            if self.is_dir {
                // Every folder on the way here; click to go back to it.
                let crumbs: Vec<PathBuf> = self
                    .cwd
                    .ancestors()
                    .filter(|a| !a.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .collect();
                let up = crumbs.len() > 1;
                let button = ui
                    .add_enabled(up, egui::Button::new("").min_size(vec2(36.0, 36.0)))
                    .on_hover_text(s.open_up);
                let color = if up { p.text } else { p.text_weak };
                paint_back(ui.painter(), button.rect.center(), color);
                if button.clicked() {
                    self.go_to(crumbs[1].clone());
                }
                for (index, folder) in crumbs.iter().enumerate().rev() {
                    let name = file_name(folder);
                    let current = index == 0;
                    let text =
                        RichText::new(name).color(if current { p.text } else { p.text_weak });
                    let text = if current { text.strong() } else { text };
                    if ui.add(egui::Button::new(text).frame(false)).clicked() {
                        self.go_to(folder.clone());
                    }
                    if !current {
                        ui.label(RichText::new("/").color(p.text_weak));
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.is_dir {
                    let add = egui::Button::new(
                        RichText::new(format!("+  {}", s.open_add))
                            .color(p.on_accent)
                            .strong(),
                    )
                    .fill(p.accent)
                    .min_size(vec2(0.0, 36.0));
                    if ui.add(add).clicked() {
                        self.pick_files(&ctx);
                    }
                    if widgets::secondary_button(ui, s.open_new_folder).clicked() {
                        self.new_folder = Some(String::new());
                    }
                }
                if let Some(entry) = &chosen {
                    if self.is_dir && widgets::secondary_button(ui, s.open_delete).clicked() {
                        self.confirm_delete = Some(entry.path.clone());
                    }
                    if widgets::secondary_button(ui, s.open_open).clicked() {
                        self.open_entry(entry, s);
                    }
                }
            });
        });
    }

    /// The entries of the current folder, folders first.
    fn rows(&self) -> Vec<Entry> {
        let mut rows: Vec<Entry> = self
            .entries
            .iter()
            .filter(|e| e.path.parent() == Some(self.cwd.as_path()))
            .cloned()
            .collect();
        rows.sort_by_cached_key(|e| {
            (
                e.kind != EntryKind::Directory,
                file_name(&e.path).to_lowercase(),
            )
        });
        rows
    }

    fn table(&mut self, ui: &mut Ui, p: &Palette, s: &Strings) {
        let rows = self.rows();
        let height = (ui.ctx().content_rect().bottom() - ui.cursor().top() - 72.0).max(160.0);
        Frame::new()
            .fill(p.bg_primary)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(8)
            .inner_margin(Margin::same(6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 1.0;
                let (head, _) =
                    ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
                let columns = Columns::new(head);
                let font = FontId::proportional(11.5);
                let painter = ui.painter();
                let title = |x: f32, align, text: &str| {
                    painter.text(
                        pos2(x, head.center().y),
                        align,
                        text,
                        font.clone(),
                        p.text_weak,
                    );
                };
                title(columns.name, Align2::LEFT_CENTER, s.open_col_name);
                if let Some(x) = columns.kind {
                    title(x, Align2::LEFT_CENTER, s.open_col_type);
                }
                title(columns.size, Align2::RIGHT_CENTER, s.open_col_size);
                painter.hline(
                    head.x_range(),
                    head.bottom() + 1.0,
                    Stroke::new(1.0, p.border),
                );
                ui.add_space(3.0);

                ScrollArea::vertical()
                    .max_height(height - 40.0)
                    .min_scrolled_height(height - 40.0)
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        if rows.is_empty() {
                            ui.add_space(height / 3.0 - 20.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new(s.open_empty).color(p.text_weak));
                            });
                        }
                        for entry in &rows {
                            self.row(ui, p, s, entry);
                        }
                    });
            });
    }

    fn row(&mut self, ui: &mut Ui, p: &Palette, s: &Strings, entry: &Entry) {
        let (rect, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::click());
        let name = file_name(&entry.path);
        let selected = self.selected.as_ref() == Some(&entry.path);
        response.widget_info(|| WidgetInfo::selected(Role::Button, true, selected, &name));

        let painter = ui.painter();
        if selected {
            painter.rect_filled(rect, 6, p.accent.gamma_multiply(0.22));
        } else if response.hovered() {
            painter.rect_filled(rect, 6, p.bg_tertiary);
        }

        let columns = Columns::new(rect);
        let y = rect.center().y;
        let icon = pos2(columns.name - 20.0, y);
        let extension = entry
            .path
            .extension()
            .map(|e| e.to_string_lossy().to_uppercase());
        let kind = match entry.kind {
            EntryKind::Directory => {
                paint_folder(painter, icon, p.warning);
                s.open_type_folder.to_string()
            }
            EntryKind::Symlink => {
                paint_file(painter, icon, p.text_weak);
                s.open_type_link.to_string()
            }
            EntryKind::File => {
                paint_file(painter, icon, file_color(p, extension.as_deref()));
                match &extension {
                    Some(ext) => s.open_type_ext.replace("{ext}", ext),
                    None => s.open_type_file.to_string(),
                }
            }
        };

        let cell = |x: f32, width: f32, text: &str, size: f32, color: Color32| {
            let mut job =
                LayoutJob::simple_singleline(text.to_owned(), FontId::proportional(size), color);
            job.wrap = TextWrapping::truncate_at_width(width.max(20.0));
            let galley = painter.layout_job(job);
            painter.galley(pos2(x, y - galley.size().y / 2.0), galley, color);
        };
        let name_end = columns.kind.unwrap_or(columns.size - 80.0);
        cell(
            columns.name,
            name_end - columns.name - 12.0,
            &name,
            14.0,
            p.text,
        );
        if let Some(x) = columns.kind {
            cell(x, columns.size - x - 90.0, &kind, 12.5, p.text_weak);
        }
        if entry.kind == EntryKind::File {
            painter.text(
                pos2(columns.size, y),
                Align2::RIGHT_CENTER,
                crate::app::format_size(entry.size),
                FontId::proportional(12.5),
                p.text_weak,
            );
        }

        if response.double_clicked() {
            self.open_entry(entry, s);
        } else if response.clicked() || response.secondary_clicked() {
            self.selected = Some(entry.path.clone());
        }
        response.context_menu(|ui| {
            if ui.button(s.open_open).clicked() {
                self.open_entry(entry, s);
                ui.close();
            }
            if self.is_dir && ui.button(s.open_delete).clicked() {
                self.confirm_delete = Some(entry.path.clone());
                ui.close();
            }
        });
    }

    fn footer(&mut self, ui: &mut Ui, p: &Palette, s: &Strings) {
        let rows = self.rows();
        let bytes: u64 = rows.iter().map(|e| e.size).sum();
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            widgets::small_text(
                ui,
                &format!(
                    "{}  \u{00B7}  {}",
                    s.open_items.replace("{n}", &rows.len().to_string()),
                    crate::app::format_size(bytes)
                ),
                p.text_weak,
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.saving() {
                    widgets::small_text(ui, s.open_saving, p.text);
                    ui.add(egui::Spinner::new().size(13.0));
                } else if let Some((kind, message)) = &self.message {
                    let color = match kind {
                        StatusKind::Error => p.danger,
                        StatusKind::Success => p.success,
                        StatusKind::Neutral => p.text_weak,
                    };
                    ui.add(
                        egui::Label::new(RichText::new(message).size(12.0).color(color)).truncate(),
                    )
                    .on_hover_text(message);
                } else if self.job.is_some() {
                    widgets::small_text(ui, s.working, p.text_weak);
                    ui.add(egui::Spinner::new().size(13.0));
                }
            });
        });
    }

    /// Arrows move the selection, Enter opens, Backspace goes up, Delete asks.
    fn keys(&mut self, ctx: &egui::Context, s: &Strings) {
        let dialog_open = self.new_folder.is_some()
            || self.confirm_delete.is_some()
            || self.confirm_close
            || self.confirm_discard;
        // A focused button handles Enter itself.
        if dialog_open || self.closing || ctx.memory(|m| m.focused().is_some()) {
            return;
        }
        let pressed = |key| ctx.input(|i| i.key_pressed(key));
        let step = i32::from(pressed(Key::ArrowDown)) - i32::from(pressed(Key::ArrowUp));
        if step != 0 {
            let rows = self.rows();
            let current = rows
                .iter()
                .position(|e| Some(&e.path) == self.selected.as_ref());
            let next = match current {
                Some(i) => (i as i32 + step).clamp(0, rows.len() as i32 - 1) as usize,
                None => 0,
            };
            self.selected = rows.get(next).map(|e| e.path.clone());
        }
        if pressed(Key::Enter) {
            if let Some(entry) = self.chosen() {
                self.open_entry(&entry, s);
            }
        }
        if pressed(Key::Backspace) && self.cwd.components().count() > 1 {
            let mut up = self.cwd.clone();
            up.pop();
            self.go_to(up);
        }
        if pressed(Key::Delete) && self.is_dir {
            self.confirm_delete = self.chosen().map(|e| e.path);
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context, p: &Palette, s: &Strings) {
        if let Some(mut name) = self.new_folder.take() {
            let mut keep = true;
            question(ctx, "timenc-new-folder", s.open_new_folder, |ui| {
                let field = ui.add(
                    egui::TextEdit::singleline(&mut name)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(10, 9)),
                );
                field.request_focus();
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                let valid = !name.trim().is_empty() && !name.contains(['/', '\\']);
                ui.add_space(6.0);
                buttons(ui, |ui| {
                    let create = ui.add_enabled(valid, filled(s.create_btn, p.accent, p));
                    if valid && (create.clicked() || enter) {
                        self.change(Change::CreateDir {
                            path: self.cwd.join(name.trim()),
                        });
                        keep = false;
                    }
                    if ui.button(s.open_cancel).clicked()
                        || ui.input(|i| i.key_pressed(Key::Escape))
                    {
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
                ui.label(s.open_delete_question.replace("{name}", &file_name(&path)));
                ui.add_space(6.0);
                buttons(ui, |ui| {
                    if ui.add(filled(s.open_delete, p.danger, p)).clicked() {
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
                ui.add_space(6.0);
                buttons(ui, |ui| {
                    if ui.add(filled(s.open_close, p.accent, p)).clicked() {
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
                    ui.label(RichText::new(message).color(p.danger));
                }
                ui.add_space(6.0);
                buttons(ui, |ui| {
                    if ui.add(filled(s.open_discard, p.danger, p)).clicked() {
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

/// Where the columns of the file table start.
struct Columns {
    name: f32,
    /// Left out in a narrow window.
    kind: Option<f32>,
    /// Right edge of the size column.
    size: f32,
}

impl Columns {
    fn new(row: Rect) -> Self {
        Self {
            name: row.left() + 40.0,
            kind: (row.width() > 560.0).then(|| row.right() - 260.0),
            size: row.right() - 14.0,
        }
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn file_color(p: &Palette, extension: Option<&str>) -> Color32 {
    match extension.unwrap_or_default() {
        "DOC" | "DOCX" | "ODT" | "RTF" | "TXT" | "MD" => p.accent,
        "XLS" | "XLSX" | "ODS" | "CSV" => p.success,
        "PDF" | "PPT" | "PPTX" | "ODP" => p.danger,
        "JPG" | "JPEG" | "PNG" | "GIF" | "WEBP" | "SVG" | "HEIC" | "MP4" | "MOV" | "MKV"
        | "MP3" | "FLAC" | "WAV" => Color32::from_rgb(0xa3, 0x71, 0xf7),
        _ => p.text_weak,
    }
}

// The icons are drawn here so they look the same everywhere, whatever fonts
// the system has.

fn paint_folder(painter: &Painter, center: Pos2, color: Color32) {
    let tab = Rect::from_min_size(center + vec2(-9.0, -8.0), vec2(8.0, 5.0));
    painter.rect_filled(tab, 2, color);
    let body = Rect::from_center_size(center + vec2(0.0, 1.0), vec2(18.0, 13.0));
    painter.rect_filled(body, 2, color);
}

fn paint_file(painter: &Painter, center: Pos2, color: Color32) {
    let page = Rect::from_center_size(center, vec2(14.0, 18.0));
    painter.rect(
        page,
        3,
        color.gamma_multiply(0.18),
        Stroke::new(1.4, color),
        StrokeKind::Inside,
    );
    for (dy, width) in [(-3.0, 6.0), (0.5, 8.0), (4.0, 8.0)] {
        let left = center.x - 4.0;
        painter.hline(left..=left + width, center.y + dy, Stroke::new(1.2, color));
    }
}

fn paint_back(painter: &Painter, center: Pos2, color: Color32) {
    let stroke = Stroke::new(1.8, color);
    let tip = center + vec2(-3.5, 0.0);
    painter.line_segment([tip, tip + vec2(6.0, -6.0)], stroke);
    painter.line_segment([tip, tip + vec2(6.0, 6.0)], stroke);
}

fn paint_lock(painter: &Painter, center: Pos2, color: Color32) {
    let shackle = Rect::from_center_size(center + vec2(0.0, -4.0), vec2(10.0, 13.0));
    painter.rect_stroke(shackle, 5, Stroke::new(2.2, color), StrokeKind::Middle);
    let body = Rect::from_center_size(center + vec2(0.0, 4.0), vec2(17.0, 12.0));
    painter.rect_filled(body, 3, color);
}

fn filled<'a>(label: &'a str, fill: Color32, p: &Palette) -> egui::Button<'a> {
    egui::Button::new(RichText::new(label).color(p.on_accent).strong()).fill(fill)
}

/// Dialog buttons, the main one rightmost.
fn buttons(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 36.0),
        Layout::right_to_left(Align::Center),
        add,
    );
}

fn question(ctx: &egui::Context, id: &str, title: &str, add: impl FnOnce(&mut Ui)) {
    egui::Modal::new(egui::Id::unique(id)).show(ctx, |ui| {
        ui.set_width(360.0);
        ui.label(RichText::new(title).size(16.0).strong());
        ui.add_space(4.0);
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
