//! Folders, atomic saves and lookup. The only code that touches report files.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File};
use std::io::{Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

use crate::linux;
use crate::report::{Report, Utc};

const FOLDER: &str = ".local/share/process-analyzer/reports";
/// Far above any real report. It only stops an endless file.
const LARGEST_REPORT: u64 = 64 * 1024 * 1024;

pub fn home() -> Result<PathBuf, String> {
    std::env::home_dir()
        .filter(|home| home.is_absolute())
        .ok_or_else(|| "your home folder is unknown, because HOME is not set".into())
}

pub fn history_folder() -> Result<PathBuf, String> {
    Ok(home()?.join(FOLDER))
}

/// Why a save did not fully succeed, which decides what the user still has.
#[derive(Debug)]
pub enum Failure {
    /// The report's path was not changed.
    NotWritten(String),
    /// Another file is at the report's path. It was left alone, and the
    /// finished report is here instead.
    Replaced { kept: PathBuf },
    /// The new version is in place, but may not survive a power loss.
    NotSynced(String),
}

/// A file that this run created. It stays open, so that its inode number
/// cannot be given to another file.
struct Own {
    name: OsString,
    file: File,
}

/// The destination of one recording.
pub struct Store {
    folder: OwnedFd,
    folder_path: PathBuf,
    /// The name given with `--output`. In the history, the ID is the name.
    fixed_name: Option<OsString>,
    pub id: String,
    temp: Option<Own>,
    temp_number: u32,
    published: Option<Own>,
    kept: Option<Own>,
    pub bytes_written: u64,
}

impl Store {
    /// Reserves a place in the history folder, which is created if needed.
    pub fn in_history() -> Result<Store, String> {
        let remedy = "Choose another place with --output FILE.";
        let folder = history_folder().map_err(|error| format!("{error}. {remedy}"))?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&folder)
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
            .and_then(|()| Store::reserve(folder.clone(), None))
            .map_err(|error| {
                format!(
                    "cannot save reports in {}: {error}. Make that folder writable, or choose another place with --output FILE.",
                    folder.display()
                )
            })
    }

    /// Reserves a place for `--output`.
    pub fn at(path: &Path) -> Result<Store, String> {
        let path = std::path::absolute(path)
            .map_err(|error| format!("cannot use the --output path: {error}"))?;
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(format!("--output {} does not name a file.", path.display()));
        };
        // Also true for a link that leads nowhere.
        if path.symlink_metadata().is_ok() {
            return Err(format!(
                "{} already exists and will not be replaced. Move it, or choose another name.",
                path.display()
            ));
        }
        Store::reserve(folder.into(), Some(name.into())).map_err(|error| {
            format!(
                "cannot create a file in {}: {error}. Choose an existing, writable folder.",
                folder.display()
            )
        })
    }

    fn reserve(folder_path: PathBuf, fixed_name: Option<OsString>) -> Result<Store, Errno> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut store = Store {
            folder: rustix::fs::open(&folder_path, flags, Mode::empty())?,
            folder_path,
            fixed_name,
            id: String::new(),
            temp: None,
            temp_number: 0,
            published: None,
            kept: None,
            bytes_written: 0,
        };
        store.temp = Some(store.create_temp()?);
        Ok(store)
    }

    /// Where the report is, once it has been published.
    pub fn path(&self) -> PathBuf {
        let name = self.published.as_ref().map(|own| own.name.clone());
        let name = name.or(self.fixed_name.clone());
        self.folder_path
            .join(name.unwrap_or_else(|| format!("{}.json", self.id).into()))
    }

    /// Where a complete version of this report is right now, if there is one.
    pub fn remaining(&self) -> Option<PathBuf> {
        let own = [&self.published, &self.kept].into_iter().flatten();
        let mut own = own.filter(|own| self.is_ours(own).is_ok_and(|ours| ours));
        own.next().map(|own| self.folder_path.join(&own.name))
    }

    /// Saves one version. `render` gets the final ID, which can differ from
    /// the wanted one if that name was taken.
    pub fn save(&mut self, mut render: impl FnMut(&str) -> String) -> Result<(), Failure> {
        if self.published.is_none() {
            self.publish_first(&mut render)?;
        } else {
            let content = render(&self.id);
            self.update(&content)?;
        }
        // Without this, a power loss could undo the rename.
        rustix::fs::fsync(&self.folder).map_err(|error| Failure::NotSynced(error.to_string()))
    }

    fn publish_first(&mut self, render: &mut impl FnMut(&str) -> String) -> Result<(), Failure> {
        let wanted = self.id.clone();
        for number in 1u64.. {
            if number > 1 {
                self.id = format!("{wanted}-{number}");
            }
            let content = render(&self.id);
            let temp = self.write_temp(&content)?;
            let name = match &self.fixed_name {
                Some(name) => name.clone(),
                None => format!("{}.json", self.id).into(),
            };
            match self.rename_to_new(&temp.name, &name) {
                Ok(()) => {
                    self.published = Some(Own { name, ..temp });
                    return Ok(());
                }
                Err(Errno::EXIST) if self.fixed_name.is_none() => self.temp = Some(temp),
                Err(error) => {
                    self.temp = Some(temp);
                    return Err(Failure::NotWritten(self.explain_publish(error)));
                }
            }
        }
        unreachable!("the loop only ends by returning")
    }

    fn explain_publish(&self, error: Errno) -> String {
        let path = self.path();
        match error {
            Errno::EXIST => format!(
                "another program created {} in the meantime. It was left alone",
                path.display()
            ),
            Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP => format!(
                "the file system of {} cannot create a file without the risk of replacing another",
                self.folder_path.display()
            ),
            error => format!("cannot create {}: {error}", path.display()),
        }
    }

    fn update(&mut self, content: &str) -> Result<(), Failure> {
        let temp = self.write_temp(content)?;
        let Some(published) = &self.published else {
            return Err(Failure::NotWritten("nothing was published yet".into()));
        };
        let name = published.name.clone();
        let renamed = match self.is_ours(published) {
            Ok(true) => rustix::fs::renameat(&self.folder, &temp.name, &self.folder, &name),
            // Deleted during the recording, so publish it again.
            Err(Errno::NOENT) => self.rename_to_new(&temp.name, &name),
            Ok(false) => Err(Errno::EXIST),
            Err(error) => Err(error),
        };
        match renamed {
            Ok(()) => {
                self.published = Some(Own { name, ..temp });
                Ok(())
            }
            Err(Errno::EXIST) => Err(self.keep(temp)),
            Err(error) => {
                self.temp = Some(temp);
                self.discard_temp();
                Err(Failure::NotWritten(error.to_string()))
            }
        }
    }

    /// Keeps a finished file that cannot take its place. A later one replaces
    /// it, so that the path the user was told stays right and only one is left.
    fn keep(&mut self, temp: Own) -> Failure {
        let earlier = self.kept.take();
        let earlier = earlier.filter(|kept| self.is_ours(kept).is_ok_and(|ours| ours));
        let name = match earlier {
            Some(kept)
                if rustix::fs::renameat(&self.folder, &temp.name, &self.folder, &kept.name)
                    .is_ok() =>
            {
                kept.name
            }
            _ => temp.name.clone(),
        };
        let kept = self.folder_path.join(&name);
        self.kept = Some(Own { name, ..temp });
        let _ = rustix::fs::fsync(&self.folder);
        Failure::Replaced { kept }
    }

    /// Whether the file at this name is still the one that this run created.
    fn is_ours(&self, own: &Own) -> Result<bool, Errno> {
        let now = rustix::fs::statat(&self.folder, &own.name, AtFlags::SYMLINK_NOFOLLOW)?;
        let ours = rustix::fs::fstat(&own.file)?;
        Ok((now.st_dev, now.st_ino) == (ours.st_dev, ours.st_ino))
    }

    fn rename_to_new(&self, from: &OsStr, to: &OsStr) -> Result<(), Errno> {
        let flags = RenameFlags::NOREPLACE;
        rustix::fs::renameat_with(&self.folder, from, &self.folder, to, flags)
    }

    fn create_temp(&mut self) -> Result<Own, Errno> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        loop {
            self.temp_number += 1;
            let pid = std::process::id();
            let name = format!(".process-analyzer-{pid}-{}.tmp", self.temp_number);
            match rustix::fs::openat(&self.folder, &name, flags, mode) {
                // Left behind by an earlier process with this PID.
                Err(Errno::EXIST) => {}
                Err(error) => return Err(error),
                Ok(file) => {
                    return Ok(Own {
                        name: name.into(),
                        file: file.into(),
                    });
                }
            }
        }
    }

    /// Writes a complete, flushed file under a temporary name.
    fn write_temp(&mut self, content: &str) -> Result<Own, Failure> {
        let failed = |error: std::io::Error| Failure::NotWritten(error.to_string());
        let mut temp = match self.temp.take() {
            Some(temp) => temp,
            None => self.create_temp().map_err(|error| failed(error.into()))?,
        };
        let written = temp
            .file
            .set_len(0)
            .and_then(|()| temp.file.rewind())
            .and_then(|()| temp.file.write_all(content.as_bytes()))
            .and_then(|()| temp.file.sync_all());
        match written {
            Ok(()) => {
                self.bytes_written += content.len() as u64;
                Ok(temp)
            }
            Err(error) => {
                self.temp = Some(temp);
                self.discard_temp();
                Err(failed(error))
            }
        }
    }

    fn discard_temp(&mut self) {
        if let Some(temp) = self.temp.take()
            && self.is_ours(&temp).is_ok_and(|ours| ours)
        {
            let _ = rustix::fs::unlinkat(&self.folder, &temp.name, AtFlags::empty());
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.discard_temp();
    }
}

// ------------------------------------------------------------------- lookup

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(LARGEST_REPORT + 1).read_to_end(&mut bytes))
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > LARGEST_REPORT {
        return Err("the file is too large to be a report".into());
    }
    Ok(bytes)
}

/// Opens a report, together with the exact text of its file.
pub fn open(path: &Path) -> Result<(Report, String), String> {
    let explain = |error| format!("cannot open {}: {error}", path.display());
    let bytes = read_file(path).map_err(explain)?;
    let report = Report::parse(&bytes).map_err(explain)?;
    let text = String::from_utf8(bytes).map_err(|error| explain(error.to_string()))?;
    Ok((report, text))
}

/// One line of the history.
pub struct Entry {
    pub id: String,
    pub path: PathBuf,
    pub started: Utc,
    pub report: Report,
}

/// The number at the end of an ID such as `20261221T194502Z-18432-2`.
fn suffix(id: &str) -> u64 {
    let number = id.splitn(3, '-').nth(2);
    number.and_then(|number| number.parse().ok()).unwrap_or(1)
}

fn looks_like_an_id(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() > 17
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && (bytes[8], bytes[15], bytes[16]) == (b'T', b'Z', b'-')
}

/// Reports in the history folder whose file name is the ID stored inside them,
/// the latest first. Also returns what was wrong with files that look like
/// reports but cannot be read.
pub fn history(beginning: &str) -> Result<(Vec<Entry>, Vec<String>), String> {
    let folder = history_folder()?;
    let files = match std::fs::read_dir(&folder) {
        Ok(files) => files,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(error) => return Err(format!("cannot read {}: {error}", folder.display())),
    };
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    for file in files.flatten() {
        let path = file.path();
        let name = file.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
            continue;
        };
        if !id.starts_with(beginning) || !file.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        // ponytail: reads every report in full. Keep an index if a history of
        // thousands makes this slow.
        match open(&path) {
            Ok((mut report, _)) if report.id == id => {
                // The bulk of a report is not needed for a list.
                report.timeline = Vec::new();
                report.recent = Vec::new();
                report.events = Vec::new();
                report.host.timeline = Vec::new();
                report.host.recent = Vec::new();
                entries.push(Entry {
                    id: id.into(),
                    path,
                    started: report.started_utc,
                    report,
                });
            }
            Ok(_) => {}
            Err(error) if looks_like_an_id(id) => problems.push(error),
            Err(_) => {}
        }
    }
    entries.sort_by(|a, b| {
        let order = |entry: &Entry| (entry.started, suffix(&entry.id));
        order(b).cmp(&order(a)).then_with(|| b.id.cmp(&a.id))
    });
    Ok((entries, problems))
}

/// Finds the report that a user means: a path, `last`, or the beginning of an ID.
pub fn find(wanted: &OsStr) -> Result<PathBuf, String> {
    let text = wanted.to_string_lossy();
    if text.contains('/') || text.ends_with(".json") {
        return Ok(wanted.into());
    }
    let beginning = if text == "last" { "" } else { &text };
    let (entries, problems) = history(beginning)?;
    let unreadable = || match problems.first() {
        Some(problem) => problem.clone(),
        None if text == "last" => "there are no saved reports yet.".into(),
        None => format!(
            "no saved report has an ID that begins with {text}. Try: process-analyzer report list"
        ),
    };
    if text == "last" {
        return entries
            .into_iter()
            .next()
            .map(|entry| entry.path)
            .ok_or_else(unreadable);
    }
    // An ID is also the beginning of the same ID with a suffix.
    if let Some(exact) = entries.iter().find(|entry| entry.id == text) {
        return Ok(exact.path.clone());
    }
    match entries.as_slice() {
        [] => Err(unreadable()),
        [one] => Ok(one.path.clone()),
        several => {
            let ids: Vec<_> = several.iter().map(|entry| entry.id.as_str()).collect();
            Err(format!(
                "{text} is ambiguous. It could be: {}",
                ids.join(", ")
            ))
        }
    }
}

/// Whether the process that writes a report is running now.
pub fn is_live(report: &Report) -> bool {
    let writer = &report.analyzer;
    linux::is_running(writer.pid, writer.start_ticks, &writer.boot_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::StopReason;
    use crate::report::tests::build;
    use crate::timeline::tests::{recorder, sample};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let path = std::env::temp_dir().join(format!("pa-store-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Folder(path)
        }

        fn files(&self) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|file| file.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.0.join(name)).unwrap()
        }

        /// A store with the naming rules of the history folder.
        fn history(&self, id: &str) -> Store {
            let mut store = Store::reserve(self.0.clone(), None).unwrap();
            store.id = id.into();
            store
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn text(content: &str) -> impl FnMut(&str) -> String {
        move |id| format!("{id} {content}")
    }

    #[test]
    fn a_reservation_is_private_and_leaves_nothing() {
        let folder = Folder::new("reserve");
        let store = folder.history("a");
        let files = folder.files();
        assert_eq!(files.len(), 1);
        assert!(files[0].starts_with(".process-analyzer-") && files[0].ends_with(".tmp"));
        let mode = fs::metadata(folder.0.join(&files[0])).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(store);
        assert!(folder.files().is_empty());
    }

    #[test]
    fn a_taken_name_gets_a_suffix_that_is_also_inside() {
        let folder = Folder::new("suffix");
        fs::write(folder.0.join("a.json"), "other").unwrap();
        fs::write(folder.0.join("a-2.json"), "other").unwrap();
        let mut store = folder.history("a");
        store.save(text("1")).unwrap();
        assert_eq!(store.id, "a-3");
        store.save(text("2")).unwrap();
        assert_eq!(folder.files(), ["a-2.json", "a-3.json", "a.json"]);
        assert_eq!(folder.read("a-3.json"), "a-3 2");
        assert_eq!(folder.read("a.json"), "other");
        assert_eq!(store.path(), folder.0.join("a-3.json"));
    }

    #[test]
    fn output_never_replaces_a_file() {
        let folder = Folder::new("output");
        let path = folder.0.join("mine");
        fs::write(&path, "other").unwrap();
        assert!(Store::at(&path).err().unwrap().contains("already exists"));
        fs::remove_file(&path).unwrap();

        // The file appears after the place was reserved.
        let mut store = Store::at(&path).unwrap();
        fs::write(&path, "other").unwrap();
        let failure = store.save(text("1")).unwrap_err();
        assert!(matches!(failure, Failure::NotWritten(why) if why.contains("in the meantime")));
        drop(store);
        assert_eq!(
            (folder.files(), folder.read("mine")),
            (vec!["mine".into()], "other".into())
        );
    }

    #[test]
    fn a_replaced_report_is_left_alone_and_one_copy_is_kept() {
        let folder = Folder::new("replaced");
        let mut store = folder.history("a");
        store.save(text("1")).unwrap();
        fs::write(folder.0.join("new"), "other").unwrap();
        fs::rename(folder.0.join("new"), folder.0.join("a.json")).unwrap();

        let mut paths = Vec::new();
        for version in ["2", "3", "4"] {
            match store.save(text(version)).unwrap_err() {
                Failure::Replaced { kept } => paths.push(kept),
                other => panic!("{other:?}"),
            }
        }
        // The path that the user was told first is still right.
        assert_eq!(store.remaining().as_ref(), Some(&paths[0]));
        assert!(paths.iter().all(|path| *path == paths[0]));
        drop(store);
        assert_eq!(folder.read("a.json"), "other");
        assert_eq!(fs::read_to_string(&paths[0]).unwrap(), "a 4");
        assert_eq!(folder.files().len(), 2);
    }

    #[test]
    fn a_deleted_report_is_published_again() {
        let folder = Folder::new("deleted");
        let mut store = folder.history("a");
        store.save(text("1")).unwrap();
        assert_eq!(store.remaining(), Some(folder.0.join("a.json")));
        fs::remove_file(folder.0.join("a.json")).unwrap();
        assert_eq!(store.remaining(), None);
        store.save(text("2")).unwrap();
        assert_eq!(
            (folder.files(), folder.read("a.json")),
            (vec!["a.json".into()], "a 2".into())
        );
    }

    #[test]
    fn a_failed_save_keeps_the_previous_version() {
        let folder = Folder::new("failed");
        let mut store = folder.history("a");
        store.save(text("1")).unwrap();
        fs::set_permissions(&folder.0, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(matches!(store.save(text("2")), Err(Failure::NotWritten(_))));
        assert_eq!(
            (folder.files(), folder.read("a.json")),
            (vec!["a.json".into()], "a 1".into())
        );

        fs::set_permissions(&folder.0, fs::Permissions::from_mode(0o700)).unwrap();
        store.save(text("3")).unwrap();
        assert_eq!(
            (folder.files(), folder.read("a.json")),
            (vec!["a.json".into()], "a 3".into())
        );
        assert_eq!(store.bytes_written, 6);
    }

    #[test]
    fn a_failed_folder_sync_is_told_apart() {
        let folder = Folder::new("sync");
        let mut store = folder.history("a");
        store.save(text("1")).unwrap();
        store.break_sync();
        assert!(matches!(store.save(text("2")), Err(Failure::NotSynced(_))));
        assert_eq!(folder.read("a.json"), "a 2");
        // The new version counts as ours.
        assert!(matches!(store.save(text("3")), Err(Failure::NotSynced(_))));
        assert_eq!(folder.read("a.json"), "a 3");
    }

    #[test]
    fn a_file_system_without_safe_publishing_is_named() {
        let folder = Folder::new("unsafe");
        let store = folder.history("a");
        for error in [Errno::INVAL, Errno::NOSYS, Errno::OPNOTSUPP] {
            assert!(
                store
                    .explain_publish(error)
                    .contains("without the risk of replacing")
            );
        }
    }

    impl Store {
        /// Files can be renamed through such a handle, but it cannot be synced.
        pub fn break_sync(&mut self) {
            let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
            self.folder = rustix::fs::open(&self.folder_path, flags, Mode::empty()).unwrap();
        }
    }

    #[test]
    fn a_reader_never_sees_half_a_report() {
        let folder = Folder::new("reader");
        let mut recorder = recorder();
        for i in 0..600 {
            recorder.sample(sample(i + 1, i * 1000)).unwrap();
        }
        let mut store = folder.history("a");
        let mut render = |id: &str| {
            let mut report = build(&recorder, Some((StopReason::Duration, None)));
            report.id = id.into();
            report.to_json()
        };
        store.save(&mut render).unwrap();
        let path = store.path();
        std::thread::scope(|scope| {
            let saving = scope.spawn(|| {
                for _ in 0..30 {
                    store.save(&mut render).unwrap();
                }
            });
            let mut reads = 0;
            while !saving.is_finished() {
                open(&path).unwrap();
                reads += 1;
            }
            assert!(reads > 10, "only {reads} reads");
        });
    }

    #[test]
    fn suffixes_are_numbers() {
        assert_eq!(suffix("20261221T194502Z-18432"), 1);
        assert_eq!(suffix("20261221T194502Z-18432-12"), 12);
        assert!(looks_like_an_id("20261221T194502Z-18432-12"));
        assert!(!looks_like_an_id("package"));
        assert!(!looks_like_an_id("žžžžžžžžžžžžžžžžžž"));
    }
}
