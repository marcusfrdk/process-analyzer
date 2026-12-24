use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, Dir, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use rustix::time::ClockId;
use serde::{Deserialize, Serialize};

use crate::gpu::Device;
use crate::record::read_clock;
use crate::timeline::{
    Exe, KINDS, Limits, METRICS, Metric, Reading, Readings, Reason, Values, sum,
};

/// From the kernel's `sched.h`.
const PF_EXITING: u64 = 0x4;
const PF_KTHREAD: u64 = 0x0020_0000;

pub fn text(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        for byte in chunk.invalid() {
            text.push_str(&format!("\\x{byte:02x}"));
        }
    }
    text
}

fn open_folder(at: impl std::os::fd::AsFd, path: &str) -> Result<OwnedFd, Errno> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    rustix::fs::openat(at, path, flags, Mode::empty())
}

fn numbers(folder: &OwnedFd) -> Result<Vec<u32>, Errno> {
    let mut numbers = Vec::new();
    for entry in Dir::read_from(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_str().ok();
        numbers.extend(name.and_then(|name| name.parse::<u32>().ok()));
    }
    Ok(numbers)
}

fn read(folder: &OwnedFd, path: &str) -> Result<Vec<u8>, Errno> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
    let file = rustix::fs::openat(folder, path, flags, Mode::empty())?;
    let mut bytes = Vec::new();
    let read = File::from(file).read_to_end(&mut bytes);
    read.map(|_| bytes).map_err(errno)
}

fn errno(error: std::io::Error) -> Errno {
    Errno::from_io_error(&error).unwrap_or(Errno::IO)
}

/// For readings that do not decide whether a process requires root.
fn beside(reading: Reading<u64>) -> Reading<u64> {
    match reading.reason() {
        Some(Reason::Denied) => Reading::missing(Reason::Failed),
        _ => reading,
    }
}

fn side_reason(error: Errno) -> Reason {
    match reason(error) {
        Reason::Denied => Reason::Failed,
        other => other,
    }
}

fn reason(error: Errno) -> Reason {
    match error {
        Errno::ACCESS | Errno::PERM => Reason::Denied,
        Errno::NOENT => Reason::Unsupported,
        _ => Reason::Failed,
    }
}

/// The place in `KINDS`. The kernel names shared memory like a path, too.
fn kind(link: &[u8]) -> usize {
    match link {
        [b'/', ..] => 0,
        _ if link.starts_with(b"socket:") => 1,
        _ if link.starts_with(b"pipe:") => 2,
        _ => 3,
    }
}

/// What a sample found out besides its readings, if it looked at each descriptor.
#[derive(Debug)]
pub struct Look {
    pub graphics: Reading<Device>,
    pub cpu_us: u64,
}

/// What a parent takes over from a child that it collects. Page faults tell
/// whether it did, because every process has some.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Kin {
    pub parent: u32,
    pub faults: u64,
    pub collected_faults: u64,
}

#[derive(Debug)]
pub struct Seen {
    pub readings: Readings,
    pub look: Option<Look>,
    pub kin: Kin,
    pub is_exiting: bool,
}

#[derive(Debug, PartialEq)]
struct Stat {
    name: String,
    state: u8,
    kin: Kin,
    flags: u64,
    cpu_ticks: u64,
    children_cpu_ticks: u64,
    threads: u64,
    start_ticks: u64,
}

fn parse_stat(bytes: &[u8]) -> Option<Stat> {
    // The name can contain anything, including brackets and newlines. Only the
    // last closing bracket ends it.
    let open = bytes.iter().position(|b| *b == b'(')?;
    let close = bytes.iter().rposition(|b| *b == b')')?;
    let name = text(bytes.get(open + 1..close)?);
    let rest = std::str::from_utf8(&bytes[close + 1..]).ok()?;
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    // proc_pid_stat(5) numbers the fields from 1, and the state is field 3.
    let number = |field: usize| fields.get(field - 3)?.parse::<u64>().ok();
    Some(Stat {
        name,
        state: *fields.first()?.as_bytes().first()?,
        kin: Kin {
            parent: number(4)?.try_into().ok()?,
            faults: number(10)?,
            collected_faults: number(11)?,
        },
        flags: number(9)?,
        cpu_ticks: number(14)?.checked_add(number(15)?)?,
        children_cpu_ticks: number(16)?.checked_add(number(17)?)?,
        threads: number(20)?,
        start_ticks: number(22)?,
    })
}

impl Stat {
    fn is_exiting(&self) -> bool {
        matches!(self.state, b'Z' | b'X') || self.flags & PF_EXITING != 0
    }

    fn has_ended(&self) -> bool {
        // The main thread can end before the others.
        matches!(self.state, b'Z' | b'X') && self.threads <= 1
    }
}

fn after<'a>(bytes: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let mut lines = bytes.split(|b| *b == b'\n');
    lines.find_map(|line| line.strip_prefix(key.as_bytes()))
}

fn first_number(bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.split_ascii_whitespace().next()?.parse().ok()
}

fn number(file: &Result<Vec<u8>, Errno>, key: &str) -> Reading<u64> {
    let bytes = match file {
        Ok(bytes) => bytes,
        Err(error) => return Reading::missing(reason(*error)),
    };
    match after(bytes, key).map(first_number) {
        Some(Some(value)) => Reading::Value(value),
        Some(None) => Reading::missing(Reason::Failed),
        None => Reading::missing(Reason::Unsupported),
    }
}

fn size(file: &Result<Vec<u8>, Errno>, key: &str) -> Reading<u64> {
    number(file, key).map(|kib| kib.saturating_mul(1024))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Liveness {
    Alive,
    Exited,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Gone {
    Exited,
    Unknown,
    Refused,
}

#[derive(Debug, PartialEq)]
pub enum OpenError {
    Absent,
    Refused,
    Exited,
    Thread { owner: Option<u32> },
    Inconclusive,
    System(&'static str, Errno),
}

impl OpenError {
    pub fn message(&self, pid: impl std::fmt::Display, with_sudo: bool) -> String {
        match self {
            OpenError::Absent => format!("There is no process {pid}."),
            OpenError::Refused if with_sudo => format!("{pid} cannot be read, even with sudo."),
            OpenError::Refused => format!("{pid} requires root. Use sudo."),
            OpenError::Exited => format!("{pid} has already exited."),
            OpenError::Thread { owner: Some(owner) } => {
                format!("{pid} is a thread. Use {owner}.")
            }
            OpenError::Thread { owner: None } => {
                format!("{pid} is a thread, and its process cannot be read.")
            }
            OpenError::Inconclusive => format!("{pid} does not exist or is not accessible."),
            OpenError::System(what, error) => format!("{what}: {error}"),
        }
    }
}

fn classify(
    pid: u32,
    folder: Result<(), Errno>,
    pidfd: Result<Liveness, Errno>,
    owner: Option<u32>,
) -> Option<OpenError> {
    let is_hidden = matches!(folder, Err(Errno::NOENT | Errno::PERM | Errno::ACCESS));
    match pidfd {
        Ok(Liveness::Exited) => Some(OpenError::Exited),
        Ok(Liveness::Alive) if folder.is_ok() => None,
        Ok(Liveness::Alive) if is_hidden => Some(OpenError::Refused),
        Ok(_) => Some(OpenError::Inconclusive),
        Err(Errno::SRCH) => Some(OpenError::Absent),
        Err(Errno::NOSYS) => Some(OpenError::System(
            "Linux 5.3 or newer is needed",
            Errno::NOSYS,
        )),
        // Older kernels answer EINVAL for a thread, but also in other cases.
        // The folder can still settle it.
        Err(error @ (Errno::NOENT | Errno::INVAL)) => match owner {
            Some(owner) if owner != pid => Some(OpenError::Thread { owner: Some(owner) }),
            None if error == Errno::NOENT => Some(OpenError::Thread { owner: None }),
            _ => Some(OpenError::Inconclusive),
        },
        Err(_) => Some(OpenError::Inconclusive),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    Code(u8),
    Signal(u8),
    Missing(NoExit),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoExit {
    Unsupported,
    Timeout,
    Denied,
    Failed,
}

/// `struct pidfd_info` from `linux/pidfd.h`, as of Linux 7.0.
#[repr(C)]
#[derive(Default)]
struct PidfdInfo {
    mask: u64,
    cgroup_id: u64,
    ids: [u32; 11],
    exit_code: i32,
    coredump: [u32; 2],
    supported_mask: u64,
}

const INFO_EXIT: u64 = 1 << 3;
const INFO_SUPPORTED_MASK: u64 = 1 << 5;

#[allow(unsafe_code)]
fn pidfd_info(pidfd: &OwnedFd) -> Result<PidfdInfo, Errno> {
    use rustix::ioctl::{Updater, ioctl, opcode};
    const GET_INFO: rustix::ioctl::Opcode = opcode::read_write::<PidfdInfo>(0xFF, 11);
    let mut info = PidfdInfo {
        mask: INFO_EXIT | INFO_SUPPORTED_MASK,
        ..PidfdInfo::default()
    };
    // SAFETY: PIDFD_GET_INFO takes a pointer to a `struct pidfd_info` and
    // reads and writes at most the size encoded in the opcode, which is the
    // size of `PidfdInfo`. That type is `repr(C)`, has the kernel's layout
    // without padding, and is valid for every bit pattern. `info` is
    // initialized and exclusively borrowed for the whole call. A descriptor or
    // kernel that does not know the opcode returns an error and writes nothing.
    unsafe { ioctl(pidfd, Updater::<GET_INFO, _>::new(&mut info))? };
    Ok(info)
}

/// Returns None while an answer can still come.
fn interpret_exit(answer: Result<PidfdInfo, Errno>) -> Option<Exit> {
    let missing = |reason| Some(Exit::Missing(reason));
    match answer {
        Ok(info) if info.mask & INFO_EXIT != 0 => {
            // The same encoding as in wait(2).
            let signal = (info.exit_code & 0x7f) as u8;
            Some(match signal {
                0 => Exit::Code((info.exit_code >> 8) as u8),
                _ => Exit::Signal(signal),
            })
        }
        Ok(info)
            if info.mask & INFO_SUPPORTED_MASK != 0 && info.supported_mask & INFO_EXIT == 0 =>
        {
            missing(NoExit::Unsupported)
        }
        Ok(_) => None,
        Err(Errno::NOTTY | Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {
            missing(NoExit::Unsupported)
        }
        Err(Errno::PERM | Errno::ACCESS) => missing(NoExit::Denied),
        Err(Errno::INTR | Errno::AGAIN) => None,
        Err(_) => missing(NoExit::Failed),
    }
}

/// Every file is read through `folder`, which belongs to the process and not to
/// its number.
#[derive(Debug)]
pub struct Target {
    pub pid: u32,
    pub start_ticks: u64,
    root: Rc<OwnedFd>,
    folder: OwnedFd,
    pidfd: OwnedFd,
    fd_size_counts: bool,
}

impl Target {
    pub fn open(pid: u32) -> Result<Target, OpenError> {
        let root = open_folder(rustix::fs::CWD, "/proc")
            .map_err(|error| OpenError::System("Cannot open /proc", error))?;
        let target = Target::attach(Rc::new(root), pid)?;
        match target.sample(false) {
            Err(Gone::Refused) => Err(OpenError::Refused),
            _ => Ok(target),
        }
    }

    fn attach(root: Rc<OwnedFd>, pid: u32) -> Result<Target, OpenError> {
        let raw_pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
        let raw_pid = raw_pid.ok_or(OpenError::Absent)?;

        // The order matters. An exited process keeps its PID until its parent
        // has collected it, and reading through the folder handle fails after
        // that. If `stat` can still be read once the pidfd is open, then the
        // PID was not given away in between, and both handles belong to the
        // same process.
        let folder = open_folder(&*root, &pid.to_string());
        let pidfd = pidfd_open(raw_pid, PidfdFlags::empty());
        let stat = match &folder {
            Ok(folder) => read(folder, "stat").ok(),
            Err(_) => None,
        };
        let stat = stat.as_deref().and_then(parse_stat);

        // A readable file does not prove that the process is alive.
        let alive = pidfd.as_ref().map(liveness).map_err(|error| *error);
        let owner = folder.as_ref().ok().and_then(|folder| {
            let owner = first_number(after(&read(folder, "status").ok()?, "Tgid:")?)?;
            u32::try_from(owner).ok()
        });
        let opened = folder.as_ref().map(|_| ()).map_err(|error| *error);
        if let Some(error) = classify(pid, opened, alive, owner) {
            return Err(error);
        }
        match (folder, pidfd, stat) {
            (Ok(folder), Ok(pidfd), Some(stat)) => Ok(Target {
                pid,
                start_ticks: stat.start_ticks,
                // This process always has open descriptors, so a size of 0
                // means that the kernel does not count them.
                fd_size_counts: rustix::fs::statat(&*root, "self/fd", AtFlags::empty())
                    .is_ok_and(|stat| stat.st_size > 0),
                root,
                folder,
                pidfd,
            }),
            _ => Err(OpenError::Inconclusive),
        }
    }

    pub fn open_other(&self, pid: u32) -> Result<Target, OpenError> {
        match Target::attach(self.root.clone(), pid) {
            // It may have ended in between.
            Err(OpenError::Inconclusive) => Target::attach(self.root.clone(), pid),
            answer => answer,
        }
    }

    pub fn pidfd(&self) -> &OwnedFd {
        &self.pidfd
    }

    pub fn liveness(&self) -> Liveness {
        liveness(&self.pidfd)
    }

    /// Checks the process handle last, because an exited process still shows zeros.
    pub fn sample(&self, look: bool) -> Result<Seen, Gone> {
        let seen = self.read_all(look);
        match self.liveness() {
            Liveness::Alive => seen.ok_or(Gone::Refused),
            Liveness::Exited => Err(Gone::Exited),
            Liveness::Unknown => Err(Gone::Unknown),
        }
    }

    fn read_all(&self, look: bool) -> Option<Seen> {
        let stat = match read(&self.folder, "stat") {
            Ok(bytes) => parse_stat(&bytes).ok_or(Reason::Failed),
            Err(error) => Err(reason(error)),
        };
        let look_start = read_clock(ClockId::ThreadCPUTime);
        let kinds = look.then(|| self.look());
        let look_ns = read_clock(ClockId::ThreadCPUTime) - look_start;
        let descriptors = match &kinds {
            Some(Ok((counts, _))) => Reading::Value(counts.iter().sum()),
            _ => self.descriptors(),
        };
        let limits = read(&self.folder, "limits");
        let io = read(&self.folder, "io");
        let exe = self.exe();
        // Read last: a dying main thread gives up its memory before its
        // descriptors. If the memory is still here, the count was real.
        let status = read(&self.folder, "status");

        let from_stat = |value: fn(&Stat) -> u64| match &stat {
            Ok(stat) => Reading::Value(value(stat)),
            Err(reason) => Reading::missing(*reason),
        };
        let rss = size(&status, "VmRSS:");
        let main_thread_exited = stat.as_ref().is_ok_and(|stat| {
            stat.is_exiting()
                || (rss.reason() == Some(Reason::Unsupported) && stat.flags & PF_KTHREAD == 0)
        });
        let unless_exited = |reading| match main_thread_exited {
            true => Reading::missing(Reason::MainThreadExited),
            false => reading,
        };

        let mut values: Values = [const {
            Reading::Missing {
                missing: Reason::Failed,
            }
        }; METRICS.len()];
        let mut set = |metric: Metric, reading| values[metric as usize] = reading;
        set(Metric::Cpu, from_stat(|stat| stat.cpu_ticks));
        set(
            Metric::ChildrenCpu,
            from_stat(|stat| stat.children_cpu_ticks),
        );
        set(Metric::Threads, from_stat(|stat| stat.threads));
        set(Metric::Processes, Reading::Value(1));
        set(Metric::Memory, unless_exited(rss));
        set(Metric::Swap, unless_exited(size(&status, "VmSwap:")));
        set(Metric::PeakRss, unless_exited(size(&status, "VmHWM:")));
        set(Metric::Descriptors, unless_exited(descriptors));
        set(
            Metric::DescriptorLimit,
            unless_exited(number(&limits, "Max open files")),
        );
        set(Metric::ReadBytes, unless_exited(number(&io, "read_bytes:")));
        set(
            Metric::WriteBytes,
            unless_exited(number(&io, "write_bytes:")),
        );
        set(
            Metric::CancelledWriteBytes,
            unless_exited(number(&io, "cancelled_write_bytes:")),
        );
        for (kind, metric) in KINDS.into_iter().enumerate() {
            let reading = match &kinds {
                Some(Ok((counts, _))) => unless_exited(Reading::Value(counts[kind])),
                Some(Err(error)) => unless_exited(Reading::missing(side_reason(*error))),
                None => Reading::missing(Reason::NotDue),
            };
            set(metric, reading);
        }
        set(Metric::Gpu, Reading::missing(Reason::NotDue));
        set(Metric::GpuMemory, Reading::missing(Reason::NotDue));
        let look = kinds.map(|found| Look {
            graphics: match found {
                _ if main_thread_exited => Reading::missing(Reason::MainThreadExited),
                Ok((_, device)) => Reading::Value(device),
                Err(error) => Reading::missing(side_reason(error)),
            },
            cpu_us: look_ns.div_ceil(1000),
        });

        let exe = match main_thread_exited {
            true => Reading::missing(Reason::MainThreadExited),
            false => exe,
        };
        let denied = Some(Reason::Denied);
        if exe.reason() == denied {
            return None;
        }
        for metric in METRICS {
            let reading = &mut values[metric as usize];
            if reading.reason() == denied {
                if metric.is_basic() {
                    return None;
                }
                *reading = Reading::missing(Reason::Failed);
            }
        }

        let readings = Readings {
            start_ticks: from_stat(|stat| stat.start_ticks),
            name: match &stat {
                Ok(stat) => Reading::Value(stat.name.clone()),
                Err(reason) => Reading::missing(*reason),
            },
            exe,
            values,
        };
        Some(Seen {
            readings,
            look,
            kin: stat.as_ref().map(|stat| stat.kin).unwrap_or_default(),
            is_exiting: main_thread_exited,
        })
    }

    pub fn host(&self) -> [(Metric, Reading<u64>); 2] {
        let meminfo = read(&self.root, "meminfo");
        let vmstat = read(&self.root, "vmstat");
        [
            (
                Metric::HostAvailable,
                beside(size(&meminfo, "MemAvailable:")),
            ),
            (Metric::HostOomKills, beside(number(&vmstat, "oom_kill "))),
        ]
    }

    /// The share of memory and swap that is this process's own, if whatever it
    /// has in common with others is divided among them.
    pub fn weigh(&self, without_files: bool) -> [Reading<u64>; 2] {
        let rollup = read(&self.folder, "smaps_rollup");
        let get = |key| beside(size(&rollup, key));
        let memory = match without_files {
            true => sum(["Pss_Anon:", "Pss_Shmem:"].map(get)),
            false => get("Pss:"),
        };
        [memory, get("SwapPss:")]
    }

    /// What is left of a process that has ended, until its parent collects it.
    pub fn remains(&self) -> Option<(Kin, u64)> {
        let stat = parse_stat(&read(&self.folder, "stat").ok()?)?;
        Some((stat.kin, stat.cpu_ticks + stat.children_cpu_ticks))
    }

    /// It gives up its memory a moment before it ends.
    pub fn is_ending(&self) -> bool {
        let stat = read(&self.folder, "stat").ok();
        let stat = stat.as_deref().and_then(parse_stat);
        stat.is_none_or(|stat| stat.is_exiting())
    }

    fn descriptors(&self) -> Reading<u64> {
        if self.fd_size_counts {
            return match rustix::fs::statat(&self.folder, "fd", AtFlags::empty()) {
                Ok(stat) => Reading::Value(stat.st_size.cast_unsigned()),
                Err(error) => Reading::missing(reason(error)),
            };
        }
        let list = || -> Result<u64, Errno> {
            let mut count = 0;
            for entry in Dir::read_from(open_folder(&self.folder, "fd")?)? {
                if entry?.file_name().to_bytes()[0] != b'.' {
                    count += 1;
                }
            }
            Ok(count)
        };
        match list() {
            Ok(count) => Reading::Value(count),
            Err(error) => Reading::missing(reason(error)),
        }
    }

    fn exe(&self) -> Reading<Exe> {
        let look = || -> Result<Exe, Errno> {
            let path = rustix::fs::readlinkat(&self.folder, "exe", Vec::new())?;
            // This follows the kernel's link to the program itself, even if
            // the path now leads to another file.
            let file = rustix::fs::statat(&self.folder, "exe", AtFlags::empty())?;
            Ok(Exe {
                path: text(path.as_bytes()),
                device: file.st_dev,
                inode: file.st_ino,
            })
        };
        match look() {
            Ok(exe) => Reading::Value(exe),
            Err(error) => Reading::missing(reason(error)),
        }
    }

    pub fn control_group(&self) -> Reading<String> {
        match read(&self.folder, "cgroup") {
            Ok(bytes) => {
                let all = text(&bytes);
                // Version 2 has one line that starts with "0::". Version 1 has
                // one line per controller, which are kept as they are.
                let unified = all.lines().find_map(|line| line.strip_prefix("0::"));
                Reading::Value(match unified {
                    Some(path) => path.to_string(),
                    None => all.lines().collect::<Vec<_>>().join("; "),
                })
            }
            Err(error) => Reading::missing(side_reason(error)),
        }
    }

    /// Every thread has its own list of children. The kernel may leave one out
    /// while others are ending.
    pub fn children(&self) -> Result<Vec<u32>, Errno> {
        let threads = open_folder(&self.folder, "task")?;
        let mut children = Vec::new();
        for thread in numbers(&threads)? {
            match read(&threads, &format!("{thread}/children")) {
                Ok(list) => {
                    let list = text(&list);
                    let pids = list.split_whitespace();
                    children.extend(pids.filter_map(|pid| pid.parse::<u32>().ok()));
                }
                Err(Errno::NOENT | Errno::SRCH) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(children)
    }

    pub fn parent_of(&self, pid: u32) -> Option<u32> {
        let stat = read(&self.root, &format!("{pid}/stat")).ok()?;
        Some(parse_stat(&stat)?.kin.parent)
    }

    pub fn has_lists_of_children(&self) -> bool {
        read(&self.root, "thread-self/children").is_ok()
    }

    /// Every process on the system, by its parent.
    pub fn all_by_parent(&self) -> Result<BTreeMap<u32, Vec<u32>>, Errno> {
        let mut by_parent: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for pid in numbers(&self.root)? {
            let stat = read(&self.root, &format!("{pid}/stat"));
            if let Some(stat) = stat.ok().as_deref().and_then(parse_stat) {
                by_parent.entry(stat.kin.parent).or_default().push(pid);
            }
        }
        Ok(by_parent)
    }

    /// Counts what is open, in the order of `KINDS`.
    fn look(&self) -> Result<([u64; KINDS.len()], Device), Errno> {
        let mut counts = [0; KINDS.len()];
        let mut device = Device::None;
        let folder = open_folder(&self.folder, "fd")?;
        for entry in Dir::read_from(&folder)? {
            match rustix::fs::readlinkat(&folder, entry?.file_name(), Vec::new()) {
                Ok(link) => {
                    counts[kind(link.as_bytes())] += 1;
                    device = device.max(Device::from_path(link.as_bytes()));
                }
                // Closed since, or one of the two dots.
                Err(Errno::NOENT | Errno::INVAL) => {}
                Err(error) => return Err(error),
            }
        }
        Ok((counts, device))
    }

    pub fn exit_cause(&self) -> Option<Exit> {
        interpret_exit(pidfd_info(&self.pidfd))
    }
}

/// The main process can be in a group of its own below that of the container,
/// for example with systemd.
fn whole_group<'a>(path: &'a str, id: &str) -> Option<&'a str> {
    let end = path.find(id)? + id.len();
    let rest = path[end..].find('/').unwrap_or(path.len() - end);
    Some(&path[..end + rest])
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NoContainer {
    Version1,
    Elsewhere,
}

/// Where the kernel adds up what a container uses.
#[derive(Debug)]
pub struct ControlGroup {
    name: String,
    folder: OwnedFd,
    /// Becomes ready when something was killed, until it is read again.
    events: Result<File, Errno>,
}

impl ControlGroup {
    /// Docker's answer can be out of date, or be about a virtual machine. Only
    /// a group with this ID proves that the process belongs to the container.
    pub fn of(target: &Target, id: &str) -> Result<ControlGroup, NoContainer> {
        let group = target.control_group();
        let path = group.value().ok_or(NoContainer::Elsewhere)?;
        if !path.starts_with('/') {
            return Err(NoContainer::Version1);
        }
        let path = whole_group(path, id).ok_or(NoContainer::Elsewhere)?;
        ControlGroup::open("/sys/fs/cgroup", path).ok_or(NoContainer::Version1)
    }

    pub fn open(root: &str, name: &str) -> Option<ControlGroup> {
        let folder = open_folder(rustix::fs::CWD, &format!("{root}{name}")).ok()?;
        let flags = OFlags::RDONLY | OFlags::CLOEXEC;
        let events = rustix::fs::openat(&folder, "memory.events", flags, Mode::empty());
        let events = events.map(File::from);
        let group = ControlGroup {
            name: name.into(),
            folder,
            events,
        };
        group.pids().ok()?;
        Some(group)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Those in groups below it are not in this list.
    pub fn pids(&self) -> Result<Vec<u32>, Errno> {
        let list = text(&read(&self.folder, "cgroup.procs")?);
        Ok(list.lines().filter_map(|pid| pid.parse().ok()).collect())
    }

    /// CPU time in ticks, memory and swap.
    pub fn figures(&self, ticks_per_second: u64) -> [(Metric, Reading<u64>); 3] {
        let get = |file, key| beside(number(&read(&self.folder, file), key));
        let cpu_us = get("cpu.stat", "usage_usec ");
        let memory = match (
            get("memory.current", ""),
            get("memory.stat", "inactive_file "),
        ) {
            // The kernel updates the second one later. Docker ignores it then, too.
            (Reading::Value(used), Reading::Value(cache)) => {
                Reading::Value(if cache < used { used - cache } else { used })
            }
            (Reading::Value(_), missing) | (missing, _) => missing,
        };
        [
            (
                Metric::Cpu,
                cpu_us.map(|us| (u128::from(us) * u128::from(ticks_per_second) / 1_000_000) as u64),
            ),
            (Metric::Memory, memory),
            (Metric::Swap, get("memory.swap.current", "")),
        ]
    }

    pub fn limits(&self) -> Limits {
        let get = |file| -> Reading<Vec<Option<u64>>> {
            match read(&self.folder, file) {
                Ok(bytes) => {
                    let text = text(&bytes);
                    let words = text.split_whitespace();
                    Reading::Value(words.map(|word| word.parse().ok()).collect())
                }
                Err(error) => Reading::missing(side_reason(error)),
            }
        };
        let cpu = get("cpu.max");
        let period_us = cpu.value().and_then(|words| *words.get(1)?);
        let periods = number(&read(&self.folder, "cpu.stat"), "nr_throttled ");
        Limits {
            memory_limit_bytes: get("memory.max").map(|words| words.first().copied().flatten()),
            cpu_limit_percent: cpu.map(|words| match words[..] {
                [Some(most), Some(period @ 1..)] => Some(most as f64 * 100.0 / period as f64),
                _ => None,
            }),
            cpu_limited_ms: (periods.value().zip(period_us))
                .map(|(periods, us)| periods.saturating_mul(us) / 1000),
            oom_kills: self.oom_kills(),
        }
    }

    pub fn events(&self) -> Option<&File> {
        self.events.as_ref().ok()
    }

    /// Since the container started.
    pub fn oom_kills(&self) -> Reading<u64> {
        let file = self.events.as_ref().map_err(|error| *error);
        let bytes = file.and_then(|mut file| {
            let mut bytes = Vec::new();
            let read = file.rewind().and_then(|()| file.read_to_end(&mut bytes));
            read.map(|_| bytes).map_err(errno)
        });
        beside(number(&bytes, "oom_kill "))
    }
}

/// A pidfd becomes readable when the whole process has exited.
pub fn liveness(pidfd: &OwnedFd) -> Liveness {
    let mut fds = [PollFd::new(pidfd, PollFlags::IN)];
    let now = Timespec::try_from(Duration::ZERO).unwrap_or_default();
    match poll(&mut fds, Some(&now)) {
        Ok(_) => {
            let events = fds[0].revents();
            if events.intersects(PollFlags::ERR | PollFlags::NVAL) {
                Liveness::Unknown
            } else if events.intersects(PollFlags::IN | PollFlags::HUP) {
                Liveness::Exited
            } else {
                Liveness::Alive
            }
        }
        Err(Errno::INTR) => liveness(pidfd),
        Err(_) => Liveness::Unknown,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct System {
    pub boot_id: String,
    pub kernel: String,
    pub logical_cpus: u64,
    pub ticks_per_second: u64,
}

impl System {
    pub fn read() -> Result<System, String> {
        let file = |path: &str| {
            std::fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))
        };
        let logical_cpus = file("/proc/stat")?
            .split(|b| *b == b'\n')
            .filter(|line| line.starts_with(b"cpu") && line.get(3).is_some_and(u8::is_ascii_digit))
            .count() as u64;
        Ok(System {
            boot_id: boot_id()?,
            kernel: text(rustix::system::uname().release().to_bytes()),
            logical_cpus,
            ticks_per_second: rustix::param::clock_ticks_per_second(),
        })
    }
}

fn boot_id() -> Result<String, String> {
    let path = "/proc/sys/kernel/random/boot_id";
    let bytes = std::fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    Ok(text(bytes.trim_ascii()))
}

pub fn own_start_ticks() -> Result<u64, String> {
    std::fs::read("/proc/self/stat")
        .ok()
        .and_then(|bytes| parse_stat(&bytes))
        .map(|stat| stat.start_ticks)
        .ok_or_else(|| "cannot read /proc/self/stat".into())
}

pub fn own_peak_memory() -> Reading<u64> {
    let status = std::fs::read("/proc/self/status");
    let status = status.map_err(errno);
    size(&status, "VmHWM:")
}

/// Those that have ended and been collected.
pub fn own_children_cpu_ticks() -> u64 {
    let stat = std::fs::read("/proc/self/stat").ok();
    let stat = stat.as_deref().and_then(parse_stat);
    stat.map_or(0, |stat| stat.children_cpu_ticks)
}

/// CPU ticks and the highest memory use of a child of this process.
pub fn cost_of(pid: u32) -> Option<(u64, u64)> {
    let stat = parse_stat(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)?;
    let status = std::fs::read(format!("/proc/{pid}/status")).map_err(errno);
    let peak = size(&status, "VmHWM:").value().copied();
    let ticks = stat.cpu_ticks.saturating_add(stat.children_cpu_ticks);
    Some((ticks, peak.unwrap_or(0)))
}

pub fn is_32_bit(pid: u32) -> bool {
    let mut start = [0; 5];
    let program = std::fs::File::open(format!("/proc/{pid}/exe"));
    let read = program.and_then(|mut program| program.read_exact(&mut start));
    read.is_ok() && start == *b"\x7fELF\x01"
}

/// Whether all program code of a process comes from files that this process
/// finds under the same path. Only root can tell. Not so in most containers, or
/// after an update.
pub fn runs_files_of_this_system(pid: u32) -> bool {
    let maps = std::fs::read(format!("/proc/{pid}/maps")).unwrap_or_default();
    maps.split(|byte| *byte == b'\n').all(|line| {
        let Some((range, path)) = program_file(line) else {
            return true;
        };
        let used = std::fs::metadata(format!("/proc/{pid}/map_files/{range}"));
        let found = std::fs::metadata(path);
        match (used, found) {
            (Ok(used), Ok(found)) => (used.dev(), used.ino()) == (found.dev(), found.ino()),
            (Err(error), _) if error.kind() == ErrorKind::NotFound => true,
            _ => false,
        }
    })
}

/// The address range, as in `map_files`, and the path.
fn program_file(line: &[u8]) -> Option<(String, &Path)> {
    let path = line.iter().position(|byte| *byte == b'/')?;
    let (fields, path) = line.split_at(path);
    let mut fields = std::str::from_utf8(fields).ok()?.split_whitespace();
    let (start, end) = fields.next()?.split_once('-')?;
    let is_code = fields.next()?.contains('x');
    let start = start.trim_start_matches('0');
    let range = format!("{start}-{}", end.trim_start_matches('0'));
    is_code.then(|| (range, Path::new(OsStr::from_bytes(path))))
}

/// Every recorded process needs two, and the usual limit is 1,024.
pub fn allow_many_descriptors() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let Rlimit { maximum, .. } = getrlimit(Resource::Nofile);
    let _ = setrlimit(
        Resource::Nofile,
        Rlimit {
            current: maximum,
            maximum,
        },
    );
}

pub fn is_ignored(signal: i32) -> bool {
    std::fs::read("/proc/self/status").is_ok_and(|status| ignores(&status, signal))
}

fn ignores(status: &[u8], signal: i32) -> bool {
    text(status)
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask >> (signal - 1) & 1 == 1)
}

pub fn is_running(pid: u32, start_ticks: u64, its_boot_id: &str) -> bool {
    boot_id().is_ok_and(|now| now == its_boot_id) && has_not_ended(pid, start_ticks)
}

pub fn has_not_ended(pid: u32, start_ticks: u64) -> bool {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok();
    let stat = stat.as_deref().and_then(parse_stat);
    stat.is_some_and(|stat| stat.start_ticks == start_ticks && !stat.has_ended())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// A folder of made-up files. The target's "process handle" is the reading
    /// end of a pipe: it becomes readable, as a pidfd does, on `exit`.
    pub struct Fake {
        pub path: PathBuf,
        exit: std::io::PipeWriter,
    }

    pub const STAT: &str = "42 (demo) S 1 42 42 0 -1 4194304 0 0 0 0 \
        100 50 30 20 20 0 3 0 5000 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";

    impl Fake {
        pub fn new(name: &str) -> (Fake, Target) {
            let path = std::env::temp_dir().join(format!("pa-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            let folder = path.join("42");
            fs::create_dir_all(folder.join("fd")).unwrap();
            for (fd, link) in [("0", "/dev/null"), ("1", "pipe:[7]"), ("2", "pipe:[8]")] {
                symlink(link, folder.join("fd").join(fd)).unwrap();
            }
            let write = |file: &str, content: &str| fs::write(path.join(file), content).unwrap();
            write("42/stat", STAT);
            write(
                "42/status",
                "Name:\tdemo\nTgid:\t42\nVmHWM:\t    300 kB\nVmRSS:\t    200 kB\nVmSwap:\t      0 kB\n",
            );
            write(
                "42/limits",
                "Limit Soft Hard Units\nMax open files            1024                 4096                 files\n",
            );
            write(
                "42/io",
                "rchar: 9\nwchar: 9\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 1\n",
            );
            write("42/cgroup", "0::/system.slice/demo.service\n");
            write("meminfo", "MemTotal: 10 kB\nMemAvailable:  7 kB\n");
            write("vmstat", "oom_kill 2\n");
            write("program", "");
            symlink(path.join("program"), folder.join("exe")).unwrap();

            let (handle, exit) = std::io::pipe().unwrap();
            let root = open_folder(rustix::fs::CWD, path.to_str().unwrap()).unwrap();
            let target = Target {
                pid: 42,
                start_ticks: 5000,
                folder: open_folder(&root, "42").unwrap(),
                root: Rc::new(root),
                pidfd: handle.into(),
                fd_size_counts: false,
            };
            (Fake { path, exit }, target)
        }

        /// Checks that it worked, because root ignores permissions.
        pub fn deny(&self, file: &str) {
            let path = self.path.join("42").join(file);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(
                fs::File::open(&path).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied,
                "this test needs an ordinary user"
            );
        }

        pub fn allow(&self, file: &str) {
            let path = self.path.join("42").join(file);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }

        pub fn write(&self, file: &str, content: &str) {
            fs::write(self.path.join(file), content).unwrap();
        }

        pub fn exit(&mut self) {
            self.exit.write_all(b"x").unwrap();
        }
    }

    impl Target {
        pub fn readings(&self) -> Result<Readings, Gone> {
            self.sample(true).map(|seen| seen.readings)
        }

        /// The writing end of a pipe without a reader reports only an error.
        pub fn break_handle(&mut self) {
            self.pidfd = std::io::pipe().unwrap().1.into();
            // A program that another test starts right now can hold the reading
            // end for a moment.
            while self.liveness() != Liveness::Unknown {
                std::thread::yield_now();
            }
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            self.allow("fd");
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn get(readings: &Readings, metric: Metric) -> &Reading<u64> {
        &readings.values[metric as usize]
    }

    #[test]
    fn every_metric_is_read_from_its_file() {
        let (_fake, target) = Fake::new("all");
        let readings = target.readings().unwrap();
        let expected = [
            (Metric::Cpu, 150),
            (Metric::ChildrenCpu, 50),
            (Metric::Processes, 1),
            (Metric::Memory, 200 * 1024),
            (Metric::Swap, 0),
            (Metric::PeakRss, 300 * 1024),
            (Metric::Threads, 3),
            (Metric::Descriptors, 3),
            (Metric::DescriptorLimit, 1024),
            (Metric::Files, 1),
            (Metric::Sockets, 0),
            (Metric::Pipes, 2),
            (Metric::OtherDescriptors, 0),
            (Metric::ReadBytes, 4096),
            (Metric::WriteBytes, 8192),
            (Metric::CancelledWriteBytes, 1),
        ];
        let host = [
            (Metric::HostAvailable, Reading::Value(7 * 1024)),
            (Metric::HostOomKills, Reading::Value(2)),
        ];
        assert_eq!(target.host(), host);
        let gpu = [Metric::Gpu, Metric::GpuMemory];
        assert_eq!(expected.len() + host.len() + gpu.len(), METRICS.len());
        for metric in gpu {
            assert_eq!(get(&readings, metric).reason(), Some(Reason::NotDue));
        }
        for (metric, value) in expected {
            assert_eq!(get(&readings, metric), &Reading::Value(value), "{metric:?}");
        }
        assert_eq!(readings.start_ticks, Reading::Value(5000));
        assert_eq!(readings.name, Reading::Value("demo".into()));
        assert!(readings.exe.value().unwrap().path.ends_with("/program"));
        assert_eq!(
            target.control_group(),
            Reading::Value("/system.slice/demo.service".into())
        );
    }

    #[test]
    fn missing_files_and_lines_keep_their_reason() {
        let (fake, target) = Fake::new("reasons");
        fake.write("42/limits", "Max open files  many\n");
        fake.write("42/io", "read_bytes: x\nwrite_bytes: 1\n");
        fake.write("vmstat", "pgfault 1\n");
        fs::remove_file(fake.path.join("42/exe")).unwrap();
        let readings = target.readings().unwrap();
        let why = |metric| get(&readings, metric).reason();
        assert_eq!(why(Metric::ReadBytes), Some(Reason::Failed));
        assert_eq!(why(Metric::WriteBytes), None);
        assert_eq!(why(Metric::CancelledWriteBytes), Some(Reason::Unsupported));
        assert_eq!(why(Metric::DescriptorLimit), Some(Reason::Failed));
        assert_eq!(target.host()[1].1.reason(), Some(Reason::Unsupported));
        assert_eq!(why(Metric::Memory), None);
        assert_eq!(readings.exe.reason(), Some(Reason::Unsupported));
    }

    #[test]
    fn one_refused_basic_reading_is_a_refusal() {
        for file in ["stat", "status", "io", "fd"] {
            let (fake, target) = Fake::new(&format!("refused-{file}"));
            assert!(target.readings().is_ok());
            fake.deny(file);
            assert_eq!(target.readings().unwrap_err(), Gone::Refused, "{file}");
        }

        let (fake, target) = Fake::new("refused-exe");
        let closed = fake.path.join("42/closed");
        fs::create_dir(&closed).unwrap();
        fs::write(closed.join("program"), "").unwrap();
        fs::remove_file(fake.path.join("42/exe")).unwrap();
        symlink(closed.join("program"), fake.path.join("42/exe")).unwrap();
        assert!(target.readings().is_ok());
        fake.deny("closed");
        assert_eq!(target.readings().unwrap_err(), Gone::Refused);
        fake.allow("closed");

        fake.deny("limits");
        fake.write("42/io", "");
        fake.write("42/status", "VmRSS: x\nVmSwap: x\n");
        let readings = target.readings().unwrap();
        let why = |metric| get(&readings, metric).reason();
        assert_eq!(why(Metric::DescriptorLimit), Some(Reason::Failed));
        assert_eq!(why(Metric::ReadBytes), Some(Reason::Unsupported));
        assert_eq!(why(Metric::Swap), Some(Reason::Failed));

        fake.write("42/stat", &STAT.replace(") S ", ") Z "));
        fake.deny("io");
        let readings = target.readings().unwrap();
        let why = get(&readings, Metric::ReadBytes).reason();
        assert_eq!(why, Some(Reason::MainThreadExited));
    }

    fn kinds(readings: &Readings) -> [Reading<u64>; 4] {
        KINDS.map(|metric| get(readings, metric).clone())
    }

    #[test]
    fn a_link_tells_the_kind() {
        for (link, expected) in [
            ("/home/me/file", Metric::Files),
            ("/home/me/deleted (deleted)", Metric::Files),
            ("/socket:[7]", Metric::Files),
            ("/memfd:shared (deleted)", Metric::Files),
            ("/dev/null", Metric::Files),
            ("socket:[7]", Metric::Sockets),
            ("pipe:[7]", Metric::Pipes),
            ("anon_inode:[eventpoll]", Metric::OtherDescriptors),
            ("anon_inode:inotify", Metric::OtherDescriptors),
            ("net:[4026531840]", Metric::OtherDescriptors),
        ] {
            assert_eq!(KINDS[kind(link.as_bytes())], expected, "{link}");
        }
    }

    #[test]
    fn a_look_finds_an_open_graphics_device() {
        let (fake, target) = Fake::new("card");
        let graphics = || target.sample(true).unwrap().look.unwrap().graphics;
        assert_eq!(graphics(), Reading::Value(Device::None));
        let folder = fake.path.join("42/fd");
        for (fd, path, expected) in [
            ("3", "/dev/nvidiactl", Device::None),
            ("4", "/dev/dri/renderD128", Device::Other),
            ("5", "/dev/nvidia1", Device::Nvidia),
        ] {
            symlink(path, folder.join(fd)).unwrap();
            assert_eq!(graphics(), Reading::Value(expected));
        }
    }

    #[test]
    fn a_sample_without_a_look_has_no_counts() {
        let (_fake, target) = Fake::new("no-look");
        let Seen { readings, look, .. } = target.sample(false).unwrap();
        assert!(look.is_none());
        assert_eq!(
            kinds(&readings),
            [(); 4].map(|()| Reading::missing(Reason::NotDue))
        );
        assert_eq!(get(&readings, Metric::Descriptors), &Reading::Value(3));
    }

    #[test]
    fn a_failed_look_counts_nothing() {
        let (fake, mut target) = Fake::new("failed-look");
        // Then the number of descriptors needs no list.
        target.fd_size_counts = true;
        fake.deny("fd");
        let Seen { readings, look, .. } = target.sample(true).unwrap();
        let failed = Reading::missing(Reason::Failed);
        assert_eq!(kinds(&readings), [(); 4].map(|()| failed.clone()));
        assert_eq!(look.unwrap().graphics, Reading::missing(Reason::Failed));
        assert!(get(&readings, Metric::Descriptors).value().is_some());
    }

    #[test]
    fn an_ended_main_thread_is_not_zero_memory() {
        let (fake, target) = Fake::new("zombie");
        fake.write("42/stat", &STAT.replace(") S ", ") Z "));
        fake.write("42/status", "Name:\tdemo\nTgid:\t42\n");
        let Seen { readings, look, .. } = target.sample(true).unwrap();
        let exited = Reading::missing(Reason::MainThreadExited);
        assert_eq!(look.unwrap().graphics, exited);
        for metric in METRICS.into_iter().filter(|metric| !metric.is_host()) {
            let expected = match metric {
                Metric::Processes | Metric::Cpu | Metric::ChildrenCpu | Metric::Threads => None,
                Metric::Gpu | Metric::GpuMemory => Some(Reason::NotDue),
                _ => Some(Reason::MainThreadExited),
            };
            assert_eq!(get(&readings, metric).reason(), expected, "{metric:?}");
        }
        assert_eq!(readings.exe.reason(), Some(Reason::MainThreadExited));

        fake.write("42/stat", STAT);
        let readings = target.readings().unwrap();
        let why = get(&readings, Metric::Descriptors).reason();
        assert_eq!(why, Some(Reason::MainThreadExited));
    }

    #[test]
    fn a_kernel_thread_has_no_memory_to_measure() {
        let (fake, target) = Fake::new("kthread");
        fake.write("42/stat", &STAT.replace("4194304", "2129984"));
        fake.write("42/status", "Name:\tdemo\nTgid:\t42\n");
        let readings = target.readings().unwrap();
        let why = get(&readings, Metric::Memory).reason();
        assert_eq!(why, Some(Reason::Unsupported));
    }

    #[test]
    fn a_sample_is_discarded_if_the_target_is_gone_afterwards() {
        let (mut fake, target) = Fake::new("gone");
        assert!(target.readings().is_ok());
        fake.exit();
        assert!(read(&target.folder, "stat").is_ok());
        assert_eq!(target.readings().unwrap_err(), Gone::Exited);
    }

    #[test]
    fn a_broken_handle_is_not_an_exit() {
        let (_fake, mut target) = Fake::new("broken");
        target.break_handle();
        assert_eq!(target.readings().unwrap_err(), Gone::Unknown);
    }

    #[test]
    fn names_cannot_confuse_the_parser() {
        let stat = parse_stat(STAT.replace("demo", "a) R 1 (b\n\x1b[2J)").as_bytes()).unwrap();
        assert_eq!(
            (stat.name.as_str(), stat.state),
            ("a) R 1 (b\n\x1b[2J)", b'S')
        );
        assert_eq!((stat.kin.parent, stat.start_ticks), (1, 5000));

        let mut bytes = STAT.replace("demo", "a?b").into_bytes();
        bytes[5] = 0xff;
        assert_eq!(parse_stat(&bytes).unwrap().name, "a\\xffb");
        assert_eq!(parse_stat(b"42 (demo) S 1"), None);
        assert_eq!(parse_stat(b""), None);
        assert_eq!(parse_stat(b") ("), None);
    }

    #[test]
    fn the_kernels_answers_are_told_apart() {
        use OpenError::*;
        let alive = Ok(Liveness::Alive);
        let thread = |owner| Some(Thread { owner });
        let cases = [
            (Ok(()), alive, Some(42), None),
            (Err(Errno::NOENT), Err(Errno::SRCH), None, Some(Absent)),
            (Err(Errno::NOENT), alive, None, Some(Refused)),
            (Err(Errno::PERM), alive, None, Some(Refused)),
            (Ok(()), Ok(Liveness::Exited), Some(42), Some(Exited)),
            (Err(Errno::NOENT), Ok(Liveness::Exited), None, Some(Exited)),
            (Ok(()), Err(Errno::NOENT), Some(7), thread(Some(7))),
            (Ok(()), Err(Errno::INVAL), Some(7), thread(Some(7))),
            (Err(Errno::NOENT), Err(Errno::NOENT), None, thread(None)),
            (
                Err(Errno::NOENT),
                Err(Errno::INVAL),
                None,
                Some(Inconclusive),
            ),
            (Ok(()), Err(Errno::INVAL), Some(42), Some(Inconclusive)),
            (Ok(()), Err(Errno::MFILE), Some(42), Some(Inconclusive)),
            (Err(Errno::MFILE), alive, None, Some(Inconclusive)),
        ];
        for (folder, pidfd, owner, expected) in cases {
            let answer = classify(42, folder, pidfd, owner);
            assert_eq!(answer, expected, "{folder:?} {pidfd:?} {owner:?}");
        }
        assert_eq!(
            Inconclusive.message(42, false),
            "42 does not exist or is not accessible."
        );
        assert_eq!(Refused.message(42, false), "42 requires root. Use sudo.");
        assert_eq!(
            Refused.message(42, true),
            "42 cannot be read, even with sudo."
        );
    }

    #[test]
    fn exit_information_is_used_only_if_marked_as_present() {
        let info = |mask, exit_code, supported_mask| {
            interpret_exit(Ok(PidfdInfo {
                mask,
                exit_code,
                supported_mask,
                ..PidfdInfo::default()
            }))
        };
        assert_eq!(info(INFO_EXIT, 3 << 8, 0), Some(Exit::Code(3)));
        assert_eq!(info(INFO_EXIT, 9, 0), Some(Exit::Signal(9)));
        // 0x80 only says that memory was dumped.
        assert_eq!(info(INFO_EXIT, 11 | 0x80, 0), Some(Exit::Signal(11)));

        let missing = |reason| Some(Exit::Missing(reason));
        assert_eq!(info(0, 0, 0), None);
        assert_eq!(info(INFO_SUPPORTED_MASK, 0, INFO_EXIT), None);
        assert_eq!(
            info(INFO_SUPPORTED_MASK, 0, 7),
            missing(NoExit::Unsupported)
        );
        assert_eq!(
            interpret_exit(Err(Errno::NOTTY)),
            missing(NoExit::Unsupported)
        );
        assert_eq!(interpret_exit(Err(Errno::PERM)), missing(NoExit::Denied));
        assert_eq!(interpret_exit(Err(Errno::SRCH)), missing(NoExit::Failed));
        assert_eq!(size_of::<PidfdInfo>(), 80);
        assert_eq!(std::mem::offset_of!(PidfdInfo, exit_code), 60);
        assert_eq!(std::mem::offset_of!(PidfdInfo, supported_mask), 72);
    }

    #[test]
    fn a_handle_that_is_no_pidfd_has_no_exit_information() {
        let (_fake, target) = Fake::new("no-info");
        let expected = Exit::Missing(NoExit::Unsupported);
        assert_eq!(target.exit_cause(), Some(expected));
    }

    #[test]
    fn older_control_groups_are_kept_as_they_are() {
        let (fake, target) = Fake::new("cgroup");
        fake.write("42/cgroup", "2:cpu:/a\n1:memory:/b\n");
        assert_eq!(
            target.control_group(),
            Reading::Value("2:cpu:/a; 1:memory:/b".into())
        );
    }

    #[test]
    fn only_the_group_with_the_right_id_is_a_container() {
        let (fake, target) = Fake::new("container");
        let id = "ab".repeat(32);
        let why = |line: &str| {
            fake.write("42/cgroup", line);
            ControlGroup::of(&target, &id).unwrap_err()
        };
        let other = format!("0::/docker-{}.scope\n", "cd".repeat(32));
        assert_eq!(
            why("0::/system.slice/demo.service\n"),
            NoContainer::Elsewhere
        );
        assert_eq!(why(&other), NoContainer::Elsewhere);
        let old = format!("2:cpu:/docker/{id}\n1:memory:/docker/{id}\n");
        assert_eq!(why(&old), NoContainer::Version1);

        let whole = "/system.slice/docker-abab.scope";
        for below in ["", "/init.scope", "/system.slice/x.service"] {
            assert_eq!(whole_group(&format!("{whole}{below}"), "abab"), Some(whole));
        }
        assert_eq!(
            whole_group("/docker/abab/init", "abab"),
            Some("/docker/abab")
        );
    }

    #[test]
    fn the_figures_and_limits_of_a_group_are_read() {
        let (fake, _target) = Fake::new("group");
        for (file, content) in [
            ("cgroup.procs", "42\n0\n43\n"),
            (
                "cpu.stat",
                "nr_periods 5\nusage_usec 1234567\nnr_throttled 3\n",
            ),
            ("memory.current", "1000\n"),
            ("memory.stat", "anon 5\nactive_file 7\ninactive_file 300\n"),
            ("memory.max", "max\n"),
            ("cpu.max", "max 100000\n"),
            ("memory.events", "oom 3\noom_kill 2\noom_group_kill 1\n"),
        ] {
            fake.write(file, content);
        }
        let group = ControlGroup::open("", fake.path.to_str().unwrap()).unwrap();
        assert_eq!(group.pids(), Ok(vec![42, 0, 43]));
        let figures = |group: &ControlGroup| group.figures(100).map(|(_, reading)| reading);
        let unsupported = || Reading::missing(Reason::Unsupported);
        assert_eq!(
            figures(&group),
            [Reading::Value(123), Reading::Value(700), unsupported()]
        );
        let limits = Limits {
            memory_limit_bytes: Reading::Value(None),
            cpu_limit_percent: Reading::Value(None),
            cpu_limited_ms: Some(300),
            oom_kills: Reading::Value(2),
        };
        assert_eq!(group.limits(), limits);

        fake.write("memory.current", "200\n");
        fake.write("memory.swap.current", "4096\n");
        fake.write("memory.max", "536870912\n");
        fake.write("cpu.max", "150000 100000\n");
        fake.write("memory.events", "oom_kill 3\n");
        assert_eq!(group.oom_kills(), Reading::Value(3));
        fs::remove_file(fake.path.join("memory.events")).unwrap();
        let group = ControlGroup::open("", fake.path.to_str().unwrap()).unwrap();
        let figures = figures(&group);
        assert_eq!(figures[1..], [Reading::Value(200), Reading::Value(4096)]);
        let limits = Limits {
            memory_limit_bytes: Reading::Value(Some(536_870_912)),
            cpu_limit_percent: Reading::Value(Some(150.0)),
            cpu_limited_ms: Some(300),
            oom_kills: unsupported(),
        };
        assert_eq!(group.limits(), limits);
        fs::remove_file(fake.path.join("cpu.max")).unwrap();
        let limits = group.limits();
        assert_eq!(limits.cpu_limit_percent.reason(), unsupported().reason());
        assert_eq!(limits.cpu_limited_ms, None);
    }

    #[test]
    fn an_ignored_hangup_is_noticed() {
        assert!(ignores(b"Name:\tx\nSigIgn:\t0000000000001001\n", 1));
        assert!(!ignores(b"SigIgn:\t0000000000001000\n", 1));
        assert!(!ignores(b"", 1));
    }

    /// Has answered once, so it is past its start, when the loader briefly holds
    /// library files open.
    fn settled_process() -> std::process::Child {
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(b"x").unwrap();
        let mut answer = [0];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut answer)
            .unwrap();
        child
    }

    #[test]
    fn a_real_process_is_identified_and_read() {
        let mut child = settled_process();
        let target = Target::open(child.id()).unwrap();
        let stat = fs::read(format!("/proc/{}/stat", child.id())).unwrap();
        assert_eq!(target.start_ticks, parse_stat(&stat).unwrap().start_ticks);

        let readings = target.readings().unwrap();
        let gpu = [Metric::Gpu, Metric::GpuMemory];
        let of_process = |metric: &Metric| !gpu.contains(metric) && !metric.is_host();
        for metric in METRICS.into_iter().filter(of_process) {
            assert!(
                get(&readings, metric).value().is_some(),
                "{metric:?}: {:?}",
                get(&readings, metric)
            );
        }
        let listed = fs::read_dir(format!("/proc/{}/fd", child.id())).unwrap();
        let listed = Reading::Value(listed.count() as u64);
        assert_eq!(get(&readings, Metric::Descriptors), &listed);
        let slow = Target {
            fd_size_counts: false,
            ..target
        };
        assert_eq!(slow.descriptors(), listed);

        let exe = readings.exe.value().unwrap();
        let link = fs::read_link(format!("/proc/{}/exe", child.id())).unwrap();
        assert_eq!(Path::new(&exe.path), link);
        assert_eq!(exe.inode, fs::metadata(link).unwrap().ino());

        assert_eq!(slow.liveness(), Liveness::Alive);
        child.kill().unwrap();
        while slow.liveness() == Liveness::Alive {}
        assert!(read(&slow.folder, "stat").is_ok());
        assert_eq!(slow.readings().unwrap_err(), Gone::Exited);
        assert_eq!(Target::open(child.id()).unwrap_err(), OpenError::Exited);

        child.wait().unwrap();
        assert!(read(&slow.folder, "stat").is_err());
        assert_eq!(Target::open(child.id()).unwrap_err(), OpenError::Absent);
    }

    /// The kernel refuses some files of a process that is about to end, while
    /// it still counts as alive. That must not look like a refusal.
    #[test]
    fn a_process_that_ends_is_never_refused_or_counted_in_part() {
        use std::io::Read;
        use std::process::{Command, Stdio};
        let ends = "[os.open('/dev/null', 0) for _ in range(300)]\n\
                    print(flush=True); time.sleep(0.005)";
        let thread = format!(
            "import ctypes, os, threading, time\n\
             threading.Thread(target=time.sleep, args=(0.05,)).start()\n\
             {ends}; ctypes.CDLL(None).pthread_exit(None)"
        );
        let process = format!("import os, time\n{ends}");
        std::thread::scope(|scope| {
            for script in [&thread, &process] {
                scope.spawn(move || {
                    for _ in 0..40 {
                        let mut child = Command::new("python3")
                            .args(["-S", "-c", script])
                            .stdout(Stdio::piped())
                            .spawn()
                            .unwrap();
                        let out = child.stdout.as_mut().unwrap();
                        out.read_exact(&mut [0]).unwrap();
                        // On a slow computer it can end before it is opened.
                        match Target::open(child.id()) {
                            Err(error) => assert_eq!(error, OpenError::Exited),
                            Ok(target) => loop {
                                match target.readings() {
                                    Ok(readings) => match get(&readings, Metric::Files) {
                                        Reading::Value(files) => assert!(*files >= 300),
                                        Reading::Missing { missing } => {
                                            assert_eq!(*missing, Reason::MainThreadExited);
                                        }
                                    },
                                    Err(gone) => {
                                        assert_eq!(gone, Gone::Exited);
                                        break;
                                    }
                                }
                            },
                        }
                        child.wait().unwrap();
                    }
                });
            }
        });
    }

    #[test]
    fn init_requires_root() {
        assert_eq!(Target::open(1).unwrap_err(), OpenError::Refused);
    }

    #[test]
    fn program_files_are_found_among_the_maps() {
        let file = |line: &'static str| program_file(line.as_bytes());
        let code = file("00401000-7f0000402000 r-xp 00001000 fd:00 77    /opt/my app (deleted)");
        let (range, path) = code.unwrap();
        assert_eq!(range, "401000-7f0000402000");
        assert_eq!(path, Path::new("/opt/my app (deleted)"));
        for other in [
            "7f01000-7f02000 r--p 00001000 fd:00 77    /usr/lib/libc.so.6",
            "7f01000-7f02000 r-xp 00000000 00:00 0     [vdso]",
            "7f01000-7f02000 rwxp 00000000 00:00 0 ",
            "",
        ] {
            assert_eq!(file(other), None, "{other}");
        }
    }

    #[test]
    fn a_thread_id_names_its_process() {
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                tell.send(rustix::thread::gettid()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
            });
            let thread = told.recv().unwrap().as_raw_pid() as u32;
            let error = Target::open(thread).unwrap_err();
            let owner = std::process::id();
            assert_eq!(error, OpenError::Thread { owner: Some(owner) });
            assert_eq!(
                error.message(thread, false),
                format!("{thread} is a thread. Use {owner}.")
            );
        });
    }

    #[test]
    fn a_running_process_needs_all_three_identity_values() {
        let boot = boot_id().unwrap();
        let start = own_start_ticks().unwrap();
        assert!(is_running(std::process::id(), start, &boot));
        assert!(!is_running(std::process::id(), start + 1, &boot));
        assert!(!is_running(std::process::id(), start, "another boot"));
        assert!(own_peak_memory().value().is_some_and(|bytes| *bytes > 0));
    }
}
