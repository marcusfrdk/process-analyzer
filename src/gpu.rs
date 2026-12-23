use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsString};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, recv, send};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, set_parent_process_death_signal};
use rustix::time::ClockId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::linux::{self, Liveness};
use crate::record::{FAILED, OK, own_use, read_clock};
use crate::report::{Card, Gpu, Use};
use crate::split;
use crate::timeline::{Part, Reading, Reason, sum};
use nvml::{Code, Library};

pub const READER: &str = "pa-gpu";
const PERIOD_MS: u64 = 1000;
/// Looking back for a shorter time gives empty answers for a busy program.
const LOOK_BACK_US: u64 = 1_000_000;
const START_LIMIT: Duration = Duration::from_secs(1);
const ANSWER_LIMIT: Duration = Duration::from_millis(100);
const END_LIMIT: Duration = Duration::from_secs(1);
const STEP: Duration = Duration::from_millis(5);
const LONGEST_MESSAGE: usize = 128 * 1024;

const LATE: &str = "the GPU reader did not answer in time";
const ENDED: &str = "the GPU reader ended early";
const MALFORMED: &str = "the GPU reader sent a malformed answer";
const HIDDEN: &str = "the driver hides its programs in a container";
pub const OTHER: &str = "the program has a graphics device open that cannot be read";

/// Use and memory.
pub type Figures = [Reading<u64>; 2];

/// Lets a test provide its own cards and library.
fn test_folder() -> Option<OsString> {
    let folder = || std::env::var_os("PROCESS_ANALYZER_TEST_GPU");
    cfg!(debug_assertions).then(folder).flatten()
}

/// What a program has open. An NVIDIA card often comes with one of the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Device {
    None,
    Other,
    Nvidia,
}

impl Device {
    pub fn from_path(path: &[u8]) -> Device {
        let folder = test_folder().unwrap_or("/dev".into());
        let Some(name) = path.strip_prefix(folder.as_bytes()) else {
            return Device::None;
        };
        let is_number = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_digit);
        if name.strip_prefix(b"/nvidia").is_some_and(is_number) {
            Device::Nvidia
        } else if name.starts_with(b"/dri/") || name == b"/kfd" {
            Device::Other
        } else {
            Device::None
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    driver: String,
    cards: Vec<Card>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    /// None if there is nothing to add to the recording.
    figures: Option<Figures>,
    /// Those that the driver knows.
    programs: Vec<(u32, [u64; 2])>,
    problem: Option<String>,
    own: Use,
}

enum Trouble {
    Late,
    Ended(String),
}

struct Link {
    socket: OwnedFd,
    started: Instant,
    is_ready: bool,
    is_busy: bool,
}

/// The process that reads the card, as seen by the one that records.
pub struct Reader {
    process: Option<Child>,
    link: Result<Link, String>,
    last_ms: Option<u64>,
    pub own: Option<Use>,
}

impl Reader {
    pub fn start(pid: u32) -> Reader {
        let started = split::pair().and_then(|(ours, theirs)| {
            let mut command = Command::new("/proc/self/exe");
            command.arg0(READER).arg(pid.to_string()).stdin(theirs);
            command.stdout(Stdio::null()).stderr(Stdio::null());
            Ok((ours, command.spawn()?))
        });
        let (process, link) = match started {
            Ok((socket, process)) => {
                let link = Link {
                    socket,
                    started: Instant::now(),
                    is_ready: false,
                    is_busy: false,
                };
                (Some(process), Ok(link))
            }
            Err(error) => (None, Err(format!("cannot start the GPU reader: {error}"))),
        };
        Reader {
            process,
            link,
            last_ms: None,
            own: None,
        }
    }

    /// Returns None if no reading was due. `planned_ms` is when the sample
    /// should have been taken, because a sample that is a little early would
    /// otherwise lose its reading.
    pub fn read(&mut self, planned_ms: u64, parts: &mut [Part], gpu: &mut Gpu) -> Option<Figures> {
        let last_ms = self.last_ms;
        if last_ms.is_some_and(|last_ms| planned_ms.saturating_sub(last_ms) < PERIOD_MS) {
            return None;
        }
        let asked = match &mut self.link {
            Ok(link) => link.ask(parts, gpu),
            Err(problem) => Err(Trouble::Ended(problem.clone())),
        };
        let problem = match asked {
            Ok(None) => return None,
            Ok(Some(answer)) => {
                self.last_ms = Some(planned_ms);
                self.own = Some(answer.own);
                let figures = answer.figures.iter().flatten();
                gpu.answered |= figures.clone().any(|figure| figure.value().is_some());
                gpu.problem = answer.problem.or(gpu.problem.take());
                for part in parts {
                    let mut programs = answer.programs.iter();
                    let own = programs.find(|(pid, _)| *pid == part.pid);
                    part.gpu = own.map(|(_, figures)| *figures);
                }
                return answer.figures;
            }
            Err(Trouble::Late) => LATE.into(),
            Err(Trouble::Ended(problem)) => {
                self.link = Err(problem.clone());
                if let Some(process) = &mut self.process {
                    let _ = process.kill();
                }
                problem
            }
        };
        self.last_ms = Some(planned_ms);
        gpu.problem = Some(problem);
        Some([(); 2].map(|()| Reading::missing(Reason::Failed)))
    }

    /// The reader exits once the connection is closed.
    pub fn stop(&mut self) {
        self.link = Err(ENDED.into());
    }

    pub fn wait(self) {
        let Some(mut process) = self.process else {
            return;
        };
        let deadline = Instant::now() + END_LIMIT;
        while let Ok(None) = process.try_wait() {
            if Instant::now() >= deadline {
                let _ = process.kill();
                return;
            }
            std::thread::sleep(STEP);
        }
    }
}

impl Link {
    fn ask(&mut self, parts: &[Part], gpu: &mut Gpu) -> Result<Option<Answer>, Trouble> {
        if !self.is_ready {
            match receive::<Result<Hello, String>>(&self.socket, Duration::ZERO)? {
                Some(hello) => {
                    let hello = hello.map_err(Trouble::Ended)?;
                    gpu.driver = Some(hello.driver);
                    gpu.cards = hello.cards;
                    self.is_ready = true;
                }
                None if self.started.elapsed() < START_LIMIT => return Ok(None),
                None => return Err(Trouble::Late),
            }
        }
        if self.is_busy {
            let late: Option<Answer> = receive(&self.socket, Duration::ZERO)?;
            late.ok_or(Trouble::Late)?;
            self.is_busy = false;
        }
        let programs: Vec<_> = parts.iter().map(|p| (p.pid, p.start_ticks)).collect();
        let question = serde_json::to_vec(&programs).map_err(|_| Trouble::Ended(ENDED.into()))?;
        send(
            &self.socket,
            &question,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        )
        .map_err(|_| Trouble::Ended(ENDED.into()))?;
        self.is_busy = true;
        let answer = receive(&self.socket, ANSWER_LIMIT)?.ok_or(Trouble::Late)?;
        self.is_busy = false;
        Ok(Some(answer))
    }
}

/// Returns None if nothing came in time.
fn receive<T: DeserializeOwned>(socket: &OwnedFd, wait: Duration) -> Result<Option<T>, Trouble> {
    let deadline = Instant::now() + wait;
    let mut buffer = vec![0; LONGEST_MESSAGE + 1];
    loop {
        match recv(socket, buffer.as_mut_slice(), RecvFlags::DONTWAIT) {
            Ok((0, _)) => return Err(Trouble::Ended(ENDED.into())),
            Ok((length, _)) => {
                let answer = buffer.get(..length).filter(|_| length <= LONGEST_MESSAGE);
                let answer = answer.and_then(|answer| serde_json::from_slice(answer).ok());
                return match answer {
                    Some(answer) => Ok(Some(answer)),
                    None => Err(Trouble::Ended(MALFORMED.into())),
                };
            }
            Err(Errno::AGAIN | Errno::INTR) => {}
            Err(_) => return Err(Trouble::Ended(ENDED.into())),
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        split::events(socket, PollFlags::IN, Some(left));
    }
}

/// A list that this kind of card does not have is no failure.
fn reason(code: Code) -> Reason {
    match code {
        nvml::NOT_SUPPORTED | nvml::FUNCTION_NOT_FOUND => Reason::Unsupported,
        _ => Reason::Failed,
    }
}

fn known<T>(found: Result<T, Code>) -> Reading<T> {
    match found {
        Ok(found) => Reading::Value(found),
        Err(code) => Reading::missing(reason(code)),
    }
}

/// Finds a program's memory in the lists of graphics and compute programs. A
/// program that is in both has its full memory in each.
fn held(pid: u32, lists: &[Result<Vec<nvml::Process>, Code>; 2]) -> Result<Option<u64>, Code> {
    let listed = lists.iter().flatten().flatten();
    let memory = listed.filter(|process| process.pid == pid);
    if let Some(memory) = memory.map(|process| process.memory).max() {
        return Ok(Some(memory));
    }
    match lists {
        [Err(one), Err(other)] if reason(*one) == Reason::Unsupported => Err(*other),
        [Err(code), Err(_)] => Err(*code),
        [Err(code), Ok(_)] | [Ok(_), Err(code)] if reason(*code) == Reason::Failed => Err(*code),
        _ => Ok(None),
    }
}

type Found = Result<Option<[Result<u64, Code>; 2]>, Code>;

/// Adds up all cards. One missing figure makes the sum missing. Returns None if
/// no card knows the program.
fn total(cards: &[Found]) -> (Option<Figures>, Option<Code>) {
    let mut sums: Option<[Result<u64, Code>; 2]> = None;
    for card in cards {
        let figures = match card {
            Ok(None) => continue,
            Ok(Some(figures)) => *figures,
            Err(code) => [Err(*code); 2],
        };
        let sums = sums.get_or_insert([Ok(0); 2]);
        for (sum, figure) in sums.iter_mut().zip(figures) {
            *sum = sum.and_then(|sum| Ok(sum.saturating_add(figure?)));
        }
    }
    let problem = sums.and_then(|sums| sums.into_iter().find_map(Result::err));
    (sums.map(|sums| sums.map(known)), problem)
}

struct Source {
    library: Library,
    /// With the programs that the card has ever listed.
    cards: Vec<(Result<nvml::Device, Code>, BTreeSet<u32>)>,
    sees_every_program: bool,
}

/// In another PID namespace than the first one, the driver's lists are empty.
fn is_first_pid_namespace() -> bool {
    const FIRST: &str = "pid:[4026531836]";
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|link| link.as_os_str() == FIRST)
}

fn is_alive(pid: u32, start_ticks: u64) -> bool {
    if std::fs::exists(format!("/proc/{pid}/stat")).unwrap_or(false) {
        return linux::has_not_ended(pid, start_ticks);
    }
    // Some systems hide the processes of other users, but not from this.
    let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
    let handle = pid.and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok());
    handle.is_some_and(|handle| linux::liveness(&handle) == Liveness::Alive)
}

impl Source {
    fn open() -> Result<(Source, Hello), String> {
        let name = match test_folder() {
            Some(folder) => [folder.into_vec(), b"/libnvidia-ml.so.1".to_vec()].concat(),
            None => b"libnvidia-ml.so.1".to_vec(),
        };
        let library = Library::open(&CString::new(name).map_err(|error| error.to_string())?)?;
        let explain = |code| library.describe(code);
        library.start().map_err(explain)?;
        let devices = library.devices().map_err(explain)?;
        if devices.is_empty() {
            return Err("the driver found no card".into());
        }
        let hello = Hello {
            driver: library.driver().map_err(explain)?,
            cards: devices
                .iter()
                .map(|device| Card {
                    name: known(device.and_then(|device| library.name(device))),
                    memory_bytes: known(device.and_then(|device| library.memory(device))),
                })
                .collect(),
        };
        let source = Source {
            library,
            cards: devices
                .into_iter()
                .map(|device| (device, BTreeSet::new()))
                .collect(),
            sees_every_program: is_first_pid_namespace(),
        };
        Ok((source, hello))
    }

    /// The first program is the chosen one.
    fn read(&mut self, programs: &[(u32, u64)]) -> Answer {
        let since_us = (read_clock(ClockId::Realtime) / 1000).saturating_sub(LOOK_BACK_US);
        let library = &self.library;
        let mut found: Vec<Vec<Found>> = programs.iter().map(|_| Vec::new()).collect();
        for (device, listed) in &mut self.cards {
            let lists = device.map(|device| library.processes(device));
            let held: Vec<_> = programs
                .iter()
                .map(|(pid, _)| held(*pid, lists.as_ref().map_err(|code| *code)?))
                .collect();
            let holders = programs.iter().zip(&held);
            let holders = holders.filter(|(_, held)| matches!(held, Ok(Some(_))));
            listed.extend(holders.map(|((pid, _), _)| *pid));
            listed.retain(|pid| programs.iter().any(|(other, _)| other == pid));
            let used = match (*device, listed.is_empty()) {
                (Ok(device), false) => library.used(device, since_us),
                (device, _) => device.map(|_| Vec::new()),
            };
            for (((pid, _), held), found) in programs.iter().zip(held).zip(&mut found) {
                found.push(held.map(|memory| {
                    // The list of use can contain programs of other PID namespaces.
                    if !listed.contains(pid) {
                        return None;
                    }
                    let used = used.as_ref().map_err(|code| *code).map(|programs| {
                        let own = programs.iter().filter(|program| program.pid == *pid);
                        let latest = own.max_by_key(|program| program.at_us);
                        latest.map_or(0, |program| program.percent.into())
                    });
                    let memory = match memory {
                        Some(nvml::NOT_AVAILABLE) => Err(nvml::NOT_SUPPORTED),
                        memory => Ok(memory.unwrap_or(0)),
                    };
                    Some([used, memory])
                }));
            }
        }

        let mut problem = None;
        let mut figures: Option<Figures> = None;
        let mut known = Vec::new();
        for (i, (pid, start_ticks)) in programs.iter().enumerate() {
            // Checked last, because the card may forget an exited program first.
            if !is_alive(*pid, *start_ticks) {
                if i == 0 {
                    return Answer {
                        figures: None,
                        programs: Vec::new(),
                        problem: None,
                        own: own_use(0),
                    };
                }
                continue;
            }
            let (Some(own), code) = total(&found[i]) else {
                continue;
            };
            problem = problem.or(code.map(|code| library.describe(code)));
            if let [Reading::Value(used), Reading::Value(memory)] = own {
                known.push((*pid, [used, memory]));
            }
            figures = Some(match figures {
                Some([used, memory]) => {
                    let [own_use, own_memory] = own;
                    [sum([used, own_use]), sum([memory, own_memory])]
                }
                None => own,
            });
        }
        let figures = figures.unwrap_or_else(|| {
            if self.sees_every_program {
                return [Reading::Value(0), Reading::Value(0)];
            }
            problem = Some(HIDDEN.into());
            [(); 2].map(|()| Reading::missing(Reason::Unsupported))
        });
        Answer {
            figures: Some(figures),
            programs: known,
            problem,
            own: own_use(0),
        }
    }
}

/// The reader itself. It ends when the connection closes, or is ended with the
/// process that started it, even while the library hangs.
pub fn serve() -> u8 {
    let is_ready = split::ignore_stop_signals().is_ok()
        && set_parent_process_death_signal(Some(Signal::KILL)).is_ok();
    let socket = std::io::stdin().as_fd().try_clone_to_owned();
    let (true, Ok(socket)) = (is_ready, socket) else {
        return FAILED;
    };
    let say = |message: Result<Vec<u8>, serde_json::Error>| {
        let message = message.ok();
        let sent = message.map(|message| send(&socket, &message, SendFlags::NOSIGNAL));
        sent.is_some_and(|sent| sent.is_ok())
    };
    let (mut source, hello) = match Source::open() {
        Ok((source, hello)) => (source, hello),
        Err(problem) => {
            say(serde_json::to_vec(&Err::<Hello, _>(problem)));
            return FAILED;
        }
    };
    if !say(serde_json::to_vec(&Ok::<_, String>(hello))) {
        return FAILED;
    }
    let mut buffer = vec![0; LONGEST_MESSAGE];
    loop {
        let length = match recv(&socket, buffer.as_mut_slice(), RecvFlags::empty()) {
            Err(Errno::INTR) => continue,
            Ok((length @ 1.., _)) => length,
            _ => return OK,
        };
        let programs = serde_json::from_slice::<Vec<(u32, u64)>>(&buffer[..length]);
        let is_said =
            programs.is_ok_and(|programs| say(serde_json::to_vec(&source.read(&programs))));
        if !is_said {
            return OK;
        }
    }
}

/// NVIDIA's library, as declared in its header `nvml.h`.
#[allow(unsafe_code)]
mod nvml {
    use super::{CStr, linux};
    use std::ffi::{c_char, c_int, c_uint, c_ulonglong, c_void};

    pub type Code = c_uint;
    const SUCCESS: Code = 0;
    pub const NOT_SUPPORTED: Code = 3;
    const NOT_FOUND: Code = 6;
    const INSUFFICIENT_SIZE: Code = 7;
    pub const FUNCTION_NOT_FOUND: Code = 13;
    pub const NOT_AVAILABLE: u64 = u64::MAX;

    const RTLD_NOW: c_int = 2;
    const TEXT: usize = 96;
    const MOST_PROGRAMS: usize = 1 << 16;

    unsafe extern "C" {
        fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    #[derive(Clone, Copy)]
    pub struct Device(*mut c_void);

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Process {
        pub pid: c_uint,
        pub memory: c_ulonglong,
        pub instances: [c_uint; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Program {
        pub pid: c_uint,
        pub at_us: c_ulonglong,
        pub percent: c_uint,
        others: [c_uint; 3],
    }

    #[repr(C)]
    #[derive(Default)]
    struct Memory {
        total: c_ulonglong,
        free: c_ulonglong,
        used: c_ulonglong,
    }

    type Text = unsafe extern "C" fn(*mut c_char, c_uint) -> Code;
    type List = unsafe extern "C" fn(*mut c_void, *mut c_uint, *mut Process) -> Code;
    type Used = unsafe extern "C" fn(*mut c_void, *mut Program, *mut c_uint, c_ulonglong) -> Code;

    pub struct Library {
        init: Option<unsafe extern "C" fn() -> Code>,
        describe: Option<unsafe extern "C" fn(Code) -> *const c_char>,
        driver: Option<Text>,
        count: Option<unsafe extern "C" fn(*mut c_uint) -> Code>,
        device: Option<unsafe extern "C" fn(c_uint, *mut *mut c_void) -> Code>,
        name: Option<unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> Code>,
        memory: Option<unsafe extern "C" fn(*mut c_void, *mut Memory) -> Code>,
        graphics: Option<List>,
        compute: Option<List>,
        used: Option<Used>,
    }

    /// # Safety
    ///
    /// `library` must come from `dlopen`, and `F` must be a function pointer
    /// with the signature of the function that has this name.
    unsafe fn find<F: Copy>(library: *mut c_void, name: &CStr) -> Option<F> {
        const { assert!(size_of::<F>() == size_of::<*mut c_void>()) };
        // SAFETY: The caller vouches for `library`, and `name` ends with NUL.
        let address = unsafe { dlsym(library, name.as_ptr()) };
        // SAFETY: The sizes are equal, the address is not null, and the caller
        // vouches for the signature. The library is never unloaded.
        (!address.is_null()).then(|| unsafe { std::mem::transmute_copy(&address) })
    }

    fn check(code: Code) -> Result<(), Code> {
        match code {
            SUCCESS => Ok(()),
            code => Err(code),
        }
    }

    fn text(call: impl FnOnce(*mut c_char, c_uint) -> Code) -> Result<String, Code> {
        let mut buffer = [0_u8; TEXT];
        check(call(buffer.as_mut_ptr().cast(), TEXT as c_uint))?;
        let length = buffer.iter().position(|byte| *byte == 0).unwrap_or(TEXT);
        Ok(linux::text(&buffer[..length]))
    }

    /// `call` gets the address of the entries and how many fit, and stores how
    /// many there are.
    fn list<T: Copy + Default>(call: impl Fn(*mut T, *mut c_uint) -> Code) -> Result<Vec<T>, Code> {
        let mut entries = vec![T::default(); 64];
        loop {
            let mut count = entries.len() as c_uint;
            match check(call(entries.as_mut_ptr(), &mut count)) {
                Err(INSUFFICIENT_SIZE) if entries.len() < MOST_PROGRAMS => {
                    let wanted = (count as usize).max(2 * entries.len());
                    entries.resize(wanted.min(MOST_PROGRAMS), T::default());
                }
                Err(code) => return Err(code),
                Ok(()) => {
                    entries.truncate(count as usize);
                    return Ok(entries);
                }
            }
        }
    }

    impl Library {
        pub fn open(name: &CStr) -> Result<Library, String> {
            // SAFETY: `name` ends with NUL. Loading runs the library's own
            // start code. This process has no other threads and no privileges,
            // and exists only to run this library.
            let library = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
            if library.is_null() {
                // SAFETY: After a failure, this is a string that stays valid
                // until the next call of this family. It is copied right away.
                let why = unsafe { CStr::from_ptr(dlerror()) };
                return Err(linux::text(why.to_bytes()));
            }
            // SAFETY: `library` was just opened. Every field has the signature
            // that `nvml.h` declares for the function with this name.
            Ok(unsafe {
                Library {
                    init: find(library, c"nvmlInit_v2"),
                    describe: find(library, c"nvmlErrorString"),
                    driver: find(library, c"nvmlSystemGetDriverVersion"),
                    count: find(library, c"nvmlDeviceGetCount_v2"),
                    device: find(library, c"nvmlDeviceGetHandleByIndex_v2"),
                    name: find(library, c"nvmlDeviceGetName"),
                    memory: find(library, c"nvmlDeviceGetMemoryInfo"),
                    graphics: find(library, c"nvmlDeviceGetGraphicsRunningProcesses_v3"),
                    compute: find(library, c"nvmlDeviceGetComputeRunningProcesses_v3"),
                    used: find(library, c"nvmlDeviceGetProcessUtilization"),
                }
            })
        }

        pub fn start(&self) -> Result<(), Code> {
            let init = self.init.ok_or(FUNCTION_NOT_FOUND)?;
            // SAFETY: It takes nothing and may be called at any time.
            check(unsafe { init() })
        }

        pub fn describe(&self, code: Code) -> String {
            let found = self.describe.map(|describe| {
                // SAFETY: It accepts every number, also before the start.
                unsafe { describe(code) }
            });
            match found.filter(|text| !text.is_null()) {
                // SAFETY: The header promises a string, which is a constant of
                // the library. The library is never unloaded.
                Some(text) => linux::text(unsafe { CStr::from_ptr(text) }.to_bytes()),
                None => format!("NVML error {code}"),
            }
        }

        pub fn driver(&self) -> Result<String, Code> {
            let driver = self.driver.ok_or(FUNCTION_NOT_FOUND)?;
            // SAFETY: `text` passes a writable buffer and its length.
            text(|buffer, length| unsafe { driver(buffer, length) })
        }

        pub fn devices(&self) -> Result<Vec<Result<Device, Code>>, Code> {
            let count = self.count.ok_or(FUNCTION_NOT_FOUND)?;
            let device = self.device.ok_or(FUNCTION_NOT_FOUND)?;
            let mut found = 0;
            // SAFETY: `found` is a writable number.
            check(unsafe { count(&mut found) })?;
            let devices = (0..found).map(|index| {
                let mut handle = std::ptr::null_mut();
                // SAFETY: `handle` is a writable pointer. The library returns
                // an error for an index that it does not know.
                check(unsafe { device(index, &mut handle) })?;
                Ok(Device(handle))
            });
            Ok(devices.collect())
        }

        pub fn name(&self, device: Device) -> Result<String, Code> {
            let name = self.name.ok_or(FUNCTION_NOT_FOUND)?;
            // SAFETY: A `Device` only ever comes from this library, and `text`
            // passes a writable buffer and its length.
            text(|buffer, length| unsafe { name(device.0, buffer, length) })
        }

        pub fn memory(&self, device: Device) -> Result<u64, Code> {
            let memory = self.memory.ok_or(FUNCTION_NOT_FOUND)?;
            let mut found = Memory::default();
            // SAFETY: A `Device` only ever comes from this library, and `found`
            // is writable and has the layout of the header.
            check(unsafe { memory(device.0, &mut found) })?;
            Ok(found.total)
        }

        /// The programs with graphics work, and those with compute work.
        pub fn processes(&self, device: Device) -> [Result<Vec<Process>, Code>; 2] {
            [self.graphics, self.compute].map(|function| {
                let function = function.ok_or(FUNCTION_NOT_FOUND)?;
                // SAFETY: A `Device` only ever comes from this library. `list`
                // passes writable entries with the layout of the header, and
                // how many of them there are.
                list(|entries, count| unsafe { function(device.0, count, entries) })
            })
        }

        pub fn used(&self, device: Device, since_us: u64) -> Result<Vec<Program>, Code> {
            let used = self.used.ok_or(FUNCTION_NOT_FOUND)?;
            // SAFETY: As in `processes`.
            let found = list(|entries, count| unsafe { used(device.0, entries, count, since_us) });
            match found {
                Err(NOT_FOUND) => Ok(Vec::new()),
                found => found,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FINE: &str = r#"{"figures":[30,{"missing":"failed"}],"programs":[[42,[30,5]]],
        "problem":null,"own":{"cpu_ms":1,"peak_memory_bytes":2,"report_bytes_written":0}}"#;

    fn answered(message: &[u8]) -> Result<Answer, String> {
        let (ours, theirs) = split::pair().unwrap();
        send(&theirs, message, SendFlags::empty()).unwrap();
        match receive(&ours, Duration::ZERO) {
            Ok(answer) => Ok(answer.unwrap()),
            Err(Trouble::Ended(problem)) => Err(problem),
            Err(Trouble::Late) => panic!("nothing came"),
        }
    }

    #[test]
    fn only_a_complete_answer_is_accepted() {
        let answer = answered(FINE.as_bytes()).unwrap();
        let failed = Reading::missing(Reason::Failed);
        assert_eq!(answer.figures, Some([Reading::Value(30), failed]));
        assert_eq!(answer.programs, [(42, [30, 5])]);

        let padded = |length: usize| FINE.to_string() + &" ".repeat(length - FINE.len());
        assert!(answered(padded(LONGEST_MESSAGE).as_bytes()).is_ok());
        for wrong in [
            FINE[..FINE.len() / 2].to_string(),
            FINE.replace("30", "\"30\""),
            FINE.replace("30", "-1"),
            FINE.replace("30", "1.5"),
            FINE.replace("[30,{", "[{"),
            FINE.replace("\"problem\":null,", "\"more\":1,"),
            FINE.replace("figures", "Figures"),
            format!("{FINE}{FINE}"),
            padded(LONGEST_MESSAGE + 1),
            "text".into(),
        ] {
            assert_eq!(answered(wrong.as_bytes()).err(), Some(MALFORMED.into()));
        }
    }

    #[test]
    fn a_closed_connection_is_an_early_end() {
        let (ours, theirs) = split::pair().unwrap();
        assert!(matches!(
            receive::<Answer>(&ours, Duration::from_millis(1)),
            Ok(None)
        ));
        drop(theirs);
        assert!(matches!(
            receive::<Answer>(&ours, Duration::from_secs(60)),
            Err(Trouble::Ended(problem)) if problem == ENDED
        ));
    }

    #[test]
    fn devices_are_told_apart() {
        for (path, device) in [
            ("/dev/nvidia0", Device::Nvidia),
            ("/dev/nvidia12", Device::Nvidia),
            ("/dev/dri/renderD128", Device::Other),
            ("/dev/dri/card1", Device::Other),
            ("/dev/kfd", Device::Other),
            ("/dev/nvidia", Device::None),
            ("/dev/nvidiactl", Device::None),
            ("/dev/nvidia-uvm", Device::None),
            ("/dev/nvidia0 (deleted)", Device::None),
            ("/tmp/dev/nvidia0", Device::None),
            ("/dev/null", Device::None),
        ] {
            assert_eq!(Device::from_path(path.as_bytes()), device, "{path}");
        }
        assert!(Device::Nvidia > Device::Other && Device::Other > Device::None);
    }

    fn list(programs: &[(u32, u64)]) -> Result<Vec<nvml::Process>, Code> {
        let programs = programs.iter().map(|(pid, memory)| nvml::Process {
            pid: *pid,
            memory: *memory,
            ..Default::default()
        });
        Ok(programs.collect())
    }

    #[test]
    fn a_program_in_both_lists_counts_once() {
        let both = [list(&[(7, 9), (42, 560)]), list(&[(42, 560)])];
        assert_eq!(held(42, &both), Ok(Some(560)));
        assert_eq!(held(7, &both), Ok(Some(9)));
        assert_eq!(held(8, &both), Ok(None));
    }

    #[test]
    fn every_error_has_a_reason_and_is_never_zero() {
        for code in (1..=26).chain([999]) {
            let expected = match code {
                3 | 13 => Reason::Unsupported,
                _ => Reason::Failed,
            };
            assert_eq!(reason(code), expected, "{code}");

            let missing = Reading::missing(expected);
            let one = Ok(Some([Ok(30), Ok(5)]));
            let (figures, problem) = total(&[one, Err(code)]);
            assert_eq!(figures, Some([missing.clone(), missing.clone()]));
            assert_eq!(problem, Some(code));
            let (figures, _) = total(&[Ok(Some([Err(code), Ok(5)])), one]);
            assert_eq!(figures, Some([missing, Reading::Value(10)]));

            assert_eq!(held(42, &[Err(code), Err(code)]), Err(code));
            assert_eq!(held(42, &[Err(code), list(&[(42, 5)])]), Ok(Some(5)));
            let other = held(42, &[Err(code), list(&[])]);
            match expected {
                Reason::Unsupported => assert_eq!(other, Ok(None)),
                _ => assert_eq!(other, Err(code)),
            }
        }
        assert_eq!(held(42, &[Err(3), Err(15)]), Err(15));
        assert_eq!(held(42, &[Err(15), Err(3)]), Err(15));
    }

    #[test]
    fn cards_add_up() {
        let cards = [
            Ok(Some([Ok(30), Ok(5)])),
            Ok(None),
            Ok(Some([Ok(90), Ok(6)])),
        ];
        let expected = [Reading::Value(120), Reading::Value(11)];
        assert_eq!(total(&cards), (Some(expected), None));
        assert_eq!(total(&[Ok(None), Ok(None)]), (None, None));
    }
}
