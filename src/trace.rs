use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::linux;
use crate::profile::FOLDERS;
use crate::record::Signals;
use crate::tree::Tree;

const KERNEL: &str = "/sys/kernel/tracing";
/// After this many threads, the calls of new ones have no time. The kernel would
/// need seconds to list more.
const MOST_THREADS: &str = "size=32768";
const STOP_LIMIT: Duration = Duration::from_secs(5);
const STEP: Duration = Duration::from_millis(5);

/// By number, from 1. Two numbers have no name.
const ERRORS: &str = "EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG ENOEXEC EBADF ECHILD EAGAIN \
    ENOMEM EACCES EFAULT ENOTBLK EBUSY EEXIST EXDEV ENODEV ENOTDIR EISDIR EINVAL ENFILE EMFILE \
    ENOTTY ETXTBSY EFBIG ENOSPC ESPIPE EROFS EMLINK EPIPE EDOM ERANGE EDEADLK ENAMETOOLONG \
    ENOLCK ENOSYS ENOTEMPTY ELOOP 41 ENOMSG EIDRM ECHRNG EL2NSYNC EL3HLT EL3RST ELNRNG EUNATCH \
    ENOCSI EL2HLT EBADE EBADR EXFULL ENOANO EBADRQC EBADSLT 58 EBFONT ENOSTR ENODATA ETIME ENOSR \
    ENONET ENOPKG EREMOTE ENOLINK EADV ESRMNT ECOMM EPROTO EMULTIHOP EDOTDOT EBADMSG EOVERFLOW \
    ENOTUNIQ EBADFD EREMCHG ELIBACC ELIBBAD ELIBSCN ELIBMAX ELIBEXEC EILSEQ ERESTART ESTRPIPE \
    EUSERS ENOTSOCK EDESTADDRREQ EMSGSIZE EPROTOTYPE ENOPROTOOPT EPROTONOSUPPORT ESOCKTNOSUPPORT \
    EOPNOTSUPP EPFNOSUPPORT EAFNOSUPPORT EADDRINUSE EADDRNOTAVAIL ENETDOWN ENETUNREACH ENETRESET \
    ECONNABORTED ECONNRESET ENOBUFS EISCONN ENOTCONN ESHUTDOWN ETOOMANYREFS ETIMEDOUT \
    ECONNREFUSED EHOSTDOWN EHOSTUNREACH EALREADY EINPROGRESS ESTALE EUCLEAN ENOTNAM ENAVAIL \
    EISNAM EREMOTEIO EDQUOT ENOMEDIUM EMEDIUMTYPE ECANCELED ENOKEY EKEYEXPIRED EKEYREVOKED \
    EKEYREJECTED EOWNERDEAD ENOTRECOVERABLE ERFKILL EHWPOISON";

/// Removes what this tool set up in the kernel, also after it was killed: its
/// input then closes. First come those of others that could not do that.
const GUARD: &str = r#"cd /sys/kernel/tracing || exit
remove() {
    for event in synthetic/$1 sched/sched_process_exit raw_syscalls/sys_exit raw_syscalls/sys_enter; do
        : > instances/$1/events/$event/trigger
    done
    rmdir instances/$1
    echo "!$1" >> synthetic_events
}
for name in $(cut -f 1 synthetic_events); do
    case $name in pa_[0-9]*) [ -e /proc/${name#pa_} ] || remove $name ;; esac
done
cat > /dev/null
remove $1"#;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Call {
    pub name: String,
    pub calls: u64,
    /// Of all threads together, with the calls that have not returned yet.
    pub time_ns: u64,
    pub errors: BTreeMap<String, u64>,
}

impl Call {
    pub fn failed(&self) -> u64 {
        self.errors
            .values()
            .fold(0, |sum, count| sum.saturating_add(*count))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemCalls {
    /// Those that took the longest come first.
    pub calls: Vec<Call>,
    pub without_time: u64,
    /// Such programs have other numbers for the same calls.
    pub has_32_bit_program: bool,
    pub problem: Option<String>,
}

fn file(path: &str) -> PathBuf {
    Path::new(KERNEL).join(path)
}

pub fn is_possible() -> bool {
    file("synthetic_events").exists() && file("events/raw_syscalls/sys_enter/hist").exists()
}

fn write(path: &str, line: &str) -> Result<(), String> {
    // Without truncating, because that would first remove what is there.
    let opened = OpenOptions::new().append(true).open(file(path));
    opened
        .and_then(|mut opened| opened.write_all(format!("{line}\n").as_bytes()))
        .map_err(|error| format!("cannot write to {}: {error}", file(path).display()))
}

/// What a thread was doing when it was last looked at.
struct Thread {
    /// The kernel cannot time a call that began before it was asked to.
    entered: u64,
    call: Option<String>,
    since: Instant,
    seen: Instant,
}

/// Lets the kernel count the system calls, as root.
pub struct Tracer {
    name: String,
    guard: Child,
    known: BTreeSet<(u32, u64)>,
    threads: BTreeMap<u32, Thread>,
    /// Calls that the kernel did not see begin, and how long they took.
    begun_before: BTreeMap<String, (u64, Duration)>,
    last: SystemCalls,
}

impl Tracer {
    pub fn start() -> Result<Tracer, String> {
        let name = format!("pa_{}", std::process::id());
        let mut guard = Command::new("sh");
        guard.args(["-c", GUARD, "sh", &name]).current_dir("/");
        guard.env_clear().env("PATH", FOLDERS);
        // Ctrl+C must not reach it.
        guard.process_group(0).stdin(Stdio::piped());
        guard.stdout(Stdio::null()).stderr(Stdio::null());
        let guard = guard
            .spawn()
            .map_err(|error| format!("cannot start sh: {error}"))?;
        let tracer = Tracer {
            name,
            guard,
            known: BTreeSet::new(),
            threads: BTreeMap::new(),
            begun_before: BTreeMap::new(),
            last: SystemCalls::default(),
        };
        tracer.set_up()?;
        Ok(tracer)
    }

    fn own(&self, path: &str) -> String {
        format!("instances/{}/{path}", self.name)
    }

    fn times(&self) -> String {
        self.own(&format!("events/synthetic/{}", self.name))
    }

    fn set_up(&self) -> Result<(), String> {
        let name = &self.name;
        write("synthetic_events", &format!("{name} long id; u64 ns"))?;
        std::fs::create_dir(file(&self.own("")))
            .map_err(|error| format!("cannot create {}: {error}", self.own("")))?;
        write(&self.own("options/event-fork"), "1")?;
        // The idle task makes no calls. Without any, all processes would count.
        write(&self.own("set_event_pid"), "0")?;
        let enter = self.own("events/raw_syscalls/sys_enter/trigger");
        let exit = self.own("events/raw_syscalls/sys_exit/trigger");
        write(
            &enter,
            &format!("hist:keys=common_pid:ts0=common_timestamp:{MOST_THREADS}"),
        )?;
        write(&enter, "hist:keys=id.syscall")?;
        write(
            &exit,
            &format!(
                "hist:keys=common_pid:ns=common_timestamp-$ts0:\
                 onmatch(raw_syscalls.sys_enter).trace({name},id,$ns):{MOST_THREADS}"
            ),
        )?;
        // Reading the start of a call also forgets it. A later thread with the same
        // number would otherwise seem to have made the last call of this one.
        write(
            &self.own("events/sched/sched_process_exit/trigger"),
            &format!("hist:keys=common_pid:left=common_timestamp-$ts0:{MOST_THREADS}"),
        )?;
        // Beyond 511 are notes of the kernel to itself, such as to try again.
        write(&exit, "hist:keys=id.syscall,ret if ret < 0 && ret > -512")?;
        write(
            &format!("{}/trigger", self.times()),
            "hist:keys=id.syscall:vals=ns",
        )
    }

    /// Belongs after every sample, because that is when the processes are known.
    pub fn follow(&mut self, tree: &Tree) {
        let found: BTreeSet<_> = tree.running().collect();
        if !found.is_subset(&self.known)
            && let Err(problem) = self.add(&found)
        {
            self.last.problem.get_or_insert(problem);
        }
        self.known = found;
    }

    /// The kernel follows the children and threads of those it knows.
    fn add(&self, found: &BTreeSet<(u32, u64)>) -> Result<(), String> {
        let path = self.own("set_event_pid");
        for (pid, _) in found.difference(&self.known) {
            // Threads can start in the meantime.
            for _ in 0..4 {
                let followed = std::fs::read_to_string(file(&path)).unwrap_or_default();
                let followed: BTreeSet<_> = followed.lines().collect();
                let threads = threads(*pid).into_iter().map(|id| id.to_string());
                let new: Vec<_> = threads
                    .filter(|id| !followed.contains(id.as_str()))
                    .collect();
                if new.is_empty() {
                    break;
                }
                write(&path, &new.join(" "))?;
            }
        }
        Ok(())
    }

    pub fn read(&mut self) -> SystemCalls {
        if self.last.problem.is_none() {
            match self.counted() {
                Ok(calls) => self.last = calls,
                Err(problem) => self.last.problem = Some(problem),
            }
        }
        self.last.clone()
    }

    fn counted(&mut self) -> Result<SystemCalls, String> {
        let read = |path: String| {
            std::fs::read_to_string(file(&path))
                .map_err(|error| format!("cannot read {}: {error}", file(&path).display()))
        };
        // In this order, no call can seem to have returned before it began, and an
        // unchanged count means that a thread is still in the same call.
        let threads = self.known.iter().flat_map(|(pid, _)| threads(*pid));
        let doing: Vec<_> = threads.map(|id| (id, current_call(id))).collect();
        let now = Instant::now();
        let times = read(format!("{}/hist", self.times()))?;
        let exited = read(self.own("events/raw_syscalls/sys_exit/hist"))?;
        let entered = read(self.own("events/raw_syscalls/sys_enter/hist"))?;

        let mut counted = Counted::default();
        counted.add(&entered, &exited, &times);
        self.look_at_threads(doing, &counted.by_thread, now);
        for (name, (calls, time)) in &self.begun_before {
            counted.add_unseen(name, *calls, *time);
        }
        for thread in self.threads.values() {
            if let Some(name) = &thread.call {
                let calls = u64::from(thread.entered == 0);
                counted.add_unseen(name, calls, now.duration_since(thread.since));
            }
        }
        let has_32_bit = |(pid, _): &(u32, u64)| linux::is_32_bit(*pid);
        Ok(SystemCalls {
            calls: counted.sorted(),
            without_time: counted.without_time,
            has_32_bit_program: self.last.has_32_bit_program || self.known.iter().any(has_32_bit),
            problem: None,
        })
    }

    fn look_at_threads(
        &mut self,
        doing: Vec<(u32, Option<String>)>,
        entered: &BTreeMap<u32, u64>,
        now: Instant,
    ) {
        let mut before = std::mem::take(&mut self.threads);
        for (id, call) in doing {
            let entered = entered.get(&id).copied().unwrap_or(0);
            let same = before.get(&id).is_some_and(|thread| {
                thread.entered == entered && (entered > 0 || thread.call == call)
            });
            let since = match before.get(&id) {
                Some(thread) if same => thread.since,
                _ => now,
            };
            if same {
                before.remove(&id);
            }
            let thread = Thread {
                entered,
                call,
                since,
                seen: now,
            };
            self.threads.insert(id, thread);
        }
        for thread in before.into_values().filter(|thread| thread.entered == 0) {
            if let Some(call) = thread.call {
                let (calls, time) = self.begun_before.entry(call).or_default();
                *calls += 1;
                *time += thread.seen - thread.since;
            }
        }
    }

    /// Nothing is left in the kernel once this returns, or soon after.
    pub fn stop(mut self, signals: &Signals) -> SystemCalls {
        let calls = self.read();
        drop(self.guard.stdin.take());
        let deadline = Instant::now() + STOP_LIMIT;
        while matches!(self.guard.try_wait(), Ok(None)) {
            if Instant::now() >= deadline || signals.forced() {
                break;
            }
            std::thread::sleep(STEP);
        }
        calls
    }
}

fn threads(pid: u32) -> Vec<u32> {
    let found = std::fs::read_dir(format!("/proc/{pid}/task"));
    let names = found.into_iter().flatten().flatten();
    names
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

fn current_call(thread: u32) -> Option<String> {
    let stack = std::fs::read_to_string(format!("/proc/{thread}/stack")).ok()?;
    call_in(&stack)
}

/// The outermost function of a call is called after it, such as
/// `__x64_sys_read` or `__arm64_sys_read`.
fn call_in(stack: &str) -> Option<String> {
    stack.lines().rev().find_map(|line| {
        let function = line.split_once("] __")?.1;
        let (kind, name) = function.split_once("sys_")?;
        let name = name.split('+').next()?;
        (kind.ends_with('_') && !kind.contains('+')).then(|| name.into())
    })
}

#[derive(Default)]
struct Counted {
    calls: BTreeMap<String, Call>,
    by_thread: BTreeMap<u32, u64>,
    without_time: u64,
}

impl Counted {
    fn add(&mut self, entered: &str, exited: &str, times: &str) {
        let mut is_by_thread = false;
        for line in entered.lines() {
            if line.starts_with("# trigger info:") {
                is_by_thread = line.contains("keys=common_pid");
            }
            if let Some(hits) = number(line, "hitcount:") {
                if let Some(thread) = number(line, "common_pid:") {
                    self.by_thread.insert(thread as u32, hits);
                } else if let Some(call) = self.call(line) {
                    call.calls += hits;
                }
            } else if is_by_thread && let Some(dropped) = number(line, "Dropped:") {
                self.without_time += dropped;
            }
        }
        for line in exited.lines() {
            let result = number(line, "ret:").map(u64::cast_signed);
            if let (Some(result), Some(hits)) = (result, number(line, "hitcount:"))
                && let Some(call) = self.call(line)
            {
                *call.errors.entry(error_name(-result)).or_default() += hits;
            }
        }
        for line in times.lines() {
            if let Some(ns) = number(line, " ns:")
                && let Some(call) = self.call(line)
            {
                call.time_ns += ns;
            }
        }
    }

    /// From a line such as `{ id: sys_read    [  0] } hitcount:   12`.
    fn call(&mut self, line: &str) -> Option<&mut Call> {
        let (name, rest) = line.split_once("id: ")?.1.split_once('[')?;
        let name = match name.trim().strip_prefix("sys_") {
            Some(name) => name.into(),
            None => format!("number {}", rest.split_once(']')?.0.trim()),
        };
        Some(self.named(name))
    }

    fn named(&mut self, name: String) -> &mut Call {
        self.calls.entry(name.clone()).or_insert_with(|| Call {
            name,
            ..Call::default()
        })
    }

    fn add_unseen(&mut self, name: &str, calls: u64, time: Duration) {
        let call = self.named(name.into());
        call.calls += calls;
        call.time_ns += time.as_nanos() as u64;
    }

    fn sorted(&mut self) -> Vec<Call> {
        let mut calls: Vec<_> = std::mem::take(&mut self.calls).into_values().collect();
        calls.sort_by_key(|call| std::cmp::Reverse((call.time_ns, call.calls)));
        calls
    }
}

fn number(line: &str, label: &str) -> Option<u64> {
    let rest = line.split_once(label)?.1.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit());
    rest[..end.unwrap_or(rest.len())].parse().ok()
}

fn error_name(number: i64) -> String {
    let index = usize::try_from(number - 1).ok();
    let name = index.and_then(|index| ERRORS.split_whitespace().nth(index));
    name.map_or_else(|| number.to_string(), String::from)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use rustix::io::Errno;

    const ENTERED: &str = "# event histogram\n#\n\
        # trigger info: hist:keys=common_pid:vals=hitcount:ts0=common_timestamp:sort=hitcount:size=65536 [active]\n#\n\n\
        { common_pid:        132 } hitcount:       2101\n\
        { common_pid:        140 } hitcount:          1\n\n\
        Totals:\n    Hits: 2105\n    Entries: 2\n    Dropped: 3\n\n\n\
        # event histogram\n#\n# trigger info: hist:keys=id.syscall:vals=hitcount:sort=hitcount:size=2048 [active]\n#\n\n\
        { id: sys_clock_nanosleep           [230] } hitcount:        100\n\
        { id: sys_read                      [  0] } hitcount:       1001\n\
        { id: sys_openat                    [257] } hitcount:       1003\n\
        { id: unknown_syscall               [999] } hitcount:          1\n\n\
        Totals:\n    Hits: 2105\n    Entries: 4\n    Dropped: 0\n";
    const EXITED: &str = "{ common_pid:        132 } hitcount:       2101\n\n\
        Totals:\n    Hits: 2101\n    Entries: 1\n    Dropped: 0\n\n\
        { id: sys_openat                    [257], ret: 18446744073709551614 } hitcount:       1000\n\
        { id: sys_openat                    [257], ret: 18446744073709551603 } hitcount:          2\n";
    const TIMES: &str = "{ id: sys_read                      [  0] } hitcount:       1000  ns:     620351\n\
        { id: sys_openat                    [257] } hitcount:       1001  ns:    2431072\n\
        { id: sys_clock_nanosleep           [230] } hitcount:        100  ns:  106284310\n";

    pub fn system_calls() -> SystemCalls {
        let mut counted = Counted::default();
        counted.add(ENTERED, EXITED, TIMES);
        SystemCalls {
            calls: counted.sorted(),
            ..SystemCalls::default()
        }
    }

    #[test]
    fn what_the_kernel_counted_is_understood() {
        let mut counted = Counted::default();
        counted.add(ENTERED, EXITED, TIMES);
        assert_eq!(counted.by_thread, BTreeMap::from([(132, 2101), (140, 1)]));
        assert_eq!(counted.without_time, 3);
        counted.add_unseen("read", 1, Duration::from_secs(1));
        let calls = counted.sorted();
        let found = calls
            .iter()
            .map(|call| (call.name.as_str(), call.calls, call.failed(), call.time_ns));
        assert_eq!(
            found.collect::<Vec<_>>(),
            [
                ("read", 1002, 0, 1_000_620_351),
                ("clock_nanosleep", 100, 0, 106_284_310),
                ("openat", 1003, 1002, 2_431_072),
                ("number 999", 1, 0, 0),
            ]
        );
        let errors = BTreeMap::from([("ENOENT".into(), 1000), ("EACCES".into(), 2)]);
        assert_eq!(calls[2].errors, errors);
    }

    #[test]
    fn errors_have_the_names_of_the_kernel() {
        for (error, name) in [
            (Errno::PERM, "EPERM"),
            (Errno::AGAIN, "EAGAIN"),
            (Errno::LOOP, "ELOOP"),
            (Errno::NOMSG, "ENOMSG"),
            (Errno::BFONT, "EBFONT"),
            (Errno::NOTSOCK, "ENOTSOCK"),
            (Errno::TIMEDOUT, "ETIMEDOUT"),
            (Errno::HWPOISON, "EHWPOISON"),
        ] {
            assert_eq!(error_name(error.raw_os_error().into()), name);
        }
        assert_eq!(error_name(400), "400");
    }

    #[test]
    fn a_stack_names_the_call() {
        let stack = "[<0>] do_epoll_wait+0x6c0/0x7d0\n[<0>] __x64_sys_epoll_wait+0x6e/0x110\n\
            [<0>] x64_sys_call+0x1d2e/0x21a0\n[<0>] do_syscall_64+0x7e/0x170\n\
            [<0>] entry_SYSCALL_64_after_hwframe+0x76/0x7e\n";
        assert_eq!(call_in(stack), Some("epoll_wait".into()));
        let stack = "[<0>] __sys_recvmsg+0x5e/0xb0\n[<0>] __arm64_sys_recvmsg+0x2c/0x40\n\
            [<0>] invoke_syscall+0x74/0x100\n";
        assert_eq!(call_in(stack), Some("recvmsg".into()));
        assert_eq!(call_in("[<0>] __sys_recvmsg+0x5e/0xb0\n"), None);
        assert_eq!(call_in("[<0>] worker_thread+0x5e/0xb0\n"), None);
        assert_eq!(call_in(""), None);
    }
}
