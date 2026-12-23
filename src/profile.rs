use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use signal_hook::consts::SIGTERM;

use crate::linux::{self, Liveness};
use crate::record::Signals;
use crate::report::{Figure, Use};
use crate::split;
use crate::timeline::{Reading, Reason};
use crate::tree::{self, Tree};

/// Not a round number, so that it does not keep step with a program's timers.
pub const PER_SECOND: u64 = 99;
/// The kernel's own limit for a stack.
pub const DEEPEST: usize = 127;
const MOST_FRAMES: usize = 10_000;
const LONGEST_NAME: usize = 200;
const LONGEST_LINE: usize = 64 * 1024;
const MOST_ATTEMPTS: u32 = 10;
/// How many times to start perf at most before some may be missing.
const MOST_CHECKS: u32 = 4;
const SETTLED_SECONDS: u64 = 1;
const STOP_LIMIT: Duration = Duration::from_secs(10);
const DRAIN_LIMIT: Duration = Duration::from_secs(2);
const STEP: Duration = Duration::from_millis(5);

/// Only root can change what is in these.
pub const FOLDERS: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// What perf says if one of many processes has just ended.
const ONE_IS_GONE: &str = "No such process";
const LATE: &str = "perf did not finish in time";
const ENDED: &str = "perf ended early";

/// Where a thread begins, in C, Go and the kernel.
const STARTS: [&str; 13] = [
    "_start",
    "clone3",
    "__clone3",
    "__GI___clone3",
    "clone",
    "__clone",
    "start_thread",
    "ret_from_fork",
    "ret_from_fork_asm",
    "runtime.goexit",
    "runtime.goexit.abi0",
    "runtime.mstart",
    "runtime.mstart.abi0",
];

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Function {
    pub name: Option<String>,
    /// Without its folder. The kernel and its modules are in square brackets.
    pub file: Option<String>,
}

/// The frame that called it, the function, and how often the function itself
/// was running.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Frame(pub Option<u32>, pub u32, pub u64);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Profile {
    pub stacks_per_cpu_second: u64,
    pub stacks: u64,
    /// Those that do not reach back to the start of their thread.
    pub incomplete: u64,
    pub lost: u64,
    /// Where callers were found by frame pointers, which some programs lack.
    pub can_miss_callers: bool,
    /// Those that came when there was no more room for new frames.
    pub others: u64,
    pub problem: Option<String>,
    pub functions: Vec<Function>,
    /// Every frame after its caller.
    pub frames: Vec<Frame>,
}

/// What the root part tells about perf.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profiling {
    pub own: Use,
    pub can_miss_callers: bool,
    pub problem: Option<String>,
}

fn perf() -> Command {
    let fake = match cfg!(debug_assertions) {
        true => std::env::var_os("PROCESS_ANALYZER_TEST_PERF"),
        false => None,
    };
    let mut command = Command::new(fake.unwrap_or(OsString::from("perf")));
    // perf would also use the user's settings, a kernel image in the current
    // folder, and a server for debug information.
    command.env_clear().env("PATH", FOLDERS).env("LC_ALL", "C");
    command.env("PERF_CONFIG", "/dev/null").current_dir("/");
    // Ctrl+C must not reach it.
    command.process_group(0);
    command.stdin(Stdio::null()).stderr(Stdio::piped());
    command
}

pub fn is_possible() -> bool {
    let mut command = perf();
    command.arg("version").stderr(Stdio::null());
    let status = command.stdout(Stdio::null()).status();
    status.is_ok_and(|status| status.success())
}

/// Says when it starts, which is when perf has begun to collect. Then it waits
/// until its input closes, also because this process was killed, and perf ends.
const COMPANION: &str = "cat /proc/uptime; exec cat";

/// One run of perf: one process collects the stacks, another names the
/// functions.
struct Run {
    pids: Vec<u32>,
    by_frame_pointers: bool,
    record: Child,
    script: Child,
    open: Option<ChildStdin>,
    /// By each of the two.
    said: [Vec<u8>; 2],
    is_checked: bool,
}

impl Run {
    fn start(tree: &Tree, pids: Vec<u32>, output: &OwnedFd) -> std::io::Result<Run> {
        // perf needs the program's files to find every caller, but it only looks
        // for them in its own file system.
        let by_frame_pointers = !pids
            .iter()
            .all(|pid| linux::runs_files_of_this_system(*pid));
        let callers = match by_frame_pointers {
            true => "fp",
            false => "dwarf",
        };
        let mut record = perf();
        record.args(["record", "--event", "cpu-clock"]);
        record.args(["--freq", &PER_SECOND.to_string()]);
        record.args(["--call-graph", callers, "--mmap-pages", "128"]);
        record.args(["--no-buffering", "--no-buildid-cache", "--no-bpf-event"]);
        match tree.container() {
            Some(group) => record.args(["--all-cpus", "--cgroup", group.name()]),
            None => {
                let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
                record.args(["--pid", &pids.join(",")])
            }
        };
        record.args(["--output", "-", "--", "sh", "-c", COMPANION]);
        record.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut record = record.spawn()?;

        let mut script = perf();
        script.args(["script", "--input", "-", "--fields", "pid,ip,sym,dso"]);
        script.args(["--no-inline", "--show-lost-events"]);
        script.stdin(record.stdout.take().map_or(Stdio::null(), Stdio::from));
        let script = output
            .try_clone()
            .and_then(|output| script.stdout(output).spawn());
        match script {
            Ok(script) => Ok(Run {
                pids,
                by_frame_pointers,
                open: record.stdin.take(),
                record,
                script,
                said: Default::default(),
                is_checked: false,
            }),
            Err(error) => {
                let _ = record.kill();
                let _ = record.wait();
                Err(error)
            }
        }
    }

    fn is_collecting(&mut self) -> bool {
        matches!(self.record.try_wait(), Ok(None))
    }

    fn is_over(&mut self) -> bool {
        !self.is_collecting() && !matches!(self.script.try_wait(), Ok(None))
    }

    fn has_failed(&mut self) -> bool {
        has_failed(&mut self.record) || has_failed(&mut self.script)
    }

    /// Waiting for the end of what they say could take forever.
    fn listen(&mut self) {
        let record = self.record.stderr.as_ref().map(AsFd::as_fd);
        let script = self.script.stderr.as_ref().map(AsFd::as_fd);
        for (pipe, said) in [record, script].into_iter().zip(&mut self.said) {
            let Some(pipe) = pipe else { continue };
            let mut bytes = vec![0; LONGEST_LINE];
            let mut fds = [PollFd::from_borrowed_fd(pipe, PollFlags::IN)];
            let is_ready = poll(&mut fds, Some(&Timespec::default())).is_ok_and(|ready| ready > 0);
            if is_ready && let Ok(length) = rustix::io::read(pipe, bytes.as_mut_slice()) {
                said.extend_from_slice(&bytes[..length]);
                said.truncate(LONGEST_LINE);
            }
        }
    }

    /// When perf had begun to collect, in ticks since the computer started.
    fn ready_ticks(&mut self) -> Option<u64> {
        self.listen();
        let uptime = linux::text(&self.said[0]).lines().find_map(uptime)?;
        Some((uptime * rustix::param::clock_ticks_per_second() as f64) as u64)
    }

    /// Empty if perf said nothing. If the first process fails, what the second
    /// one says is only a consequence.
    fn problem(&mut self) -> String {
        self.listen();
        let [record, script] = &self.said;
        let said = match has_failed(&mut self.record) {
            true => complaint(record),
            false => complaint(record).or(complaint(script)),
        };
        said.unwrap_or_default()
    }
}

/// If all processes have ended, perf ends its companion and then itself with the
/// same signal.
fn has_failed(process: &mut Child) -> bool {
    match process.try_wait() {
        Ok(Some(status)) => !status.success() && status.signal() != Some(SIGTERM),
        _ => true,
    }
}

/// The first line after `Error:`, or else the last one.
fn complaint(said: &[u8]) -> Option<String> {
    let said = linux::text(said);
    let is_usual = |line: &&str| line.starts_with("[ perf record:") || uptime(line).is_some();
    let lines = said.lines().map(str::trim);
    let mut lines = lines.filter(|line| !line.is_empty() && !is_usual(line));
    let last = lines.clone().next_back();
    let after = lines.find(|line| *line == "Error:").and(lines.next());
    after.or(last).map(|line| shortened(line).into())
}

fn uptime(line: &str) -> Option<f64> {
    let (uptime, idle) = line.split_once(' ')?;
    let is_number = |text: &str| text.parse::<f64>().is_ok();
    is_number(idle).then(|| uptime.parse().ok()).flatten()
}

impl Drop for Run {
    fn drop(&mut self) {
        for process in [&mut self.record, &mut self.script] {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}

/// Runs perf, as root.
pub struct Profiler {
    output: OwnedFd,
    run: Option<Run>,
    /// They still say what they have collected.
    ending: Vec<Run>,
    attempts: u32,
    can_miss_callers: bool,
    peak_memory_bytes: u64,
    problem: Option<String>,
}

impl Profiler {
    pub fn new(output: OwnedFd) -> Profiler {
        Profiler {
            output,
            run: None,
            ending: Vec::new(),
            attempts: 0,
            can_miss_callers: false,
            peak_memory_bytes: 0,
            problem: None,
        }
    }

    /// Belongs after every sample, because that is when the processes are known.
    pub fn tend(&mut self, tree: &Tree) {
        self.ending.retain_mut(|run| !run.is_over());
        if let Some(run) = &mut self.run {
            if run.is_collecting() {
                if run.is_checked || !self.has_missed_one(tree) {
                    return;
                }
            } else if tree.chosen().liveness() != Liveness::Alive {
                return;
            } else {
                let problem = run.problem();
                let is_chance = problem.is_empty() || problem.contains(ONE_IS_GONE);
                if !is_chance || self.attempts >= MOST_ATTEMPTS {
                    self.problem = Some(described(&problem));
                }
            }
            self.end_run();
        }
        if self.problem.is_none() {
            self.start(tree);
        }
    }

    /// perf follows the children of the processes that it knows, but only those
    /// that start after it is ready. The others can be added once they have
    /// settled.
    fn has_missed_one(&mut self, tree: &Tree) -> bool {
        let Some(run) = &mut self.run else {
            return false;
        };
        let Some(ready_ticks) = run.ready_ticks() else {
            return false;
        };
        if tree::now_ticks() < ready_ticks + settled_ticks() {
            return false;
        }
        run.is_checked = true;
        let mut missed = tree
            .running()
            .filter(|(pid, start_ticks)| *start_ticks <= ready_ticks && !run.pids.contains(pid));
        tree.container().is_none() && self.attempts < MOST_CHECKS && missed.next().is_some()
    }

    fn start(&mut self, tree: &Tree) {
        // Where processes come and go all the time, one of them would end before
        // perf is ready, again and again.
        let least_ticks = match self.attempts {
            0 => 0,
            _ => settled_ticks(),
        };
        let now_ticks = tree::now_ticks();
        let chosen = tree.chosen().pid;
        let settled = tree.running().filter(|(pid, start_ticks)| {
            *pid == chosen || now_ticks.saturating_sub(*start_ticks) >= least_ticks
        });
        let pids = settled.map(|(pid, _)| pid).collect();
        match Run::start(tree, pids, &self.output) {
            Ok(run) => {
                self.can_miss_callers |= run.by_frame_pointers;
                self.run = Some(run);
            }
            Err(error) => self.problem = Some(format!("cannot start perf: {error}")),
        }
        self.attempts += 1;
    }

    fn end_run(&mut self) {
        if let Some(mut run) = self.run.take() {
            run.open = None;
            self.ending.push(run);
        }
    }

    pub fn state(&mut self) -> Profiling {
        let mut ticks = linux::own_children_cpu_ticks();
        let mut peak = 0;
        for run in self.run.iter().chain(&self.ending) {
            for process in [&run.record, &run.script] {
                let (own_ticks, own_peak) = linux::cost_of(process.id()).unwrap_or_default();
                ticks += own_ticks;
                peak += own_peak;
            }
        }
        self.peak_memory_bytes = self.peak_memory_bytes.max(peak);
        let ticks_per_second = rustix::param::clock_ticks_per_second().max(1);
        Profiling {
            own: Use {
                cpu_ms: Figure(ticks as f64 * 1000.0 / ticks_per_second as f64),
                peak_memory_bytes: match self.peak_memory_bytes {
                    0 => Reading::missing(Reason::Failed),
                    peak => Reading::Value(peak),
                },
                report_bytes_written: 0,
            },
            can_miss_callers: self.can_miss_callers,
            problem: self.problem.clone(),
        }
    }

    /// Everything has arrived once this returns.
    pub fn stop(mut self, target_has_exited: bool, signals: &Signals) -> Profiling {
        self.state();
        let is_complete = target_has_exited || self.run.as_mut().is_none_or(Run::is_collecting);
        self.end_run();
        let deadline = Instant::now() + STOP_LIMIT;
        while !self.ending.iter_mut().all(Run::is_over) {
            if Instant::now() >= deadline || signals.forced() {
                self.problem.get_or_insert(LATE.into());
                return self.state();
            }
            std::thread::sleep(STEP);
        }
        if let Some(last) = self.ending.last_mut()
            && (!is_complete || last.has_failed())
        {
            let problem = described(&last.problem());
            self.problem.get_or_insert(problem);
        }
        self.state()
    }
}

fn settled_ticks() -> u64 {
    rustix::param::clock_ticks_per_second() * SETTLED_SECONDS
}

fn described(problem: &str) -> String {
    match problem {
        "" => ENDED.into(),
        _ => format!("perf: {problem}"),
    }
}

fn shortened(text: &str) -> &str {
    match text.char_indices().nth(LONGEST_NAME) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

impl Function {
    /// From a line such as `55d0c1 main (/usr/bin/demo)`.
    fn parse(line: &str) -> Function {
        let text = line.trim_start();
        let text = text.split_once(' ').map_or("", |(_, rest)| rest);
        // A name can contain brackets, too.
        let start = text
            .rfind(" (/")
            .max(text.rfind(" (["))
            .or(text.rfind(" ("));
        let (name, file) = match start {
            Some(start) => (&text[..start], &text[start + 2..]),
            None => (text, ""),
        };
        let file = file.strip_suffix(')').unwrap_or(file);
        let file = file.strip_suffix(" (deleted)").unwrap_or(file);
        let file = match file.rsplit('/').next() {
            _ if file.starts_with("//") => "",
            _ if file.starts_with("[kernel") => "[kernel]",
            Some(name) => name,
            None => file,
        };
        let known = |text: &str| {
            let is_known = !text.is_empty() && !text.starts_with("[unknown");
            is_known.then(|| shortened(text).to_string())
        };
        Function {
            name: known(name),
            file: known(file),
        }
    }

    pub fn is_in_kernel(&self) -> bool {
        let file = self.file.as_deref().unwrap_or("");
        file.starts_with('[') && !["[vdso]", "[vsyscall]"].contains(&file)
    }

    pub fn title(&self) -> String {
        let name = self.name.as_deref().unwrap_or("unknown");
        match &self.file {
            Some(file) if file.starts_with('[') => format!("{name} {file}"),
            Some(file) => format!("{name} ({file})"),
            None => name.into(),
        }
    }

    fn starts_a_thread(&self) -> bool {
        self.name
            .as_deref()
            .is_some_and(|name| STARTS.contains(&name))
    }

    /// Only the function that starts a program calls this one.
    fn follows_the_start(&self) -> bool {
        let name = self.name.as_deref();
        name.is_some_and(|name| name.starts_with("__libc_start_main"))
    }
}

/// Reads what perf says, as the ordinary user.
#[derive(Default)]
pub struct Reader {
    source: Option<OwnedFd>,
    rest: Vec<u8>,
    /// The function that was running comes first.
    stack: Option<Vec<Function>>,
    functions: BTreeMap<Function, u32>,
    frames: BTreeMap<(Option<u32>, u32), u32>,
    pub profile: Profile,
}

impl Reader {
    pub fn new(source: Option<OwnedFd>) -> Reader {
        Reader {
            source,
            profile: Profile {
                stacks_per_cpu_second: PER_SECOND,
                ..Profile::default()
            },
            ..Reader::default()
        }
    }

    pub fn source(&self) -> Option<&OwnedFd> {
        self.source.as_ref()
    }

    pub fn read(&mut self) {
        let mut buffer = vec![0; LONGEST_LINE];
        let Some(source) = &self.source else {
            return;
        };
        match rustix::io::read(source, buffer.as_mut_slice()) {
            Ok(0) => {
                self.source = None;
                self.end_stack();
            }
            Ok(length) => self.add(&buffer[..length]),
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(_) => self.source = None,
        }
    }

    pub fn read_to_end(&mut self) {
        let deadline = Instant::now() + DRAIN_LIMIT;
        while let Some(source) = &self.source {
            let left = deadline.saturating_duration_since(Instant::now());
            if split::events(source, PollFlags::IN, Some(left)).is_empty() {
                break;
            }
            self.read();
        }
        self.end_stack();
    }

    fn add(&mut self, bytes: &[u8]) {
        self.rest.extend_from_slice(bytes);
        let mut rest = std::mem::take(&mut self.rest);
        let mut start = 0;
        while let Some(length) = rest[start..].iter().position(|byte| *byte == b'\n') {
            self.add_line(&linux::text(&rest[start..start + length]));
            start += length + 1;
        }
        rest.drain(..start);
        // Only a hostile name can be this long.
        rest.truncate(LONGEST_LINE);
        self.rest = rest;
    }

    fn add_line(&mut self, line: &str) {
        const LOST: &str = "PERF_RECORD_LOST lost ";
        if line.starts_with('\t') {
            if let Some(stack) = self.stack.as_mut().filter(|stack| stack.len() < DEEPEST) {
                stack.push(Function::parse(line));
            }
            return;
        }
        self.end_stack();
        let process = line.trim();
        if !process.is_empty() && process.bytes().all(|byte| byte.is_ascii_digit()) {
            self.stack = Some(Vec::new());
        } else if let Some((_, lost)) = line.split_once(LOST) {
            self.profile.lost += lost.trim().parse().unwrap_or(0);
        }
    }

    fn end_stack(&mut self) {
        let Some(mut stack) = self.stack.take() else {
            return;
        };
        self.profile.stacks += 1;
        let mut callers = stack.iter().rev();
        let is_whole = callers.next().is_some_and(Function::starts_a_thread)
            || callers.next().is_some_and(Function::follows_the_start);
        self.profile.incomplete += u64::from(!is_whole);
        if stack.is_empty() {
            stack.push(Function::default());
        }
        let mut caller = None;
        for function in stack.into_iter().rev() {
            caller = self.frame(caller, function);
            if caller.is_none() {
                self.profile.others += 1;
                return;
            }
        }
        if let Some(running) = caller {
            self.profile.frames[running as usize].2 += 1;
        }
    }

    /// Returns None if there is no more room.
    fn frame(&mut self, caller: Option<u32>, function: Function) -> Option<u32> {
        let Profile {
            frames, functions, ..
        } = &mut self.profile;
        let known = self.functions.get(&function).copied();
        if let Some(function) = known
            && let Some(frame) = self.frames.get(&(caller, function))
        {
            return Some(*frame);
        }
        if frames.len() >= MOST_FRAMES {
            return None;
        }
        let function = known.unwrap_or_else(|| {
            let number = functions.len() as u32;
            functions.push(function.clone());
            self.functions.insert(function, number);
            number
        });
        let frame = frames.len() as u32;
        frames.push(Frame(caller, function, 0));
        self.frames.insert((caller, function), frame);
        Some(frame)
    }
}

/// How many stacks a function was running in, and how many it was part of.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Count {
    pub own: u64,
    pub total: u64,
}

/// An opened report can contain anything, so nothing here trusts a number.
impl Profile {
    fn caller(&self, frame: usize) -> Option<usize> {
        let caller = self.frames[frame].0? as usize;
        (caller < frame).then_some(caller)
    }

    /// For every frame, together with everything it called.
    pub fn totals(&self) -> Vec<u64> {
        let mut totals: Vec<u64> = self.frames.iter().map(|frame| frame.2).collect();
        for frame in (0..totals.len()).rev() {
            if let Some(caller) = self.caller(frame) {
                totals[caller] = totals[caller].saturating_add(totals[frame]);
            }
        }
        totals
    }

    /// Those that ran the longest themselves come first.
    pub fn counts(&self) -> Vec<(&Function, Count)> {
        let mut counts = vec![Count::default(); self.functions.len()];
        for (frame, total) in self.totals().into_iter().enumerate() {
            let Frame(_, function, own) = self.frames[frame];
            let callers = std::iter::successors(self.caller(frame), |one| self.caller(*one));
            let mut callers = callers.take(DEEPEST);
            let calls_itself = callers.any(|caller| self.frames[caller].1 == function);
            if let Some(count) = counts.get_mut(function as usize) {
                count.own = count.own.saturating_add(own);
                if !calls_itself {
                    count.total = count.total.saturating_add(total);
                }
            }
        }
        let mut counts: Vec<_> = self.functions.iter().zip(counts).collect();
        counts.sort_by_key(|(_, count)| std::cmp::Reverse((count.own, count.total)));
        counts
    }

    /// The frames that this one called, or those without a caller.
    pub fn called_by(&self) -> BTreeMap<Option<usize>, Vec<usize>> {
        let mut called: BTreeMap<_, Vec<usize>> = BTreeMap::new();
        for frame in 0..self.frames.len() {
            called.entry(self.caller(frame)).or_default().push(frame);
        }
        called
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const START: &str =
        "\t3 __libc_start_main@@GLIBC_2.34 (/usr/lib/libc.so.6)\n\t4 _start (/bin/demo)\n";

    pub fn profile(text: &str) -> Profile {
        let mut reader = Reader::new(None);
        reader.add(text.as_bytes());
        reader.end_stack();
        reader.profile
    }

    /// One stack for each, with the running function first.
    pub fn stacks(stacks: &[&[&str]]) -> String {
        let stack = |stack: &&[&str]| {
            let frames = stack.iter().map(|frame| format!("\t    7f01 {frame}\n"));
            format!("    126 \n{}\n", frames.collect::<String>())
        };
        stacks.iter().map(stack).collect()
    }

    fn count(profile: &Profile, title: &str) -> Count {
        let counts = profile.counts();
        let mut found = counts.iter().filter(|(one, _)| one.title() == title);
        found.next().unwrap_or_else(|| panic!("no {title}")).1
    }

    #[test]
    fn what_perf_says_is_understood_wherever_it_is_cut() {
        let text = format!(
            "    126 \n\t    56d8b657a2ef burn (/out/bin/demo)\n\t    56d8b657a300 main (/out/bin/demo)\n{START}\n\
             \x20   126 PERF_RECORD_LOST lost 21\n\
             \x20   127 \n\tffffffff81 do_syscall_64 ([kernel.kallsyms])\n\t    1 main (/out/bin/demo)\n{START}\n"
        );
        let whole = profile(&text);
        assert_eq!((whole.stacks, whole.lost, whole.incomplete), (2, 21, 0));
        assert_eq!(count(&whole, "burn (demo)"), Count { own: 1, total: 1 });
        assert_eq!(count(&whole, "main (demo)"), Count { own: 0, total: 2 });
        let kernel = "do_syscall_64 [kernel]";
        assert_eq!(count(&whole, kernel), Count { own: 1, total: 1 });
        let expected = serde_json::to_string(&whole).unwrap();
        for cut in 0..text.len() {
            let mut reader = Reader::new(None);
            reader.add(&text.as_bytes()[..cut]);
            reader.add(&text.as_bytes()[cut..]);
            reader.end_stack();
            let found = serde_json::to_string(&reader.profile).unwrap();
            assert_eq!(found, expected, "cut at {cut}");
        }
    }

    #[test]
    fn every_kind_of_function_has_a_title() {
        for (line, title, is_in_kernel) in [
            ("55d0c1 main (/usr/bin/demo)", "main (demo)", false),
            ("1 f (/opt/my app/a (deleted))", "f (a)", false),
            (
                "1 a::b(c (*)(d), e) (/bin/x)",
                "a::b(c (*)(d), e) (x)",
                false,
            ),
            ("1 f (/tmp/x (y) z)", "f (x (y) z)", false),
            (
                "1 [unknown] (/usr/lib/libx.so.1)",
                "unknown (libx.so.1)",
                false,
            ),
            ("1 [unknown] ([unknown])", "unknown", false),
            ("1 [unknown] (//anon)", "unknown", false),
            ("1 [unknown] ([vdso])", "unknown [vdso]", false),
            ("1 schedule ([kernel.kallsyms])", "schedule [kernel]", true),
            ("1 nv_poll ([nvidia])", "nv_poll [nvidia]", true),
            ("1", "unknown", false),
            ("", "unknown", false),
        ] {
            let function = Function::parse(&format!("\t    {line}"));
            assert_eq!(function.title(), title, "{line}");
            assert_eq!(function.is_in_kernel(), is_in_kernel, "{line}");
        }
        let long = Function::parse(&format!("\t1 {} (/bin/x)", "ä".repeat(5000)));
        assert_eq!(long.name.unwrap().chars().count(), LONGEST_NAME);
    }

    #[test]
    fn a_stack_without_its_start_is_incomplete() {
        let whole: [&[&str]; 4] = [
            &["f (/bin/a)", "_start (/bin/a)"],
            &["f (/bin/a)", "clone3 (/lib/libc.so.6)"],
            &["f ([nvidia])", "ret_from_fork_asm ([kernel.kallsyms])"],
            &[
                "f (/bin/a)",
                "__libc_start_main@@GLIBC_2.34 (/lib/libc.so.6)",
                "[unknown] (/bin/a)",
            ],
        ];
        assert_eq!(profile(&stacks(&whole)).incomplete, 0);
        let cut: [&[&str]; 2] = [&["f (/bin/a)", "g (/bin/a)"], &[]];
        let cut = profile(&stacks(&cut));
        assert_eq!((cut.stacks, cut.incomplete), (2, 2));
        assert_eq!(count(&cut, "unknown"), Count { own: 1, total: 1 });
    }

    #[test]
    fn a_function_that_calls_itself_counts_once() {
        let demo = profile(&stacks(&[
            &["f (/a)", "f (/a)", "g (/a)", "f (/a)", "_start (/a)"],
            &["g (/a)", "f (/a)", "_start (/a)"],
        ]));
        assert_eq!(count(&demo, "f (a)"), Count { own: 1, total: 2 });
        assert_eq!(count(&demo, "g (a)"), Count { own: 1, total: 2 });
    }

    #[test]
    fn frames_have_a_limit() {
        let mut reader = Reader::new(None);
        let most = MOST_FRAMES as u64;
        for one in 0..most + 50 {
            reader.add(stacks(&[&[&format!("f{one} (/a)")]]).as_bytes());
        }
        reader.end_stack();
        let demo = &reader.profile;
        assert_eq!((demo.stacks, demo.others), (most + 50, 50));
        assert_eq!(demo.frames.len(), MOST_FRAMES);
        let deep = vec!["f (/a)"; 5000];
        assert_eq!(profile(&stacks(&[&deep])).frames.len(), DEEPEST);
    }

    #[test]
    fn nonsense_is_survived() {
        let mut reader = Reader::new(None);
        for _ in 0..40 {
            reader.add(&[b'x'; LONGEST_LINE]);
        }
        assert!(reader.rest.len() <= LONGEST_LINE);
        reader.add(b"\n\tframe without a stack\n12x\n\xff\xfe\n1 PERF_RECORD_LOST lost x\n");
        assert_eq!((reader.profile.stacks, reader.profile.lost), (0, 0));

        let broken = Profile {
            stacks: 3,
            functions: vec![Function::default()],
            frames: vec![
                Frame(Some(2), 0, u64::MAX),
                Frame(Some(0), 9, 5),
                Frame(Some(2), 0, 1),
            ],
            ..Profile::default()
        };
        assert_eq!(broken.totals(), [u64::MAX, 5, 1]);
        assert_eq!(broken.counts().len(), 1);
        assert_eq!(broken.called_by()[&None], [0, 2]);
    }

    #[test]
    fn the_reason_of_a_failure_is_found() {
        let usual = "4431.55 20.01\n[ perf record: Woken up 1 times to write data ]\n";
        assert_eq!(complaint(usual.as_bytes()), None);
        let gone = format!("{usual}Couldn't create thread/CPU maps: No such process\n");
        assert!(complaint(gone.as_bytes()).unwrap().contains(ONE_IS_GONE));
        let refused = "Error:\nAccess to performance monitoring is limited.\nConsider more\n";
        let refused = complaint(refused.as_bytes()).unwrap();
        assert_eq!(refused, "Access to performance monitoring is limited.");
        assert_eq!(uptime("4431.55 20.01"), Some(4431.55));
        assert_eq!(uptime("lost 20.01"), None);
    }
}
