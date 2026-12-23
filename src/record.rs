use std::cell::Cell;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use jiff::tz::TimeZone;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::docker::{self, Container};
use crate::gpu::{self, Device, Figures};
use crate::linux::{self, ControlGroup, Exit, Gone, Liveness, NoContainer, NoExit, OpenError};
use crate::profile::{self, Profiler, Profiling};
use crate::report::{
    self, Analyzer, End, Facts, Figure, Gpu, Line, Report, Settings, Stop, StopReason, Target, Use,
    Utc,
};
use crate::split::{self, Broken, Connection, User};
use crate::store::{Failure, Store};
use crate::timeline::{Group, Metric, Reading, Readings, Reason, Recorder, Sample};
use crate::trace::{SystemCalls, Tracer};
use crate::tree::{self, Tree};

pub const OK: u8 = 0;
pub const FAILED: u8 = 1;
pub const USAGE: u8 = 2;
pub const NOT_OBSERVED: u8 = 3;

/// Keeps looking at many descriptors below 0.1% of one CPU.
const REST_AFTER_LOOK: u64 = 1000;
/// Keeps weighing much memory below 1% of one CPU.
const REST_AFTER_WEIGHING: u64 = 100;
const REST_AFTER_READING_CALLS: u64 = 100;
const EXIT_CAUSE_WAIT: Duration = Duration::from_secs(2);
const EXIT_CAUSE_STEP: Duration = Duration::from_millis(20);
/// One tick of the usual CPU clock, which hides anything shorter.
const LATE_MS: u64 = 10;

pub enum Which {
    Process(u32),
    Container(String),
}

pub struct Options {
    pub which: Which,
    pub duration_ms: Option<u64>,
    pub interval_ms: u64,
    pub label: Option<String>,
    pub output: Option<PathBuf>,
    pub quiet: bool,
    pub profile: bool,
    pub trace: bool,
    pub account: Option<u32>,
}

/// Pauses until a test opens and closes the named pipe.
#[cfg(debug_assertions)]
fn hold(variable: &str) {
    if let Some(pipe) = std::env::var_os(variable) {
        // One test takes all descriptors away for a while.
        while std::fs::read(&pipe).is_err() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
#[cfg(not(debug_assertions))]
fn hold(_: &str) {}

pub struct Signals {
    seen: Arc<AtomicUsize>,
    wake: UnixStream,
    interrupts: Option<(UnixStream, Cell<usize>)>,
}

impl Signals {
    fn install(has_writer: bool) -> std::io::Result<Signals> {
        use signal_hook::{flag, low_level::pipe};
        let (wake, sender) = UnixStream::pair()?;
        let seen = Arc::new(AtomicUsize::new(0));

        let interrupts = if has_writer {
            let (received, sender) = UnixStream::pair()?;
            received.set_nonblocking(true)?;
            pipe::register(SIGINT, sender)?;
            Some((received, Cell::new(0)))
        } else {
            // Actions run in this order for every signal. The first Ctrl+C finds
            // the flag unset and sets it. The second one finds it set and exits
            // inside the signal handler, even while this thread is busy saving.
            let interrupted = Arc::new(AtomicBool::new(false));
            flag::register_conditional_shutdown(SIGINT, FAILED.into(), interrupted.clone())?;
            flag::register(SIGINT, interrupted)?;
            None
        };

        // Under `nohup`, SIGHUP is already ignored and must stay so.
        let hangup = (!linux::is_ignored(SIGHUP)).then_some(SIGHUP);
        for signal in [SIGINT, SIGTERM].into_iter().chain(hangup) {
            flag::register_usize(signal, seen.clone(), signal as usize)?;
            pipe::register(signal, sender.try_clone()?)?;
        }
        Ok(Signals {
            seen,
            wake,
            interrupts,
        })
    }

    pub fn stop(&self) -> Option<StopReason> {
        match self.seen.load(Ordering::SeqCst) as i32 {
            SIGINT => Some(StopReason::Interrupt),
            SIGTERM => Some(StopReason::Terminate),
            SIGHUP => Some(StopReason::Hangup),
            _ => None,
        }
    }

    pub fn forced(&self) -> bool {
        let Some((received, count)) = &self.interrupts else {
            return false;
        };
        let mut one_byte_each = [0; 16];
        while let Ok(more @ 1..) = (&*received).read(&mut one_byte_each) {
            count.set(count.get() + more);
        }
        count.get() >= 2
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Now {
    awake_ns: u64,
    boot_ns: u64,
    utc_ms: i64,
}

pub fn read_clock(clock: ClockId) -> u64 {
    let time = clock_gettime(clock);
    time.tv_sec.unsigned_abs() * 1_000_000_000 + time.tv_nsec.unsigned_abs()
}

fn now() -> Now {
    let read = read_clock;
    let mut tries = 0;
    loop {
        let awake_ns = read(ClockId::Monotonic);
        let boot_ns = read(ClockId::Boottime);
        tries += 1;
        // If this thread was paused between the two, the difference between
        // the clocks would look like sleep.
        if read(ClockId::Monotonic) - awake_ns < 1_000_000 || tries == 5 {
            return Now {
                awake_ns,
                boot_ns,
                utc_ms: (read(ClockId::Realtime) / 1_000_000).cast_signed(),
            };
        }
    }
}

impl Now {
    fn ms_since(&self, start: &Now) -> u64 {
        self.awake_ns.saturating_sub(start.awake_ns) / 1_000_000
    }

    fn asleep_ms_since(&self, start: &Now) -> u64 {
        let asleep = |now: &Now| now.boot_ns.saturating_sub(now.awake_ns);
        asleep(self).saturating_sub(asleep(start)) / 1_000_000
    }
}

/// When to repeat something that is too expensive for every sample.
struct Pace {
    /// How many times as long as it took to wait afterwards.
    rest: u64,
    next_ms: u64,
    rested_ms: u64,
}

impl Pace {
    const SHORTEST_MS: u64 = 1000;

    fn new(rest: u64) -> Pace {
        Pace {
            rest,
            next_ms: 0,
            rested_ms: 0,
        }
    }

    fn is_due(&self, t_ms: u64, interval_ms: u64) -> bool {
        planned_ms(t_ms, interval_ms) >= self.next_ms && t_ms >= self.rested_ms
    }

    fn done(&mut self, t_ms: u64, interval_ms: u64, cpu_us: u64) {
        self.next_ms = planned_ms(t_ms, interval_ms) + Pace::SHORTEST_MS;
        self.rested_ms = t_ms + cpu_us * self.rest / 1000;
    }
}

struct Schedule {
    interval_ms: u64,
    next: u64,
    skipped: u64,
    late: u64,
}

fn planned_ms(t_ms: u64, interval_ms: u64) -> u64 {
    t_ms / interval_ms * interval_ms
}

impl Schedule {
    fn new(interval_ms: u64) -> Self {
        Schedule {
            interval_ms,
            next: 0,
            skipped: 0,
            late: 0,
        }
    }

    fn due_ms(&self) -> u64 {
        self.next.saturating_mul(self.interval_ms)
    }

    /// A sample that is late by more than half an interval would crowd the next
    /// one, and a rate over a very short time says little.
    fn take(&mut self, now_ms: u64) -> bool {
        let latest = now_ms / self.interval_ms;
        let late_ms = now_ms % self.interval_ms;
        self.skipped += latest - self.next;
        self.next = latest + 1;
        if late_ms > self.interval_ms / 2 {
            self.skipped += 1;
            return false;
        }
        self.late += u64::from(late_ms >= LATE_MS);
        true
    }

    fn finish(&mut self, end_ms: u64) {
        let due = end_ms / self.interval_ms + 1;
        self.skipped += due.saturating_sub(self.next);
        self.next = self.next.max(due);
    }
}

struct Panel {
    on: bool,
    color: bool,
    shown: Vec<usize>,
}

impl Panel {
    fn new(quiet: bool) -> Self {
        Panel {
            on: !quiet && report::terminal_size(std::io::stderr()).is_some(),
            color: report::wants_color(),
            shown: Vec::new(),
        }
    }

    fn back(&self, columns: usize) -> String {
        // If the window got narrower, its lines have been wrapped.
        let rows = self
            .shown
            .iter()
            .map(|width| width.div_ceil(columns).max(1));
        match rows.sum::<usize>() {
            0 => "\r".into(),
            rows => format!("\r\x1b[{rows}A"),
        }
    }

    fn write(text: &str) {
        let _ = std::io::stderr().write_all(text.as_bytes());
    }

    fn clear(&mut self) {
        if !self.shown.is_empty() {
            let (columns, _) = report::terminal_size(std::io::stderr()).unwrap_or((80, 24));
            Panel::write(&(self.back(columns) + "\x1b[J"));
            self.shown.clear();
        }
    }

    fn draw(&mut self, lines: impl FnOnce(usize) -> Vec<Line>) {
        let Some((columns, rows)) = report::terminal_size(std::io::stderr()) else {
            return;
        };
        // Erasing the rest of a full line would erase its last character.
        let mut lines = lines(columns.saturating_sub(1));
        if lines.len() >= rows {
            lines.truncate(1);
        }
        let text: Vec<_> = lines
            .iter()
            .map(|line| line.text(self.color) + "\x1b[K\r\n")
            .collect();
        Panel::write(&(self.back(columns) + &text.concat() + "\x1b[J"));
        self.shown = lines.iter().map(Line::width).collect();
    }

    fn say(&mut self, message: &str) {
        self.clear();
        report::say(message);
    }
}

#[derive(Serialize, Deserialize)]
pub struct Start {
    pub pid: u32,
    pub start_ticks: u64,
    pub control_group: Reading<String>,
    pub container: Option<Container>,
    pub system: linux::System,
}

#[derive(Serialize, Deserialize)]
pub struct Taken {
    pub number: u64,
    pub at: Now,
    pub skipped: u64,
    pub late: u64,
    pub readings: Readings,
    pub group: Group,
    /// Present if the sample looked at each descriptor.
    pub graphics: Option<Reading<Device>>,
    pub collector: Option<Use>,
    pub profiling: Option<Profiling>,
}

#[derive(Serialize, Deserialize)]
pub struct Closing {
    pub at: Now,
    pub stop: Stop,
    pub taken: u64,
    pub skipped: u64,
    pub dropped: u64,
    /// In a container, the counts after the last sample.
    pub oom_kills: Vec<Reading<u64>>,
    pub collector: Option<Use>,
    pub profiling: Option<Profiling>,
    pub calls: Option<SystemCalls>,
}

fn because(reason: StopReason) -> Stop {
    Stop {
        reason,
        exit: None,
        detail: None,
    }
}

pub enum Ending {
    Stop(Stop),
    NotBegun(u8, String),
    Broken(Broken),
}

impl From<StopReason> for Ending {
    fn from(reason: StopReason) -> Self {
        Ending::Stop(because(reason))
    }
}

const STOPPED_TOO_EARLY: &str = "Stopped before the recording began. There is no report.";

pub fn stopped_too_early() -> Ending {
    Ending::NotBegun(FAILED, STOPPED_TOO_EARLY.into())
}

enum Output {
    Here(Box<Writer>),
    There(Connection),
}

struct Session<'a> {
    /// The container, or else the PID.
    name: String,
    tree: Tree,
    signals: &'a Signals,
    output: Output,
    profiler: Option<Profiler>,
    tracer: Option<Tracer>,
    duration_ms: u64,
    ticks_per_second: u64,
    schedule: Schedule,
    looks: Pace,
    weighings: Pace,
    call_readings: Pace,
    start: Now,
    taken: u64,
    announced_kills: Option<Reading<u64>>,
    is_group_gone: bool,
}

pub fn run(options: Options, user: Option<User>) -> u8 {
    let fail = |status: u8, message: String| {
        report::say(&message);
        status
    };
    let signals = match Signals::install(user.is_some()) {
        Ok(signals) => signals,
        Err(error) => return fail(FAILED, format!("cannot handle signals: {error}")),
    };
    linux::allow_many_descriptors();
    let (target, container, group) = match find(&options.which, user.is_some()) {
        Ok(found) => found,
        Err(_) if signals.stop().is_some() => return fail(FAILED, STOPPED_TOO_EARLY.into()),
        Err(line) => {
            // It can begin with a name.
            report::print_error(&line);
            return NOT_OBSERVED;
        }
    };
    let name = match &container {
        Some(container) => container.name.clone(),
        None => target.pid.to_string(),
    };
    let system = match linux::System::read() {
        Ok(system) => system,
        Err(error) => return fail(FAILED, error),
    };
    let start = Start {
        pid: target.pid,
        start_ticks: target.start_ticks,
        control_group: target.control_group(),
        container,
        system,
    };
    let (interval_ms, duration_ms) = (options.interval_ms, options.duration_ms);
    let pipe = options.profile.then(std::io::pipe).transpose();
    let (stacks, into_stacks) = match pipe {
        Ok(pipe) => pipe.map(|(from, into)| (from.into(), into.into())).unzip(),
        Err(error) => return fail(FAILED, format!("cannot create a pipe: {error}")),
    };
    let tracer = match options.trace.then(Tracer::start).transpose() {
        Ok(tracer) => tracer,
        Err(error) => return fail(FAILED, format!("--trace is not possible: {error}")),
    };
    let output = match user {
        None => match Writer::new(options, start, None, stacks) {
            Ok(writer) => Output::Here(Box::new(writer)),
            Err(line) => return fail(FAILED, line),
        },
        Some(user) => match Connection::open(&user, start, stacks, &signals) {
            Ok(connection) => Output::There(connection),
            Err(status) => return status,
        },
    };

    hold("PROCESS_ANALYZER_HOLD_FIRST_SAMPLE");
    let tree = Tree::new(target, group);
    let mut session = Session::new(name, tree, &signals, output, interval_ms, duration_ms);
    session.profiler = into_stacks.map(Profiler::new);
    session.tracer = tracer;
    let ending = match session.begin() {
        Ok(()) => session.record(),
        Err(ending) => ending,
    };
    session.finish(ending)
}

type Found = (linux::Target, Option<Container>, Option<ControlGroup>);

fn find(which: &Which, with_sudo: bool) -> Result<Found, String> {
    let name = match which {
        Which::Container(name) => name,
        Which::Process(pid) => {
            let target = linux::Target::open(*pid);
            let target = target.map_err(|error| error.message(pid, with_sudo))?;
            return Ok((target, None, None));
        }
    };
    let (container, pid) = docker::find(name)?;
    let name = &container.name;
    let target = linux::Target::open(pid).map_err(|error| match error {
        OpenError::Refused => error.message(name, with_sudo),
        _ => docker::not_running(name),
    })?;
    let group = ControlGroup::of(&target, &container.id).map_err(|why| match why {
        NoContainer::Elsewhere => format!("{name} does not run directly on this computer."),
        NoContainer::Version1 => {
            "Containers need cgroup v2, which this system does not use.".into()
        }
    })?;
    Ok((target, Some(container), Some(group)))
}

impl Session<'_> {
    fn new(
        name: String,
        tree: Tree,
        signals: &Signals,
        output: Output,
        interval_ms: u64,
        duration_ms: Option<u64>,
    ) -> Session<'_> {
        Session {
            name,
            tree,
            signals,
            output,
            profiler: None,
            tracer: None,
            duration_ms: duration_ms.unwrap_or(u64::MAX),
            ticks_per_second: rustix::param::clock_ticks_per_second(),
            schedule: Schedule::new(interval_ms),
            looks: Pace::new(REST_AFTER_LOOK),
            weighings: Pace::new(REST_AFTER_WEIGHING),
            call_readings: Pace::new(REST_AFTER_READING_CALLS),
            start: now(),
            taken: 0,
            announced_kills: None,
            is_group_gone: false,
        }
    }

    fn begin(&mut self) -> Result<(), Ending> {
        let name = self.name.clone();
        let not_observed = |why: &str| Ending::NotBegun(NOT_OBSERVED, format!("{name} {why}."));
        self.start = now();
        let sample = self.take(self.start);
        // The recording begins when this sample is accepted, so this is the
        // last moment at which a stop request leaves no report.
        if self.signals.stop().is_some() {
            return Err(stopped_too_early());
        }
        let sample = sample.map_err(|gone| match gone {
            Gone::Exited => not_observed("exited before the first sample was complete"),
            Gone::Unknown => not_observed("could not be confirmed as the one that was opened"),
            Gone::Refused => {
                let with_sudo = matches!(self.output, Output::There(_));
                let line = OpenError::Refused.message(&name, with_sudo);
                Ending::NotBegun(NOT_OBSERVED, line)
            }
        })?;
        self.schedule.take(0);
        self.hand_over(self.start, sample)
            .map_err(|ending| match ending {
                Ending::Stop(_) => not_observed("is no longer the one that was opened"),
                other => other,
            })
    }

    fn record(&mut self) -> Ending {
        loop {
            if let Err(ending) = self.step() {
                return ending;
            }
        }
    }

    fn step(&mut self) -> Result<(), Ending> {
        match self.tree.chosen().liveness() {
            Liveness::Alive => {}
            Liveness::Exited => return Err(StopReason::TargetExited.into()),
            Liveness::Unknown => return Err(StopReason::IdentityLost.into()),
        }
        if let Some(reason) = self.signals.stop() {
            return Err(reason.into());
        }
        let at = now();
        let t_ms = at.ms_since(&self.start);
        let due_ms = self.schedule.due_ms();
        if due_ms <= t_ms && due_ms <= self.duration_ms {
            if self.schedule.take(t_ms)
                && let Err(ending) = self.sample(at)
            {
                self.schedule.skipped += 1;
                return Err(ending);
            }
            return Ok(());
        }
        if t_ms >= self.duration_ms {
            return Err(StopReason::Duration.into());
        }

        let wake_ns = due_ms.min(self.duration_ms).saturating_mul(1_000_000);
        let wake_ns = self.start.awake_ns.saturating_add(wake_ns);
        let mut wait = Duration::from_nanos(wake_ns.saturating_sub(now().awake_ns));
        let mut fds = vec![
            PollFd::new(self.tree.chosen().pidfd(), PollFlags::IN),
            PollFd::new(&self.signals.wake, PollFlags::IN),
        ];
        match &mut self.output {
            Output::Here(writer) => wait = wait.min(writer.show().unwrap_or(wait)),
            Output::There(connection) => {
                connection.expect_silence().map_err(Ending::Broken)?;
                fds.push(PollFd::new(connection.socket(), PollFlags::IN));
            }
        }
        let group = self.tree.container().filter(|_| !self.is_group_gone);
        let events = group.and_then(ControlGroup::events);
        fds.extend(events.map(|events| PollFd::new(events, PollFlags::PRI)));
        match poll(&mut fds, Timespec::try_from(wait).ok().as_ref()) {
            Ok(0) | Err(Errno::INTR) => {}
            // If a kill ends the container, its count is soon gone as well.
            Ok(_) => match group.map(ControlGroup::oom_kills) {
                Some(Reading::Missing { .. }) => self.is_group_gone = true,
                count => self.announced_kills = count,
            },
            Err(error) => {
                return Err(Ending::Stop(Stop {
                    detail: Some(format!("cannot wait for the next sample: {error}")),
                    ..because(StopReason::AnalyzerError)
                }));
            }
        }
        Ok(())
    }

    fn take(&mut self, at: Now) -> Result<tree::Found, Gone> {
        let (t_ms, interval_ms) = (at.ms_since(&self.start), self.schedule.interval_ms);
        let look = self.looks.is_due(t_ms, interval_ms);
        let weigh = self.weighings.is_due(t_ms, interval_ms);
        let found = self.tree.sample(t_ms, self.ticks_per_second, look, weigh)?;
        if let Some(look) = &found.look {
            self.looks.done(t_ms, interval_ms, look.cpu_us);
        }
        if let Some(cpu_us) = found.weighed_us {
            self.weighings.done(t_ms, interval_ms, cpu_us);
        }
        Ok(found)
    }

    fn sample(&mut self, at: Now) -> Result<(), Ending> {
        let sample = self.take(at).map_err(|gone| match gone {
            Gone::Exited => StopReason::TargetExited,
            Gone::Unknown => StopReason::IdentityLost,
            Gone::Refused => StopReason::AccessLost,
        })?;
        self.hand_over(at, sample)
    }

    fn hand_over(&mut self, at: Now, found: tree::Found) -> Result<(), Ending> {
        if !found.readings.belong_to(self.tree.chosen().start_ticks) {
            return Err(StopReason::IdentityLost.into());
        }
        self.taken += 1;
        let mut taken = Taken {
            number: self.taken,
            at,
            skipped: self.schedule.skipped,
            late: self.schedule.late,
            readings: found.readings,
            group: found.group,
            graphics: found.look.map(|look| look.graphics),
            collector: None,
            profiling: self.profiler.as_mut().map(Profiler::state),
        };
        match &mut self.output {
            Output::Here(writer) => writer
                .take(taken)
                .map_err(|line| Ending::NotBegun(FAILED, line))?,
            Output::There(connection) => {
                taken.collector = Some(own_use(0));
                connection.take(taken).map_err(Ending::Broken)?;
            }
        }
        if let Some(profiler) = &mut self.profiler {
            profiler.tend(&self.tree);
        }
        self.trace(at)
    }

    fn trace(&mut self, at: Now) -> Result<(), Ending> {
        let Some(tracer) = &mut self.tracer else {
            return Ok(());
        };
        tracer.follow(&self.tree);
        let (t_ms, interval_ms) = (at.ms_since(&self.start), self.schedule.interval_ms);
        if !self.call_readings.is_due(t_ms, interval_ms) {
            return Ok(());
        }
        let begun_ns = read_clock(ClockId::ThreadCPUTime);
        let calls = tracer.read();
        let cpu_us = (read_clock(ClockId::ThreadCPUTime) - begun_ns).div_ceil(1000);
        self.call_readings.done(t_ms, interval_ms, cpu_us);
        match &mut self.output {
            Output::Here(writer) => writer.note_calls(Some(calls)),
            Output::There(connection) => connection.tell(calls).map_err(Ending::Broken)?,
        }
        Ok(())
    }

    fn finish(mut self, ending: Ending) -> u8 {
        // First of all, because the group soon ends with its main process.
        let last_count = self.tree.container().map(ControlGroup::oom_kills);
        let oom_kills = self.announced_kills.take().into_iter().chain(last_count);
        let oom_kills = oom_kills.collect();
        let deadline = Instant::now() + split::SHUTDOWN_LIMIT;
        let at = now();
        let mut stop = match (ending, self.output) {
            (Ending::Stop(stop), output) => {
                self.output = output;
                stop
            }
            (Ending::NotBegun(status, line), output) => {
                report::print_error(&line);
                return match output {
                    Output::Here(_) => status,
                    Output::There(connection) => connection.cancel(status, deadline, self.signals),
                };
            }
            (Ending::Broken(_), Output::Here(_)) => return FAILED,
            (Ending::Broken(broken), Output::There(connection)) => return connection.abort(broken),
        };
        let at_ms = at.ms_since(&self.start);
        self.schedule.finish(at_ms.min(self.duration_ms));
        let has_exited = stop.reason == StopReason::TargetExited;
        let tracer = self.tracer.take();
        let calls = tracer.map(|tracer| tracer.stop(self.signals));
        let profiler = self.profiler.take();
        let profiling = profiler.map(|profiler| profiler.stop(has_exited, self.signals));
        if has_exited {
            stop.exit = Some(wait_for_exit_cause(self.tree.chosen(), self.signals));
        }
        let mut closing = Closing {
            at,
            stop,
            taken: self.taken,
            skipped: self.schedule.skipped,
            dropped: 0,
            oom_kills,
            collector: None,
            profiling,
            calls,
        };
        match self.output {
            Output::Here(writer) => writer.finish(Some(closing)),
            Output::There(connection) => {
                closing.collector = Some(own_use(0));
                connection.close(closing, deadline, self.signals)
            }
        }
    }
}

pub fn own_use(report_bytes_written: u64) -> Use {
    let cpu = clock_gettime(ClockId::ProcessCPUTime);
    Use {
        cpu_ms: Figure(cpu.tv_sec as f64 * 1e3 + cpu.tv_nsec as f64 / 1e6),
        peak_memory_bytes: linux::own_peak_memory(),
        report_bytes_written,
    }
}

pub struct Writer {
    facts: Facts,
    recorder: Recorder,
    store: Store,
    panel: Panel,
    start: Option<Now>,
    failed_saves: u64,
    last_good: Option<Utc>,
    own_start_ticks: u64,
    collector: Option<Use>,
    gpu_reader: Option<gpu::Reader>,
    profile: Option<profile::Reader>,
    profiler: Option<Use>,
    connection: Option<OwnedFd>,
}

impl Writer {
    pub fn new(
        options: Options,
        start: Start,
        connection: Option<OwnedFd>,
        stacks: Option<OwnedFd>,
    ) -> Result<Writer, String> {
        let store = match &options.output {
            Some(path) => Store::at(path)?,
            None => Store::in_history(options.account)?,
        };
        let interval_ms = options.interval_ms;
        let ticks_per_second = start.system.ticks_per_second;
        Ok(Writer {
            recorder: Recorder::new(start.start_ticks, interval_ms, ticks_per_second),
            facts: Facts {
                target: Target {
                    pid: start.pid,
                    start_ticks: start.start_ticks,
                    boot_id: start.system.boot_id,
                    started_utc: Utc(0),
                    name: Reading::missing(Reason::Failed),
                    exe: Reading::missing(Reason::Failed),
                    control_group: start.control_group,
                },
                settings: Settings {
                    interval_ms,
                    duration_ms: options.duration_ms,
                    label: options.label,
                },
                system: report::System {
                    kernel: start.system.kernel,
                    logical_cpus: start.system.logical_cpus,
                    ticks_per_second,
                    cpu_resolution_percent: report::cpu_resolution(ticks_per_second, interval_ms),
                },
                container: start.container,
                gpu: Gpu::default(),
                profile: None,
                system_calls: options.trace.then(SystemCalls::default),
            },
            store,
            panel: Panel::new(options.quiet),
            start: None,
            failed_saves: 0,
            last_good: None,
            own_start_ticks: linux::own_start_ticks()?,
            collector: None,
            gpu_reader: None,
            profile: options.profile.then(|| profile::Reader::new(stacks)),
            profiler: None,
            connection,
        })
    }

    fn begin(&mut self, start: Now, first: &Readings) {
        let target = &mut self.facts.target;
        let ticks_per_second = self.facts.system.ticks_per_second.max(1);
        let running_ms = (start.boot_ns / 1_000_000)
            .saturating_sub(target.start_ticks * 1000 / ticks_per_second);
        target.started_utc = Utc(start.utc_ms - running_ms.cast_signed());
        target.name = first.name.clone();
        target.exe = first.exe.clone();
        self.store.id = Utc(start.utc_ms).id(target.pid);
        self.start = Some(start);
    }

    fn read_gpu(
        &mut self,
        t_ms: u64,
        found: Option<Reading<Device>>,
        group: &mut Group,
    ) -> Option<Figures> {
        let gpu = &mut self.facts.gpu;
        if let Some(found) = &found
            && gpu.used != Reading::Value(true)
        {
            gpu.used = found.clone().map(|device| device != Device::None);
        }
        if found == Some(Reading::Value(Device::Nvidia)) && self.gpu_reader.is_none() {
            self.gpu_reader = Some(gpu::Reader::start(self.facts.target.pid));
        }
        if let Some(reader) = &mut self.gpu_reader {
            let planned_ms = planned_ms(t_ms, self.facts.settings.interval_ms);
            return reader.read(planned_ms, &mut group.parts, gpu);
        }
        let reading = match found? {
            Reading::Value(Device::None) => Reading::Value(0),
            Reading::Value(_) => {
                gpu.problem = Some(gpu::OTHER.into());
                Reading::missing(Reason::Unsupported)
            }
            Reading::Missing { missing } => Reading::missing(missing),
        };
        Some([reading.clone(), reading])
    }

    /// An error means that no report could be created.
    pub fn take(&mut self, mut taken: Taken) -> Result<(), String> {
        let is_first = self.start.is_none();
        if is_first {
            self.begin(taken.at, &taken.readings);
        }
        let start = self.start.unwrap_or(taken.at);
        let (t_ms, utc_ms) = (taken.at.ms_since(&start), taken.at.utc_ms);
        let graphics = taken.graphics.take();
        if let Some(mut figures) = self.read_gpu(t_ms, graphics, &mut taken.group) {
            if taken.group.is_incomplete {
                figures = [(); 2].map(|()| Reading::missing(Reason::Failed));
            }
            let [used, memory] = figures;
            taken.readings.values[Metric::Gpu as usize] = used;
            taken.readings.values[Metric::GpuMemory as usize] = memory;
        }
        let sample = Sample {
            seq: taken.number,
            t_ms,
            utc_ms,
            asleep_ms: taken.at.asleep_ms_since(&start),
            skipped: taken.skipped,
            late: taken.late,
            readings: taken.readings,
            group: taken.group,
        };
        let is_due = self
            .recorder
            .sample(sample)
            .map_err(|_| "A sample belongs to another process.".to_string())?;
        self.collector = taken.collector;
        self.note_profiling(taken.profiling);
        if !is_due {
            return Ok(());
        }
        if let (_, Err(failure)) = self.save(None) {
            if is_first && !matches!(failure, Failure::NotSynced(_)) {
                let why = self.explain(&failure);
                let remedy = "Choose another place with --output FILE.";
                return Err(format!("No report could be created: {why} {remedy}"));
            }
            self.warn_about_checkpoint(&failure);
        }
        Ok(())
    }

    fn note_profiling(&mut self, profiling: Option<Profiling>) {
        let (Some(profiling), Some(reader)) = (profiling, &mut self.profile) else {
            return;
        };
        self.profiler = Some(profiling.own);
        reader.profile.can_miss_callers |= profiling.can_miss_callers;
        if let Some(problem) = profiling.problem
            && reader.profile.problem.is_none()
        {
            reader.profile.problem = Some(problem.clone());
            self.say(&format!("profiling stopped. {problem}"));
        }
    }

    pub fn note_calls(&mut self, calls: Option<SystemCalls>) {
        let Some(calls) = calls else { return };
        let before = self.facts.system_calls.replace(calls);
        let problem = |calls: &Option<SystemCalls>| calls.as_ref()?.problem.clone();
        if let Some(problem) = problem(&self.facts.system_calls)
            && before.is_none_or(|before| before.problem.is_none())
        {
            self.say(&format!("tracing stopped. {problem}"));
        }
    }

    /// Reads stacks in the meantime. Returns whether there is a message.
    pub fn wait_for_message(&mut self, socket: &OwnedFd, wait: Option<Duration>) -> bool {
        let deadline = wait.map(|wait| Instant::now() + wait);
        loop {
            let left = deadline.map(|time| time.saturating_duration_since(Instant::now()));
            let stacks = self
                .profile
                .as_mut()
                .filter(|reader| reader.source().is_some());
            let Some(stacks) = stacks else {
                return !split::events(socket, PollFlags::IN, left).is_empty();
            };
            let [message, more] = split::events_of([Some(socket), stacks.source()], left);
            if more {
                stacks.read();
            }
            if message || left.is_some_and(|left| left.is_zero()) {
                return message;
            }
        }
    }

    /// Returns how long the panel stays right.
    pub fn show(&mut self) -> Option<Duration> {
        let start = self.start.filter(|_| self.panel.on)?;
        let now_ms = now().ms_since(&start);
        if self.is_heard() {
            let (recorder, facts) = (&self.recorder, &self.facts);
            self.panel
                .draw(|columns| report::panel(recorder, facts, now_ms, columns));
        }
        Some(Duration::from_millis(1000 - now_ms % 1000))
    }

    fn is_heard(&self) -> bool {
        self.connection.as_ref().is_none_or(split::is_open)
    }

    pub fn say(&mut self, message: &str) {
        if self.is_heard() {
            self.panel.say(message);
        }
    }

    fn save(&mut self, end: Option<&End>) -> (Option<Report>, Result<(), Failure>) {
        let saved_utc_ms = now().utc_ms;
        let writer = own_use(self.store.bytes_written);
        let collector = self.collector.clone();
        let gpu_reader = self.gpu_reader.as_ref();
        let gpu_reader = gpu_reader.and_then(|reader| reader.own.clone());
        let profiler = self.profiler.clone();
        let others = [&collector, &gpu_reader, &profiler].into_iter().flatten();
        let is_alone = others.clone().next().is_none();
        let analyzer = Analyzer {
            pid: std::process::id(),
            start_ticks: self.own_start_ticks,
            boot_id: self.facts.target.boot_id.clone(),
            total: others.fold(writer.clone(), |sum, other| sum.plus(other)),
            peak_memory_is: (!is_alone)
                .then(|| "the sum of separate peaks, which is an upper limit".into()),
            writer: (!is_alone).then_some(writer),
            collector,
            gpu_reader,
            profiler,
            final_save_included: false,
        };
        let profile = self.profile.as_ref();
        self.facts.profile = profile.map(|reader| reader.profile.clone());
        let mut built = None;
        let result = self.store.save(|id| {
            let report = Report::build(
                id,
                &self.recorder,
                &self.facts,
                analyzer.clone(),
                self.failed_saves,
                saved_utc_ms,
                end,
            );
            let json = report.to_json();
            built = Some(report);
            json
        });
        if !matches!(result, Err(Failure::NotWritten(_))) {
            self.last_good = Some(Utc(saved_utc_ms));
        }
        self.failed_saves += u64::from(result.is_err());
        (built, result)
    }

    fn explain(&self, failure: &Failure) -> String {
        let path = self.store.path();
        let path = path.display();
        match failure {
            Failure::NotWritten(why) => match (self.last_good, self.store.remaining()) {
                (Some(utc), Some(path)) => format!(
                    "{why}. The version from {} remains: {}",
                    utc.local(&TimeZone::system(), "%H:%M:%S"),
                    path.display()
                ),
                (Some(_), None) => format!("{why}. No earlier version remains at {path}"),
                (None, _) => format!("{why}."),
            },
            Failure::Replaced { kept } => format!(
                "another file is now at {path}, and was left alone. The finished report is here: {}",
                kept.display()
            ),
            Failure::NotSynced(why) => format!(
                "the folder could not be flushed: {why}. The new version is in place, but may not survive a power loss: {path}"
            ),
        }
    }

    fn warn_about_checkpoint(&mut self, failure: &Failure) {
        if self.failed_saves == 1 {
            let why = self.explain(failure);
            self.say(&format!(
                "a checkpoint failed, and will be tried again: {why}"
            ));
        }
    }

    /// Without a closing message, the connection to the collector was lost.
    pub fn finish(mut self, closing: Option<Closing>) -> u8 {
        let Some(start) = self.start else {
            return FAILED;
        };
        if let Some(reader) = &mut self.gpu_reader {
            reader.stop();
        }
        if let Some(reader) = &mut self.profile {
            reader.read_to_end();
        }
        self.recorder
            .close(closing.as_ref().map(|closing| closing.taken));
        let end = match closing {
            Some(closing) => {
                let at_ms = closing.at.ms_since(&start);
                self.recorder.skipped = closing.skipped;
                for count in closing.oom_kills {
                    self.recorder.count_kills(count);
                }
                self.collector = closing.collector;
                self.note_profiling(closing.profiling);
                self.note_calls(closing.calls);
                End {
                    at_ms,
                    utc_ms: closing.at.utc_ms,
                    stop: closing.stop,
                }
            }
            None => End {
                at_ms: self.recorder.last_ms,
                utc_ms: self.recorder.last_utc_ms,
                stop: because(StopReason::ConnectionLost),
            },
        };
        if let Some(detail) = &end.stop.detail {
            self.say(detail);
        }

        // Before saving, because a second Ctrl+C ends the tool right there.
        if self.is_heard() {
            self.panel.clear();
        }
        hold("PROCESS_ANALYZER_HOLD_FINAL_SAVE");
        let (report, saved) = self.save(Some(&end));
        if self.is_heard() {
            if let Some(report) = report {
                report::print_summary(&report, false, saved.is_ok());
            }
            report::say(&match &saved {
                Ok(()) => format!("saved {}", self.store.path().display()),
                Err(failure) => format!("the report could not be saved: {}", self.explain(failure)),
            });
        }
        if let Some(reader) = self.gpu_reader.take() {
            reader.wait();
        }
        let is_ordinary = !matches!(
            end.stop.reason,
            StopReason::AnalyzerError | StopReason::ConnectionLost
        );
        if saved.is_ok() && is_ordinary {
            OK
        } else {
            FAILED
        }
    }
}

/// The kernel supplies the cause only after the parent has collected the target.
fn wait_for_exit_cause(target: &linux::Target, signals: &Signals) -> Exit {
    let start = now();
    loop {
        if let Some(exit) = target.exit_cause() {
            return exit;
        }
        let is_over = now().ms_since(&start) >= EXIT_CAUSE_WAIT.as_millis() as u64;
        if is_over || signals.forced() {
            return Exit::Missing(NoExit::Timeout);
        }
        std::thread::sleep(EXIT_CAUSE_STEP);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::linux::tests::Fake;

    #[test]
    fn half_an_interval_late_is_the_limit() {
        let mut schedule = Schedule::new(1000);
        assert!(schedule.take(0) && schedule.take(1500));
        assert_eq!(schedule.skipped, 0);
        assert!(!schedule.take(2501));
        assert_eq!(schedule.skipped, 1);
    }

    #[test]
    fn late_samples_keep_their_time_and_missed_ones_are_skipped() {
        let mut schedule = Schedule::new(1000);
        let mut taken = Vec::new();
        for now_ms in [0, 1004, 2300, 5400, 6000, 8900, 9000] {
            assert!(schedule.due_ms() <= now_ms);
            if schedule.take(now_ms) {
                taken.push(now_ms);
            }
        }
        assert_eq!(taken, [0, 1004, 2300, 5400, 6000, 9000]);
        assert_eq!((schedule.skipped, schedule.late), (4, 2));
        assert_eq!(schedule.due_ms(), 10_000);
        assert!(taken.windows(2).all(|pair| pair[1] - pair[0] >= 500));

        schedule.finish(12_500);
        assert_eq!(schedule.skipped, 7);
        schedule.finish(12_500);
        assert_eq!(schedule.skipped, 7);
    }

    #[test]
    fn expensive_readings_are_followed_by_a_rest() {
        let times = |rest: u64, interval_ms: u64, cpu_us: u64| {
            let mut pace = Pace::new(rest);
            let mut times = Vec::new();
            for number in 0..=12_000 / interval_ms {
                // Every other sample comes a little late.
                let t_ms = number * interval_ms + number % 2 * 7;
                if pace.is_due(t_ms, interval_ms) {
                    pace.done(t_ms, interval_ms, cpu_us);
                    times.push(number * interval_ms);
                }
            }
            times
        };
        let looks = |interval_ms, cpu_us| times(REST_AFTER_LOOK, interval_ms, cpu_us);
        let every = |step: usize| (0..=12_000).step_by(step).collect::<Vec<u64>>();
        assert_eq!(looks(100, 400), every(1000));
        assert_eq!(looks(1000, 400), every(1000));
        assert_eq!(looks(5000, 400), every(5000));
        assert_eq!(looks(1000, 5_000), [0, 5000, 11_000]);
        assert_eq!(looks(100, 46_000), [0]);

        let weighings = |cpu_us| times(REST_AFTER_WEIGHING, 1000, cpu_us);
        assert_eq!(weighings(4_000), every(1000));
        assert_eq!(weighings(50_000), [0, 5000, 11_000]);
    }

    #[test]
    fn sleep_does_not_count_as_time() {
        let second = 1_000_000_000;
        let at = |awake_ns, boot_ns| Now {
            awake_ns,
            boot_ns,
            utc_ms: 0,
        };
        let start = at(5 * second, 6 * second);
        let end = at(8 * second, 16 * second);
        assert_eq!(end.ms_since(&start), 3000);
        assert_eq!(end.asleep_ms_since(&start), 7000);
        assert!(end.ms_since(&start) < 5000);
        assert!(now().asleep_ms_since(&now()) < 10);
    }

    #[test]
    fn an_exit_cause_that_cannot_come_is_not_waited_for() {
        let (_fake, target) = Fake::new("no-wait");
        let start = now();
        let exit = wait_for_exit_cause(&target, &no_signals());
        assert_eq!(exit, Exit::Missing(NoExit::Unsupported));
        assert!(now().ms_since(&start) < 1000);
    }

    pub fn options(output: PathBuf) -> Options {
        Options {
            which: Which::Process(42),
            duration_ms: None,
            interval_ms: 100,
            label: None,
            output: Some(output),
            quiet: true,
            profile: false,
            trace: false,
            account: None,
        }
    }

    pub fn start(target: &linux::Target) -> Start {
        Start {
            pid: target.pid,
            start_ticks: target.start_ticks,
            control_group: target.control_group(),
            container: None,
            system: linux::System::read().unwrap(),
        }
    }

    fn begin(
        fake: &Fake,
        target: linux::Target,
        name: &str,
    ) -> Result<Session<'static>, (u8, String)> {
        let writer = Writer::new(options(fake.path.join(name)), start(&target), None, None);
        let output = Output::Here(Box::new(writer.unwrap()));
        let signals = Box::leak(Box::new(no_signals()));
        let tree = Tree::new(target, None);
        let mut session = Session::new("42".into(), tree, signals, output, 100, None);
        match session.begin() {
            Ok(()) => Ok(session),
            Err(Ending::NotBegun(status, line)) => Err((status, line)),
            Err(_) => panic!("an unexpected ending"),
        }
    }

    fn reason(ending: &Ending) -> StopReason {
        match ending {
            Ending::Stop(stop) => stop.reason,
            _ => panic!("an unexpected ending"),
        }
    }

    fn writer(session: Session) -> Writer {
        match session.output {
            Output::Here(writer) => *writer,
            Output::There(_) => panic!("another process"),
        }
    }

    impl Now {
        pub fn later(self, ms: u64) -> Now {
            Now {
                awake_ns: self.awake_ns + ms * 1_000_000,
                boot_ns: self.boot_ns + ms * 1_000_000,
                utc_ms: self.utc_ms + ms.cast_signed(),
            }
        }
    }

    pub fn no_signals() -> Signals {
        // A lost connection would wake the loop, so both ends stay open.
        let pair = Box::leak(Box::new(UnixStream::pair().unwrap()));
        Signals {
            seen: Arc::default(),
            wake: pair.0.try_clone().unwrap(),
            interrupts: None,
        }
    }

    pub fn two_interrupts() -> Signals {
        Signals {
            interrupts: Some((UnixStream::pair().unwrap().0, Cell::new(2))),
            ..no_signals()
        }
    }

    #[test]
    fn a_lost_identity_ends_the_recording_and_saves_it() {
        let (fake, target) = Fake::new("identity");
        let mut session = begin(&fake, target, "report").unwrap();
        fake.write("42/stat", &linux::tests::STAT.replace(" 5000 ", " 6000 "));
        let stop = session.record();
        assert_eq!(reason(&stop), StopReason::IdentityLost);
        assert_eq!(session.finish(stop), OK);
        let (report, _) = crate::store::open(&fake.path.join("report")).unwrap();
        assert_eq!((report.samples.taken, report.recent.len()), (1, 1));
        assert_eq!(report.stop.unwrap().reason, StopReason::IdentityLost);
        assert_eq!(report.state, report::State::Complete);

        let (fake, target) = Fake::new("handle");
        let mut session = begin(&fake, target, "report").unwrap();
        session.tree.chosen_mut().break_handle();
        assert_eq!(reason(&session.record()), StopReason::IdentityLost);
    }

    fn left(fake: &Fake) -> Vec<String> {
        let files = std::fs::read_dir(&fake.path).unwrap();
        let names = files.map(|file| file.unwrap().file_name().into_string().unwrap());
        names
            .filter(|name| name == "report" || name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn a_process_that_requires_root_is_refused_without_a_file() {
        let (fake, target) = Fake::new("refused");
        fake.deny("io");
        let (status, line) = begin(&fake, target, "report").err().unwrap();
        assert_eq!(status, NOT_OBSERVED);
        let expected = "42 requires root. Use sudo.";
        assert_eq!(line, expected);
        assert!(left(&fake).is_empty());

        let (mut fake, target) = Fake::new("first");
        fake.exit();
        let (status, line) = begin(&fake, target, "report").err().unwrap();
        assert_eq!(status, NOT_OBSERVED);
        assert!(line.contains("exited before the first sample"));
        assert!(left(&fake).is_empty());
    }

    #[test]
    fn lost_access_ends_the_recording() {
        let (fake, target) = Fake::new("access-lost");
        let mut session = begin(&fake, target, "report").unwrap();
        let stop = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(250));
                fake.deny("io");
            });
            session.record()
        });
        assert_eq!(reason(&stop), StopReason::AccessLost);
        assert_eq!(session.finish(stop), OK);

        let (report, text) = crate::store::open(&fake.path.join("report")).unwrap();
        assert_eq!(report.state, report::State::Complete);
        assert_eq!(report.stop.unwrap().reason, StopReason::AccessLost);
        // The sample that found out counts as skipped.
        let samples = &report.samples;
        assert!(samples.taken >= 1 && samples.skipped >= 1);
        let due = report.duration_ms / 100 + 1;
        assert_eq!(samples.taken + samples.skipped, due);
        assert!(!text.contains("denied") && !text.contains("\"missing\":\""));
        assert!(report.events.is_empty());
    }

    #[test]
    fn a_failed_folder_sync_does_not_claim_the_old_version_remains() {
        let (fake, target) = Fake::new("sync");
        let mut writer = writer(begin(&fake, target, "report").unwrap());
        writer.store.break_sync();
        let (_, saved) = writer.save(None);
        let text = writer.explain(&saved.unwrap_err());
        assert!(text.contains("The new version is in place, but may not survive a power loss"));
        assert!(!text.contains("remains"));
    }
}
