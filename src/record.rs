//! The loop, and the order of starting, saving and stopping.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use jiff::tz::TimeZone;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::time::{ClockId, clock_gettime};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::linux::{self, Exit, Gone, Liveness, NoExit, OpenError};
use crate::report::{
    self, Analyzer, End, Facts, Figure, Line, Report, Settings, Stop, StopReason, Target, Utc,
};
use crate::store::{Failure, Store};
use crate::timeline::{Readings, Recorder, Sample};

pub const OK: u8 = 0;
pub const FAILED: u8 = 1;
pub const USAGE: u8 = 2;
pub const NOT_OBSERVED: u8 = 3;

const CHILDREN_MS: u64 = 30_000;
const EXIT_CAUSE_WAIT: Duration = Duration::from_secs(2);
const EXIT_CAUSE_STEP: Duration = Duration::from_millis(20);
/// A sample counts as late from here on. It is one tick of the usual CPU
/// clock, so anything shorter is hidden by the resolution of the CPU figures.
const LATE_MS: u64 = 10;

pub struct Options {
    pub pid: u32,
    pub duration_ms: Option<u64>,
    pub interval_ms: u64,
    pub label: Option<String>,
    pub output: Option<PathBuf>,
    pub quiet: bool,
}

/// Lets a test stop the tool at a known point: this waits until the test opens
/// and closes the named pipe. It does not exist in release builds.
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

// ----------------------------------------------------------------- signals

struct Signals {
    seen: Arc<AtomicUsize>,
    /// Becomes readable with the first signal, and stays so.
    wake: UnixStream,
}

impl Signals {
    fn install() -> std::io::Result<Signals> {
        use signal_hook::{flag, low_level::pipe};
        let (wake, sender) = UnixStream::pair()?;
        let seen = Arc::new(AtomicUsize::new(0));

        // Actions run in this order for every signal. The first Ctrl+C finds
        // the flag unset and sets it. The second one finds it set and exits
        // inside the signal handler, even while this thread is busy saving.
        let interrupted = Arc::new(AtomicBool::new(false));
        flag::register_conditional_shutdown(SIGINT, FAILED.into(), interrupted.clone())?;
        flag::register(SIGINT, interrupted)?;

        // Under `nohup`, SIGHUP is already ignored and must stay so.
        let hangup = (!linux::is_ignored(SIGHUP)).then_some(SIGHUP);
        for signal in [SIGINT, SIGTERM].into_iter().chain(hangup) {
            flag::register_usize(signal, seen.clone(), signal as usize)?;
            pipe::register(signal, sender.try_clone()?)?;
        }
        Ok(Signals { seen, wake })
    }

    fn stop(&self) -> Option<StopReason> {
        match self.seen.load(Ordering::SeqCst) as i32 {
            SIGINT => Some(StopReason::Interrupt),
            SIGTERM => Some(StopReason::Terminate),
            SIGHUP => Some(StopReason::Hangup),
            _ => None,
        }
    }
}

// -------------------------------------------------------------------- time

#[derive(Clone, Copy)]
struct Now {
    /// Does not advance while the computer sleeps.
    awake_ns: u64,
    /// Does.
    boot_ns: u64,
    utc_ms: i64,
}

fn now() -> Now {
    let read = |clock| {
        let time = clock_gettime(clock);
        time.tv_sec.unsigned_abs() * 1_000_000_000 + time.tv_nsec.unsigned_abs()
    };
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

/// Samples are due at whole multiples of the interval.
struct Schedule {
    interval_ms: u64,
    next: u64,
    skipped: u64,
    late: u64,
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

    /// Called once a sample is due. Returns whether to take it now. Missed
    /// ones are skipped. So is one that is late by more than half an interval:
    /// it would crowd the next one, and a rate over a very short time says
    /// little.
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

    /// Counts samples that were due before the end but never taken.
    fn finish(&mut self, end_ms: u64) {
        let due = end_ms / self.interval_ms + 1;
        self.skipped += due.saturating_sub(self.next);
        self.next = self.next.max(due);
    }
}

// ---------------------------------------------------------------- terminal

/// The live panel, which is drawn over itself.
struct Panel {
    on: bool,
    color: bool,
    /// The width of every line that is on the screen now.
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

    /// Moves from the last line of the panel to the start of the first one.
    fn back(&self, columns: usize) -> String {
        // If the window got narrower, its lines have been wrapped.
        let rows = self
            .shown
            .iter()
            .map(|width| width.div_ceil(columns).max(1));
        match rows.sum::<usize>() {
            0 | 1 => "\r".into(),
            rows => format!("\r\x1b[{}A", rows - 1),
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

    /// Draws what `lines` returns for a number of columns.
    fn draw(&mut self, lines: impl FnOnce(usize) -> Vec<Line>) {
        let Some((columns, rows)) = report::terminal_size(std::io::stderr()) else {
            return;
        };
        // Room for the "^C" that a terminal adds, which must not wrap.
        let mut lines = lines(columns.saturating_sub(3));
        if lines.len() > rows {
            lines.truncate(1);
        }
        let text: Vec<_> = lines
            .iter()
            .map(|line| line.text(self.color) + "\x1b[K")
            .collect();
        Panel::write(&(self.back(columns) + &text.join("\r\n") + "\x1b[J"));
        self.shown = lines.iter().map(Line::width).collect();
    }

    /// Prints a message above the panel, which comes back with the next draw.
    fn say(&mut self, message: &str) {
        self.clear();
        report::say(message);
    }
}

// --------------------------------------------------------------- recording

/// A recording that has begun.
struct Session {
    target: linux::Target,
    facts: Facts,
    recorder: Recorder,
    schedule: Schedule,
    store: Store,
    panel: Panel,
    start: Now,
    seq: u64,
    next_children_ms: u64,
    failed_saves: u64,
    /// When the latest complete version was made.
    last_good: Option<Utc>,
    own_start_ticks: u64,
}

pub fn run(options: Options) -> u8 {
    let fail = |status: u8, message: String| {
        report::say(&message);
        status
    };
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(error) => return fail(FAILED, format!("cannot handle signals: {error}")),
    };
    let target = match linux::Target::open(options.pid) {
        Ok(target) => target,
        Err(error) => return fail(NOT_OBSERVED, error.message(options.pid)),
    };
    let store = match &options.output {
        Some(path) => Store::at(path),
        None => Store::in_history(),
    };
    let store = match store {
        Ok(store) => store,
        Err(error) => return fail(FAILED, error),
    };
    let own = linux::System::read().and_then(|system| Ok((system, linux::own_start_ticks()?)));
    let (system, own_start_ticks) = match own {
        Ok(own) => own,
        Err(error) => return fail(FAILED, error),
    };

    hold("PROCESS_ANALYZER_HOLD_FIRST_SAMPLE");
    let begun = Session::begin(options, target, store, system, own_start_ticks, &signals);
    let mut session = match begun {
        Ok(session) => session,
        Err((status, line)) => return fail(status, line),
    };
    let stop = session.record(&signals);
    session.finish(stop)
}

impl Session {
    /// Takes the first sample and publishes the first checkpoint.
    fn begin(
        options: Options,
        target: linux::Target,
        mut store: Store,
        system: linux::System,
        own_start_ticks: u64,
        signals: &Signals,
    ) -> Result<Session, (u8, String)> {
        let pid = target.pid;
        let not_observed = |why: &str| (NOT_OBSERVED, format!("{pid} {why}."));
        let start = now();
        let readings = target.sample();
        // The recording begins when this sample is accepted, so this is the
        // last moment at which a stop request leaves no report.
        if signals.stop().is_some() {
            let line = "stopped before the recording began. There is no report.";
            return Err((FAILED, line.into()));
        }
        let readings = readings.map_err(|gone| match gone {
            Gone::Exited => not_observed("exited before the first sample was complete"),
            Gone::Unknown => not_observed("could not be confirmed as the one that was opened"),
            Gone::Protected => (NOT_OBSERVED, OpenError::Protected.message(pid)),
        })?;

        let interval_ms = options.interval_ms;
        let ticks_per_second = system.ticks_per_second;
        let started_before_ms = (start.boot_ns / 1_000_000)
            .saturating_sub(target.start_ticks * 1000 / ticks_per_second.max(1));
        store.id = Utc(start.utc_ms).id(pid);
        let mut schedule = Schedule::new(interval_ms);
        schedule.take(0);
        let mut session = Session {
            recorder: Recorder::new(target.start_ticks, interval_ms, ticks_per_second),
            facts: Facts {
                target: Target {
                    pid,
                    start_ticks: target.start_ticks,
                    boot_id: system.boot_id,
                    started_utc: Utc(start.utc_ms - started_before_ms.cast_signed()),
                    name: readings.name.clone(),
                    exe: readings.exe.clone(),
                    control_group: target.control_group(),
                },
                settings: Settings {
                    interval_ms,
                    duration_ms: options.duration_ms,
                    label: options.label,
                },
                system: report::System {
                    kernel: system.kernel,
                    logical_cpus: system.logical_cpus,
                    ticks_per_second,
                    cpu_resolution_percent: report::cpu_resolution(ticks_per_second, interval_ms),
                },
            },
            target,
            schedule,
            store,
            panel: Panel::new(options.quiet),
            start,
            seq: 0,
            next_children_ms: 0,
            failed_saves: 0,
            last_good: None,
            own_start_ticks,
        };
        let accepted = session.accept(start, readings);
        accepted.map_err(|_| not_observed("is no longer the one that was opened"))?;
        session.check_children(start);

        if let (_, Err(failure)) = session.save(None) {
            let Failure::NotSynced(_) = failure else {
                let why = session.explain(&failure);
                let remedy = "Choose another place with --output FILE.";
                return Err((
                    FAILED,
                    format!("no report could be created: {why} {remedy}"),
                ));
            };
            session.warn_about_checkpoint(&failure);
        }
        Ok(session)
    }

    /// Adds a sample. Returns whether a checkpoint is due.
    fn accept(&mut self, at: Now, readings: Readings) -> Result<bool, StopReason> {
        self.seq += 1;
        let sample = Sample {
            seq: self.seq,
            t_ms: at.ms_since(&self.start),
            utc_ms: at.utc_ms,
            asleep_ms: at.asleep_ms_since(&self.start),
            skipped: self.schedule.skipped,
            late: self.schedule.late,
            readings,
        };
        let accepted = self.recorder.sample(sample);
        accepted.map_err(|_| StopReason::IdentityLost)
    }

    /// The loop. It waits for the next sample, a signal, or the target's exit.
    fn record(&mut self, signals: &Signals) -> Stop {
        let because = |reason| Stop {
            reason,
            exit: None,
            detail: None,
        };
        let duration_ms = self.facts.settings.duration_ms.unwrap_or(u64::MAX);
        loop {
            match self.target.liveness() {
                Liveness::Alive => {}
                Liveness::Exited => return because(StopReason::TargetExited),
                Liveness::Unknown => return because(StopReason::IdentityLost),
            }
            if let Some(reason) = signals.stop() {
                return because(reason);
            }
            let at = now();
            let t_ms = at.ms_since(&self.start);
            let due_ms = self.schedule.due_ms();
            if due_ms <= t_ms && due_ms <= duration_ms {
                if self.schedule.take(t_ms)
                    && let Err(reason) = self.sample(at)
                {
                    // Taken, but not usable.
                    self.schedule.skipped += 1;
                    return because(reason);
                }
                continue;
            }
            if t_ms >= duration_ms {
                return because(StopReason::Duration);
            }

            let mut wake_ms = due_ms.min(duration_ms);
            if self.panel.on {
                self.show(t_ms);
                // The clock in the panel goes on between samples.
                wake_ms = wake_ms.min((t_ms / 1000 + 1) * 1000);
            }
            let wake_ns = wake_ms.saturating_mul(1_000_000);
            let wake_ns = self.start.awake_ns.saturating_add(wake_ns);
            let wait = Duration::from_nanos(wake_ns.saturating_sub(now().awake_ns));
            let wait = Timespec::try_from(wait).ok();
            let mut fds = [
                PollFd::new(self.target.pidfd(), PollFlags::IN),
                PollFd::new(&signals.wake, PollFlags::IN),
            ];
            match poll(&mut fds, wait.as_ref()) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(error) => {
                    return Stop {
                        detail: Some(format!("cannot wait for the next sample: {error}")),
                        ..because(StopReason::AnalyzerError)
                    };
                }
            }
        }
    }

    /// Takes one sample, and does what is due after it.
    fn sample(&mut self, at: Now) -> Result<(), StopReason> {
        let readings = self.target.sample().map_err(|gone| match gone {
            Gone::Exited => StopReason::TargetExited,
            Gone::Unknown => StopReason::IdentityLost,
            Gone::Protected => StopReason::Protected,
        })?;
        let checkpoint_is_due = self.accept(at, readings)?;
        if self.recorder.last_ms >= self.next_children_ms {
            self.check_children(at);
        }
        if checkpoint_is_due && let (_, Err(failure)) = self.save(None) {
            self.warn_about_checkpoint(&failure);
        }
        Ok(())
    }

    fn check_children(&mut self, at: Now) {
        let t_ms = at.ms_since(&self.start);
        self.next_children_ms = (t_ms / CHILDREN_MS + 1) * CHILDREN_MS;
        let found = self.target.children();
        // Once the target is gone, its children have other parents, and its
        // PID may belong to another process.
        if self.target.liveness() == Liveness::Alive {
            self.recorder.children(t_ms, at.utc_ms, found);
        }
    }

    fn show(&mut self, now_ms: u64) {
        let (recorder, facts) = (&self.recorder, &self.facts);
        self.panel
            .draw(|columns| report::panel(recorder, facts, now_ms, columns));
    }

    /// Saves the current state. Returns the same report that was saved.
    fn save(&mut self, end: Option<&End>) -> (Option<Report>, Result<(), Failure>) {
        let saved_utc_ms = now().utc_ms;
        let cpu = clock_gettime(ClockId::ProcessCPUTime);
        let analyzer = Analyzer {
            pid: std::process::id(),
            start_ticks: self.own_start_ticks,
            boot_id: self.facts.target.boot_id.clone(),
            cpu_ms: Figure(cpu.tv_sec as f64 * 1e3 + cpu.tv_nsec as f64 / 1e6),
            peak_memory_bytes: linux::own_peak_memory(),
            report_bytes_written: self.store.bytes_written,
            final_save_included: false,
        };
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

    /// Why a save failed, and what the user has now.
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
            let message = format!("a checkpoint failed, and will be tried again: {why}");
            self.panel.say(&message);
        }
    }

    /// Ends the recording, saves it, and prints the summary.
    fn finish(mut self, mut stop: Stop) -> u8 {
        // The recording ends here. Nothing below adds to it.
        let at = now();
        let at_ms = at.ms_since(&self.start);
        self.schedule
            .finish(at_ms.min(self.facts.settings.duration_ms.unwrap_or(u64::MAX)));
        self.recorder.skipped = self.schedule.skipped;
        match stop.reason {
            StopReason::TargetExited => stop.exit = Some(wait_for_exit_cause(&self.target)),
            StopReason::IdentityLost => {}
            _ => self.check_children(at),
        }
        let failed = stop.reason == StopReason::AnalyzerError;
        if let Some(detail) = &stop.detail {
            self.panel.say(detail);
        }
        let end = End {
            at_ms,
            utc_ms: at.utc_ms,
            stop,
        };

        // Before saving, because a second Ctrl+C ends the tool right there.
        self.panel.clear();
        hold("PROCESS_ANALYZER_HOLD_FINAL_SAVE");
        let (report, saved) = self.save(Some(&end));
        if let Some(report) = report {
            report::print_summary(&report, false, saved.is_ok());
        }
        report::say(&match &saved {
            Ok(()) => format!("saved {}", self.store.path().display()),
            Err(failure) => format!("the report could not be saved: {}", self.explain(failure)),
        });
        if saved.is_ok() && !failed { OK } else { FAILED }
    }
}

/// The kernel supplies the cause only after the parent has collected the
/// target. This stops early once an answer is there, or cannot come.
fn wait_for_exit_cause(target: &linux::Target) -> Exit {
    let start = now();
    loop {
        if let Some(exit) = target.exit_cause() {
            return exit;
        }
        if now().ms_since(&start) >= EXIT_CAUSE_WAIT.as_millis() as u64 {
            return Exit::Missing(NoExit::Timeout);
        }
        std::thread::sleep(EXIT_CAUSE_STEP);
    }
}

#[cfg(test)]
mod tests {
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
        // Due at 0, 1000, 2000, ... and asked at these times:
        let mut taken = Vec::new();
        for now_ms in [0, 1004, 2300, 5400, 6000, 8900, 9000] {
            assert!(schedule.due_ms() <= now_ms);
            if schedule.take(now_ms) {
                taken.push(now_ms);
            }
        }
        // 3 and 4 were missed. 7 was missed, and 8 was too close to 9.
        assert_eq!(taken, [0, 1004, 2300, 5400, 6000, 9000]);
        assert_eq!((schedule.skipped, schedule.late), (4, 2));
        assert_eq!(schedule.due_ms(), 10_000);
        // Never two in a burst.
        assert!(taken.windows(2).all(|pair| pair[1] - pair[0] >= 500));

        schedule.finish(12_500);
        assert_eq!(schedule.skipped, 7);
        schedule.finish(12_500);
        assert_eq!(schedule.skipped, 7);
    }

    #[test]
    fn sleep_does_not_count_as_time() {
        let second = 1_000_000_000;
        let at = |awake_ns, boot_ns| Now {
            awake_ns,
            boot_ns,
            utc_ms: 0,
        };
        // Ten seconds pass on the wall, of which the computer slept seven.
        let start = at(5 * second, 6 * second);
        let end = at(8 * second, 16 * second);
        assert_eq!(end.ms_since(&start), 3000);
        assert_eq!(end.asleep_ms_since(&start), 7000);
        // A recording of 5 s is not over yet, so sleep extends it.
        assert!(end.ms_since(&start) < 5000);
        // This machine has not slept in between these two.
        assert!(now().asleep_ms_since(&now()) < 10);
    }

    #[test]
    fn an_exit_cause_that_cannot_come_is_not_waited_for() {
        let (_fake, target) = Fake::new("no-wait");
        let start = now();
        let exit = wait_for_exit_cause(&target);
        assert_eq!(exit, Exit::Missing(NoExit::Unsupported));
        assert!(now().ms_since(&start) < 1000);
    }

    /// Runs the real loop on a made-up target, and saves to `name`.
    fn begin(fake: &Fake, target: linux::Target, name: &str) -> Result<Session, (u8, String)> {
        let options = Options {
            pid: 42,
            duration_ms: None,
            interval_ms: 100,
            label: None,
            output: None,
            quiet: true,
        };
        let store = Store::at(&fake.path.join(name)).unwrap();
        let system = linux::System::read().unwrap();
        Session::begin(options, target, store, system, 1, &no_signals())
    }

    /// Signals that never arrive, so that none is sent to the test itself.
    fn no_signals() -> Signals {
        // A lost connection would wake the loop, so both ends stay open.
        let pair = Box::leak(Box::new(UnixStream::pair().unwrap()));
        Signals {
            seen: Arc::default(),
            wake: pair.0.try_clone().unwrap(),
        }
    }

    #[test]
    fn a_lost_identity_ends_the_recording_and_saves_it() {
        let signals = no_signals();
        let (fake, target) = Fake::new("identity");
        let mut session = begin(&fake, target, "report").unwrap();
        // The next sample belongs to a process with another start time.
        fake.write("42/stat", &linux::tests::STAT.replace(" 5000 ", " 6000 "));
        let stop = session.record(&signals);
        assert_eq!(stop.reason, StopReason::IdentityLost);
        assert_eq!(session.finish(stop), OK);
        let (report, _) = crate::store::open(&fake.path.join("report")).unwrap();
        assert_eq!((report.samples.taken, report.recent.len()), (1, 1));
        assert_eq!(report.stop.unwrap().reason, StopReason::IdentityLost);
        assert_eq!(report.state, report::State::Complete);

        // A process handle that no longer answers ends it too.
        let (fake, target) = Fake::new("handle");
        let mut session = begin(&fake, target, "report").unwrap();
        session.target.break_handle();
        assert_eq!(session.record(&signals).reason, StopReason::IdentityLost);
    }

    /// Report and temporary files that a recording left in a made-up folder.
    fn left(fake: &Fake) -> Vec<String> {
        let files = std::fs::read_dir(&fake.path).unwrap();
        let names = files.map(|file| file.unwrap().file_name().into_string().unwrap());
        names
            .filter(|name| name == "report" || name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn a_protected_process_is_refused_without_a_file() {
        let (fake, target) = Fake::new("protected");
        fake.deny("io");
        let (status, line) = begin(&fake, target, "report").err().unwrap();
        assert_eq!(status, NOT_OBSERVED);
        let expected = "42 is protected. It needs sudo, which is not supported yet.";
        assert_eq!(line, expected);
        assert!(left(&fake).is_empty());

        // So is a target that exits during the first sample.
        let (mut fake, target) = Fake::new("first");
        fake.exit();
        let (status, line) = begin(&fake, target, "report").err().unwrap();
        assert_eq!(status, NOT_OBSERVED);
        assert!(line.contains("exited before the first sample"));
        assert!(left(&fake).is_empty());
    }

    #[test]
    fn a_target_that_becomes_protected_ends_the_recording() {
        let (fake, target) = Fake::new("becomes-protected");
        let mut session = begin(&fake, target, "report").unwrap();
        let stop = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(250));
                fake.deny("io");
            });
            session.record(&no_signals())
        });
        assert_eq!(stop.reason, StopReason::Protected);
        assert_eq!(session.finish(stop), OK);

        let (report, text) = crate::store::open(&fake.path.join("report")).unwrap();
        assert_eq!(report.state, report::State::Complete);
        assert_eq!(report.stop.unwrap().reason, StopReason::Protected);
        // The sample that found out is counted, and nothing of it is kept.
        assert_eq!(report.samples.taken, 3);
        assert_eq!(report.samples.skipped, 1);
        assert!(!text.contains("denied") && !text.contains("\"missing\":\""));
        assert!(report.events.is_empty());
    }

    #[test]
    fn a_failed_folder_sync_does_not_claim_the_old_version_remains() {
        let (fake, target) = Fake::new("sync");
        let mut session = begin(&fake, target, "report").unwrap();
        session.store.break_sync();
        let (_, saved) = session.save(None);
        let text = session.explain(&saved.unwrap_err());
        assert!(text.contains("The new version is in place, but may not survive a power loss"));
        assert!(!text.contains("remains"));
    }
}
