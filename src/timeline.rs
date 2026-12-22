//! Rates, slots, merging and recent samples.
//!
//! Everything arrives as data. This file never reads a file, a clock or global
//! state, so every rule in it can be tested with a list of samples.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

const SLOTS: usize = 600;
const RECENT: usize = 600;
const EVENTS: usize = 1000;
const PROGRAMS: usize = 32;
const CHILD_NAMES: usize = 20;
const CHECKPOINT_MS: u64 = 30_000;
/// Two clocks are compared to notice sleep. Anything shorter is reading noise.
const SHORTEST_SLEEP_MS: u64 = 10;

/// Why a reading has no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Denied,
    Unsupported,
    Failed,
    MainThreadExited,
}

pub const REASONS: [Reason; 4] = [
    Reason::Denied,
    Reason::Unsupported,
    Reason::Failed,
    Reason::MainThreadExited,
];

/// A value, or the reason why there is none. Saved as the plain value, or as
/// `{"missing": "denied"}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reading<T> {
    Value(T),
    Missing { missing: Reason },
}

impl<T> Reading<T> {
    pub fn missing(missing: Reason) -> Self {
        Reading::Missing { missing }
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Reading::Value(value) => Some(value),
            Reading::Missing { .. } => None,
        }
    }

    pub fn reason(&self) -> Option<Reason> {
        match self {
            Reading::Value(_) => None,
            Reading::Missing { missing } => Some(*missing),
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Reading<U> {
        match self {
            Reading::Value(value) => Reading::Value(f(value)),
            Reading::Missing { missing } => Reading::Missing { missing },
        }
    }
}

/// Every numeric metric. The discriminant is its index in [`Values`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metric {
    Cpu,
    ChildrenCpu,
    Rss,
    Swap,
    PeakRss,
    Threads,
    Descriptors,
    DescriptorLimit,
    ReadBytes,
    WriteBytes,
    CancelledWriteBytes,
    HostAvailable,
    HostOomKills,
}

pub const METRICS: [Metric; 13] = [
    Metric::Cpu,
    Metric::ChildrenCpu,
    Metric::Rss,
    Metric::Swap,
    Metric::PeakRss,
    Metric::Threads,
    Metric::Descriptors,
    Metric::DescriptorLimit,
    Metric::ReadBytes,
    Metric::WriteBytes,
    Metric::CancelledWriteBytes,
    Metric::HostAvailable,
    Metric::HostOomKills,
];

pub type Values = [Reading<u64>; METRICS.len()];

impl Metric {
    /// Name of the raw reading in the saved report.
    pub fn raw_name(self) -> &'static str {
        match self {
            Metric::Cpu => "cpu_ticks",
            Metric::ChildrenCpu => "collected_children_cpu_ticks",
            Metric::Rss => "rss_bytes",
            Metric::Swap => "swap_bytes",
            Metric::PeakRss => "kernel_peak_rss_bytes",
            Metric::Threads => "threads",
            Metric::Descriptors => "descriptors",
            Metric::DescriptorLimit => "descriptor_soft_limit",
            Metric::ReadBytes => "read_bytes",
            Metric::WriteBytes => "write_bytes",
            Metric::CancelledWriteBytes => "cancelled_write_bytes",
            Metric::HostAvailable => "available_bytes",
            Metric::HostOomKills => "oom_kills",
        }
    }

    /// Name of the summarized figure: a rate for counters.
    pub fn name(self) -> &'static str {
        match self {
            Metric::Cpu => "cpu_percent",
            Metric::ChildrenCpu => "collected_children_cpu_percent",
            Metric::ReadBytes => "read_bytes_per_s",
            Metric::WriteBytes => "write_bytes_per_s",
            Metric::CancelledWriteBytes => "cancelled_write_bytes_per_s",
            Metric::HostOomKills => "oom_kills_per_s",
            _ => self.raw_name(),
        }
    }

    /// Name shown to people. Metrics that share a source share a label.
    pub fn label(self) -> &'static str {
        match self {
            Metric::Cpu => "CPU",
            Metric::ChildrenCpu => "collected children's CPU",
            Metric::Rss => "memory (RSS)",
            Metric::Swap => "swap",
            Metric::PeakRss => "kernel peak RSS",
            Metric::Threads => "threads",
            Metric::Descriptors => "descriptors",
            Metric::DescriptorLimit => "soft descriptor limit",
            Metric::ReadBytes | Metric::WriteBytes | Metric::CancelledWriteBytes => "storage I/O",
            Metric::HostAvailable => "host memory",
            Metric::HostOomKills => "host out-of-memory kills",
        }
    }

    pub fn is_counter(self) -> bool {
        matches!(
            self,
            Metric::Cpu
                | Metric::ChildrenCpu
                | Metric::ReadBytes
                | Metric::WriteBytes
                | Metric::CancelledWriteBytes
                | Metric::HostOomKills
        )
    }

    pub fn is_host(self) -> bool {
        matches!(self, Metric::HostAvailable | Metric::HostOomKills)
    }

    /// Activity metrics decide the access level.
    pub fn is_activity(self) -> bool {
        matches!(
            self,
            Metric::Cpu
                | Metric::Rss
                | Metric::Swap
                | Metric::Threads
                | Metric::Descriptors
                | Metric::ReadBytes
                | Metric::WriteBytes
                | Metric::CancelledWriteBytes
        )
    }
}

/// An executable file. Device and inode identify it, because replacing the
/// file on disk changes the path that the kernel shows but not the program.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Exe {
    pub path: String,
    pub device: u64,
    pub inode: u64,
}

/// What was read from the target and the host at one moment.
#[derive(Clone, Debug)]
pub struct Readings {
    pub start_ticks: Reading<u64>,
    pub name: Reading<String>,
    pub exe: Reading<Exe>,
    pub values: Values,
}

#[derive(Clone, Debug)]
pub struct Sample {
    /// Counts from 1. A jump means that a sample was lost after it was taken.
    pub seq: u64,
    /// Time since the first sample, on a clock that stops during sleep.
    pub t_ms: u64,
    pub utc_ms: i64,
    /// Total sleep since the first sample.
    pub asleep_ms: u64,
    /// Totals so far.
    pub skipped: u64,
    pub late: u64,
    pub readings: Readings,
}

#[derive(Clone, Debug)]
pub struct RecentSample {
    pub seq: u64,
    pub t_ms: u64,
    pub utc_ms: i64,
    pub values: Values,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub value: f64,
    pub at_ms: u64,
}

/// Running figures for one metric. Two of them can be merged exactly, because
/// the mean is kept as a weighted sum: a snapshot weighs 1, and a rate weighs
/// the time it covers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stat {
    pub n: u64,
    pub first: Option<Point>,
    pub last: Option<Point>,
    pub min: Option<Point>,
    pub max: Option<Point>,
    weighted: f64,
    /// For a rate this is the covered time in milliseconds.
    pub weight: f64,
    missing: [u64; REASONS.len()],
}

impl Stat {
    fn add(&mut self, value: f64, at_ms: u64, weight: f64) {
        let point = Some(Point { value, at_ms });
        self.merge(&Stat {
            n: 1,
            first: point,
            last: point,
            min: point,
            max: point,
            weighted: value * weight,
            weight,
            missing: [0; REASONS.len()],
        });
    }

    fn miss(&mut self, reason: Reason) {
        self.missing[reason as usize] += 1;
    }

    /// Adds figures that were collected later than these.
    fn merge(&mut self, later: &Stat) {
        self.n += later.n;
        self.first = self.first.or(later.first);
        self.last = later.last.or(self.last);
        self.min = match (self.min, later.min) {
            (Some(a), Some(b)) if b.value < a.value => Some(b),
            (a, b) => a.or(b),
        };
        self.max = match (self.max, later.max) {
            (Some(a), Some(b)) if b.value > a.value => Some(b),
            (a, b) => a.or(b),
        };
        self.weighted += later.weighted;
        self.weight += later.weight;
        for (count, more) in self.missing.iter_mut().zip(later.missing) {
            *count += more;
        }
    }

    pub fn mean(&self) -> Option<f64> {
        (self.weight > 0.0).then(|| self.weighted / self.weight)
    }

    pub fn missing(&self) -> BTreeMap<Reason, u64> {
        REASONS
            .into_iter()
            .zip(self.missing)
            .filter(|(_, count)| *count > 0)
            .collect()
    }
}

/// Part of the timeline. Its start is `index * width`.
#[derive(Clone, Debug)]
pub struct Slot {
    pub index: u64,
    pub mixed_programs: bool,
    first_sample_ms: u64,
    first_sample_utc_ms: i64,
    pub stats: [Stat; METRICS.len()],
}

impl Slot {
    pub fn start_utc_ms(&self, width_ms: u64) -> i64 {
        self.first_sample_utc_ms - (self.first_sample_ms - self.index * width_ms) as i64
    }
}

/// Everything known about one metric for the whole recording.
#[derive(Clone, Debug, Default)]
pub struct Track {
    pub total: Stat,
    /// Readings that had a value. For a counter, `total.n` counts rates.
    pub readings: u64,
    /// Sum of all upward steps of a counter, also across gaps.
    change: u64,
    latest: Option<u64>,
    /// Where the next rate starts. Empty after a gap.
    rate_base: Option<(u64, u64)>,
    open_gap: Option<(Reason, u64)>,
    gaps: u64,
    gap_ms: u64,
}

impl Track {
    /// Total change of a counter. It needs two readings.
    pub fn change(&self) -> Option<u64> {
        (self.readings >= 2).then_some(self.change)
    }

    /// Number and total length of gaps, counting one that is still open.
    pub fn gaps(&self, now_ms: u64) -> (u64, u64) {
        match self.open_gap {
            Some((_, start)) => (self.gaps + 1, self.gap_ms + now_ms.saturating_sub(start)),
            None => (self.gaps, self.gap_ms),
        }
    }
}

/// The kernel's own memory peak. It is only compared with values since it last
/// fell, or since the program changed.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Peak {
    pub since_ms: u64,
    baseline: Option<u64>,
    pub latest: Option<u64>,
    /// Why the last attempt gave no value.
    pub missing: Option<Reason>,
}

impl Peak {
    /// Returns true if the peak went down.
    fn add(&mut self, value: u64, at_ms: u64) -> bool {
        let fell = self.latest.is_some_and(|latest| value < latest);
        if fell {
            *self = Peak::from(at_ms);
        }
        self.baseline.get_or_insert(value);
        self.latest = Some(value);
        fell
    }

    fn from(since_ms: u64) -> Self {
        Peak {
            since_ms,
            ..Peak::default()
        }
    }

    /// A new program starts with a new peak. The latest value stays, so that a
    /// fall at this moment is still noticed.
    fn restart(&mut self, since_ms: u64) {
        self.since_ms = since_ms;
        self.baseline = None;
    }

    pub fn rose(&self) -> Option<bool> {
        Some(self.latest? > self.baseline?)
    }
}

/// The time during which the target ran one program.
#[derive(Clone, Debug)]
pub struct Program {
    pub start_ms: u64,
    pub end_ms: u64,
    pub name: Option<String>,
    pub exe: Reading<Exe>,
    pub rss: Stat,
    pub swap: Stat,
    pub peak: Peak,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameOrigin {
    SameExecutable,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    Gap {
        metric: String,
        reason: Reason,
        start_ms: u64,
        end_ms: u64,
    },
    ProgramChange {
        at_ms: u64,
        from: String,
        to: String,
    },
    NameChange {
        at_ms: u64,
        from: String,
        to: String,
        origin: NameOrigin,
    },
    Sleep {
        at_ms: u64,
        length_ms: u64,
    },
    CounterReset {
        at_ms: u64,
        metric: String,
    },
    PeakReset {
        at_ms: u64,
    },
}

impl Event {
    fn kind(&self) -> &'static str {
        match self {
            Event::Gap { .. } => "gap",
            Event::ProgramChange { .. } => "program_change",
            Event::NameChange { .. } => "name_change",
            Event::Sleep { .. } => "sleep",
            Event::CounterReset { .. } => "counter_reset",
            Event::PeakReset { .. } => "peak_reset",
        }
    }
}

/// The latest events, and how many older ones of each kind were discarded.
#[derive(Clone, Debug, Default)]
pub struct EventLog {
    pub kept: VecDeque<Event>,
    pub discarded: BTreeMap<String, u64>,
}

impl EventLog {
    fn push(&mut self, event: Event) {
        if self.kept.len() == EVENTS
            && let Some(oldest) = self.kept.pop_front()
        {
            *self.discarded.entry(oldest.kind().into()).or_default() += 1;
        }
        self.kept.push_back(event);
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Child {
    pub pid: u32,
    pub name: String,
}

/// Direct children that were running at each check.
#[derive(Clone, Debug, Default)]
pub struct Children {
    pub count: Stat,
    pub last_check: Option<(u64, i64)>,
    pub names: Vec<Child>,
}

/// The sample belongs to a different process and was not used.
#[derive(Debug, PartialEq)]
pub struct IdentityLost;

pub struct Recorder {
    start_ticks: u64,
    ticks_per_second: u64,
    slot_limit: usize,
    pub width_ms: u64,
    pub slots: Vec<Slot>,
    pub recent: VecDeque<RecentSample>,
    pub tracks: [Track; METRICS.len()],
    pub peak: Peak,
    events: EventLog,
    pub programs: VecDeque<Program>,
    pub programs_discarded: u64,
    pub children: Children,
    /// Last known name and executable, and how often each could be read.
    pub name: Option<String>,
    pub exe: Option<Exe>,
    pub name_stat: Stat,
    pub exe_stat: Stat,
    pub taken: u64,
    pub dropped: u64,
    pub skipped: u64,
    pub late: u64,
    pub asleep_ms: u64,
    pub start_utc_ms: i64,
    pub last_ms: u64,
    pub last_utc_ms: i64,
    checkpoints: u64,
}

impl Recorder {
    pub fn new(start_ticks: u64, interval_ms: u64, ticks_per_second: u64) -> Self {
        Recorder {
            start_ticks,
            ticks_per_second,
            slot_limit: SLOTS,
            width_ms: interval_ms,
            slots: Vec::new(),
            recent: VecDeque::new(),
            tracks: Default::default(),
            peak: Peak::default(),
            events: EventLog::default(),
            programs: VecDeque::new(),
            programs_discarded: 0,
            children: Children::default(),
            name: None,
            exe: None,
            name_stat: Stat::default(),
            exe_stat: Stat::default(),
            taken: 0,
            dropped: 0,
            skipped: 0,
            late: 0,
            asleep_ms: 0,
            start_utc_ms: 0,
            last_ms: 0,
            last_utc_ms: 0,
            checkpoints: 0,
        }
    }

    pub fn track(&self, metric: Metric) -> &Track {
        &self.tracks[metric as usize]
    }

    /// Adds a sample. Returns whether a checkpoint is due.
    pub fn sample(&mut self, sample: Sample) -> Result<bool, IdentityLost> {
        let Sample { t_ms, utc_ms, .. } = sample;
        let readings = sample.readings;
        if readings
            .start_ticks
            .value()
            .is_some_and(|ticks| *ticks != self.start_ticks)
        {
            return Err(IdentityLost);
        }

        if self.taken == 0 {
            self.start_utc_ms = utc_ms;
        }
        self.taken += 1;
        self.dropped = sample.seq.saturating_sub(self.taken);
        self.skipped = sample.skipped;
        self.late = sample.late;
        self.last_ms = t_ms;
        self.last_utc_ms = utc_ms;

        let slept = sample.asleep_ms.saturating_sub(self.asleep_ms);
        if slept >= SHORTEST_SLEEP_MS {
            self.asleep_ms = sample.asleep_ms;
            self.events.push(Event::Sleep {
                at_ms: t_ms,
                length_ms: slept,
            });
        }

        let changed = self.follow_program(t_ms, readings.name, readings.exe);
        let slot = self.slot_for(t_ms, utc_ms);
        self.slots[slot].mixed_programs |= changed;
        for metric in METRICS {
            let reading = &readings.values[metric as usize];
            self.add_reading(metric, reading, t_ms, slot);
            self.add_memory(metric, reading, t_ms);
        }

        if self.recent.len() == RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(RecentSample {
            seq: sample.seq,
            t_ms,
            utc_ms,
            values: readings.values,
        });

        let due = t_ms / CHECKPOINT_MS + 1 > self.checkpoints;
        self.checkpoints = t_ms / CHECKPOINT_MS + 1;
        Ok(due)
    }

    pub fn children(&mut self, t_ms: u64, utc_ms: i64, found: Reading<Vec<Child>>) {
        self.children.last_check = Some((t_ms, utc_ms));
        match found {
            Reading::Value(mut found) => {
                self.children.count.add(found.len() as f64, t_ms, 1.0);
                found.truncate(CHILD_NAMES);
                self.children.names = found;
            }
            Reading::Missing { missing } => {
                self.children.count.miss(missing);
                self.children.names.clear();
            }
        }
    }

    /// All events up to `now_ms`, including gaps that are still open.
    pub fn events(&self, now_ms: u64) -> EventLog {
        let mut log = self.events.clone();
        for metric in METRICS {
            if let Some((reason, start_ms)) = self.track(metric).open_gap {
                log.push(gap(metric, reason, start_ms, now_ms));
            }
        }
        log
    }

    /// Notes a changed program or name. Returns true if the program changed.
    fn follow_program(&mut self, t_ms: u64, name: Reading<String>, exe: Reading<Exe>) -> bool {
        match &name {
            Reading::Value(_) => self.name_stat.add(0.0, t_ms, 1.0),
            Reading::Missing { missing } => self.name_stat.miss(*missing),
        }
        match &exe {
            Reading::Value(_) => self.exe_stat.add(0.0, t_ms, 1.0),
            Reading::Missing { missing } => self.exe_stat.miss(*missing),
        }

        let changed = match (&self.exe, exe.value()) {
            (Some(old), Some(new)) => (old.device, old.inode) != (new.device, new.inode),
            _ => false,
        };
        if changed {
            let shown = |name: Option<&String>, exe: Option<&Exe>| match (name, exe) {
                (Some(name), Some(exe)) => format!("{name} ({})", exe.path),
                (Some(name), None) => name.clone(),
                (None, Some(exe)) => exe.path.clone(),
                (None, None) => String::new(),
            };
            self.events.push(Event::ProgramChange {
                at_ms: t_ms,
                from: shown(self.name.as_ref(), self.exe.as_ref()),
                to: shown(name.value().or(self.name.as_ref()), exe.value()),
            });
            self.peak.restart(t_ms);
        } else if let (Some(old), Some(new)) = (&self.name, name.value())
            && old != new
        {
            let same = self.exe.is_some() && exe.value().is_some();
            self.events.push(Event::NameChange {
                at_ms: t_ms,
                from: old.clone(),
                to: new.clone(),
                origin: if same {
                    NameOrigin::SameExecutable
                } else {
                    NameOrigin::Unknown
                },
            });
        }

        if changed || self.programs.is_empty() {
            if self.programs.len() == PROGRAMS {
                self.programs.pop_front();
                self.programs_discarded += 1;
            }
            self.programs.push_back(Program {
                start_ms: t_ms,
                end_ms: t_ms,
                name: None,
                exe: exe.clone(),
                rss: Stat::default(),
                swap: Stat::default(),
                peak: Peak::from(t_ms),
            });
        }
        if let Some(name) = name.value() {
            self.name = Some(name.clone());
        }
        if let Some(exe) = exe.value() {
            self.exe = Some(exe.clone());
        }
        if let Some(program) = self.programs.back_mut() {
            program.end_ms = t_ms;
            program.name.clone_from(&self.name);
            if exe.value().is_some() {
                program.exe = exe;
            }
        }
        changed
    }

    /// Finds or creates the slot for a time, merging slots until it fits.
    fn slot_for(&mut self, t_ms: u64, utc_ms: i64) -> usize {
        while t_ms / self.width_ms >= self.slot_limit as u64 {
            self.width_ms *= 2;
            let mut merged: Vec<Slot> = Vec::with_capacity(self.slots.len());
            for mut slot in self.slots.drain(..) {
                slot.index /= 2;
                match merged.last_mut() {
                    Some(earlier) if earlier.index == slot.index => {
                        earlier.mixed_programs |= slot.mixed_programs;
                        for (stat, later) in earlier.stats.iter_mut().zip(&slot.stats) {
                            stat.merge(later);
                        }
                    }
                    _ => merged.push(slot),
                }
            }
            self.slots = merged;
        }
        let index = t_ms / self.width_ms;
        if self.slots.last().is_none_or(|slot| slot.index != index) {
            self.slots.push(Slot {
                index,
                mixed_programs: false,
                first_sample_ms: t_ms,
                first_sample_utc_ms: utc_ms,
                stats: Default::default(),
            });
        }
        self.slots.len() - 1
    }

    fn add_reading(&mut self, metric: Metric, reading: &Reading<u64>, t_ms: u64, slot: usize) {
        let track = &mut self.tracks[metric as usize];
        let stat = &mut self.slots[slot].stats[metric as usize];

        // Every missing reading belongs to exactly one recorded gap.
        if let Some((reason, start_ms)) = track.open_gap
            && reading.reason() != Some(reason)
        {
            track.open_gap = None;
            track.gaps += 1;
            track.gap_ms += t_ms - start_ms;
            self.events.push(gap(metric, reason, start_ms, t_ms));
        }

        let value = match reading {
            Reading::Missing { missing } => {
                stat.miss(*missing);
                track.total.miss(*missing);
                track.open_gap.get_or_insert((*missing, t_ms));
                track.rate_base = None;
                return;
            }
            Reading::Value(value) => *value,
        };
        track.readings += 1;

        if metric.is_counter() {
            match track.latest {
                Some(latest) if value < latest => {
                    self.events.push(Event::CounterReset {
                        at_ms: t_ms,
                        metric: metric.raw_name().into(),
                    });
                    track.rate_base = None;
                }
                Some(latest) => track.change += value - latest,
                None => {}
            }
            if let Some((base_ms, base)) = track.rate_base
                && t_ms > base_ms
            {
                let covered = (t_ms - base_ms) as f64;
                let units = match metric {
                    Metric::Cpu | Metric::ChildrenCpu => 100.0 / self.ticks_per_second as f64,
                    _ => 1.0,
                };
                let rate = (value - base) as f64 * units * 1000.0 / covered;
                stat.add(rate, t_ms, covered);
                track.total.add(rate, t_ms, covered);
            }
            track.rate_base = Some((t_ms, value));
        } else {
            stat.add(value as f64, t_ms, 1.0);
            track.total.add(value as f64, t_ms, 1.0);
        }
        track.latest = Some(value);
    }

    /// Memory is also kept for each program, because a new program starts with
    /// new memory.
    fn add_memory(&mut self, metric: Metric, reading: &Reading<u64>, t_ms: u64) {
        let Some(program) = self.programs.back_mut() else {
            return;
        };
        let stat = match metric {
            Metric::Rss => &mut program.rss,
            Metric::Swap => &mut program.swap,
            Metric::PeakRss => {
                match reading {
                    Reading::Value(value) => {
                        program.peak.add(*value, t_ms);
                        if self.peak.add(*value, t_ms) {
                            self.events.push(Event::PeakReset { at_ms: t_ms });
                        }
                    }
                    Reading::Missing { missing } => {
                        program.peak.missing = Some(*missing);
                        self.peak.missing = Some(*missing);
                    }
                }
                return;
            }
            _ => return,
        };
        match reading {
            Reading::Value(value) => stat.add(*value as f64, t_ms, 1.0),
            Reading::Missing { missing } => stat.miss(*missing),
        }
    }
}

fn gap(metric: Metric, reason: Reason, start_ms: u64, end_ms: u64) -> Event {
    Event::Gap {
        metric: metric.raw_name().into(),
        reason,
        start_ms,
        end_ms,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use Reading::Value;

    pub const DENIED: Reading<u64> = Reading::Missing {
        missing: Reason::Denied,
    };
    const MIB: u64 = 1024 * 1024;

    pub fn exe(inode: u64) -> Reading<Exe> {
        Value(Exe {
            path: format!("/bin/{inode}"),
            device: 1,
            inode,
        })
    }

    /// A sample in which every metric reads 0, taken `t_ms` after the first.
    pub fn sample(seq: u64, t_ms: u64) -> Sample {
        Sample {
            seq,
            t_ms,
            utc_ms: 1_800_000_000_000 + t_ms as i64,
            asleep_ms: 0,
            skipped: 0,
            late: 0,
            readings: Readings {
                start_ticks: Value(7),
                name: Value("target".into()),
                exe: exe(1),
                values: [const { Value(0) }; METRICS.len()],
            },
        }
    }

    pub fn recorder() -> Recorder {
        Recorder::new(7, 1000, 100)
    }

    /// Records one metric at the given times.
    fn record(metric: Metric, readings: &[(u64, Reading<u64>)]) -> Recorder {
        let mut recorder = recorder();
        add(&mut recorder, metric, readings);
        recorder
    }

    fn add(recorder: &mut Recorder, metric: Metric, readings: &[(u64, Reading<u64>)]) {
        for (t_ms, reading) in readings {
            let mut sample = sample(recorder.taken + 1, *t_ms);
            sample.readings.values[metric as usize] = reading.clone();
            recorder.sample(sample).unwrap();
        }
    }

    fn values(stat: &Stat) -> (u64, f64, u64, f64, u64, f64, u64, u64) {
        let (min, max) = (stat.min.unwrap(), stat.max.unwrap());
        let (first, last) = (stat.first.unwrap(), stat.last.unwrap());
        (
            stat.n,
            min.value,
            min.at_ms,
            max.value,
            max.at_ms,
            stat.mean().unwrap(),
            first.at_ms,
            last.at_ms,
        )
    }

    fn events(recorder: &Recorder) -> Vec<Event> {
        recorder.events(recorder.last_ms).kept.into()
    }

    #[test]
    fn f1_rate_uses_the_measured_time() {
        let r = record(Metric::Cpu, &[(0, Value(1000)), (2000, Value(1150))]);
        assert_eq!(r.track(Metric::Cpu).total.mean(), Some(75.0));
        assert_eq!(r.track(Metric::Cpu).change(), Some(150));
        // The first sample has no rate, and the second one owns it.
        assert_eq!(r.slots[0].stats[Metric::Cpu as usize].n, 0);
        let slot = &r.slots[1];
        assert_eq!((slot.index, slot.stats[0].weight), (2, 2000.0));
    }

    #[test]
    fn f2_several_busy_cpus() {
        let r = record(Metric::Cpu, &[(0, Value(0)), (2000, Value(400))]);
        assert_eq!(r.track(Metric::Cpu).total.last.unwrap().value, 200.0);
    }

    #[test]
    fn tick_rate_is_not_assumed() {
        let mut r = Recorder::new(7, 1000, 250);
        add(
            &mut r,
            Metric::Cpu,
            &[(0, Value(0)), (1000, Value(1)), (2000, Value(251))],
        );
        let total = &r.track(Metric::Cpu).total;
        assert_eq!(total.min.unwrap().value, 0.4);
        assert_eq!(total.max.unwrap().value, 100.0);
    }

    #[test]
    fn f3_neighbours_merge_when_slots_run_out() {
        let mut r = recorder();
        r.slot_limit = 4;
        let rss = [100, 120, 110, 130, 90].map(|mib| Value(mib * MIB));
        let readings: Vec<_> = (0..).map(|i| i * 1000).zip(rss).collect();
        add(&mut r, Metric::Rss, &readings[..4]);
        assert_eq!((r.width_ms, r.slots.len()), (1000, 4));

        add(&mut r, Metric::Rss, &readings[4..]);
        assert_eq!(r.width_ms, 2000);
        let mib = MIB as f64;
        let slots: Vec<_> = r
            .slots
            .iter()
            .map(|slot| (slot.index, values(&slot.stats[Metric::Rss as usize])))
            .collect();
        assert_eq!(
            slots,
            [
                (
                    0,
                    (2, 100.0 * mib, 0, 120.0 * mib, 1000, 110.0 * mib, 0, 1000)
                ),
                (
                    1,
                    (
                        2,
                        110.0 * mib,
                        2000,
                        130.0 * mib,
                        3000,
                        120.0 * mib,
                        2000,
                        3000
                    )
                ),
                (
                    2,
                    (
                        1,
                        90.0 * mib,
                        4000,
                        90.0 * mib,
                        4000,
                        90.0 * mib,
                        4000,
                        4000
                    )
                ),
            ]
        );
        assert_eq!(r.slots[1].start_utc_ms(r.width_ms), 1_800_000_002_000);
    }

    #[test]
    fn f4_a_denied_reading_is_not_zero() {
        let mut r = recorder();
        r.width_ms = 10_000;
        add(
            &mut r,
            Metric::Rss,
            &[(0, Value(100)), (1000, DENIED), (2000, Value(120))],
        );
        for stat in [
            &r.track(Metric::Rss).total,
            &r.slots[0].stats[Metric::Rss as usize],
        ] {
            assert_eq!(values(stat), (2, 100.0, 0, 120.0, 2000, 110.0, 0, 2000));
            assert_eq!(stat.missing(), BTreeMap::from([(Reason::Denied, 1)]));
        }
        assert_eq!(r.recent[1].values[Metric::Rss as usize], DENIED);
    }

    #[test]
    fn f5_another_process_adds_nothing() {
        let mut r = record(Metric::Rss, &[(0, Value(1)), (1000, Value(1))]);
        let mut other = sample(3, 2000);
        other.readings.start_ticks = Value(8);
        other.readings.values[Metric::Rss as usize] = Value(999);
        assert_eq!(r.sample(other), Err(IdentityLost));
        assert_eq!((r.taken, r.recent.len(), r.last_ms), (2, 2, 1000));
        assert_eq!(r.track(Metric::Rss).total.max.unwrap().value, 1.0);
    }

    #[test]
    fn f7_eight_hours_stay_bounded() {
        let mut r = recorder();
        for i in 0..28_800 {
            r.sample(sample(i + 1, i * 1000)).unwrap();
        }
        assert_eq!((r.slots.len(), r.width_ms), (450, 64_000));
        assert_eq!(r.recent.len(), 600);
        assert_eq!(r.recent[0].t_ms, 28_200_000);
        assert!(
            r.slots
                .iter()
                .all(|slot| slot.stats[Metric::Rss as usize].n == 64)
        );
    }

    #[test]
    fn f8_no_rate_across_a_gap() {
        let r = record(
            Metric::Cpu,
            &[(0, Value(1000)), (1000, DENIED), (2000, Value(1150))],
        );
        let track = r.track(Metric::Cpu);
        assert_eq!(track.total.n, 0);
        assert_eq!(track.change(), Some(150));
        assert_eq!(track.gaps(2000), (1, 1000));
        assert_eq!(
            events(&r),
            [Event::Gap {
                metric: "cpu_ticks".into(),
                reason: Reason::Denied,
                start_ms: 1000,
                end_ms: 2000
            }]
        );
    }

    #[test]
    fn f9_rates_merge_by_covered_time() {
        let mut r = recorder();
        r.slot_limit = 4;
        // 1 s at 100% in slot 2, then 3 s at 0% that end in slot 3.
        r.width_ms = 2000;
        add(
            &mut r,
            Metric::Cpu,
            &[(3000, Value(0)), (4000, Value(100)), (7000, Value(100))],
        );
        let cpu = |r: &Recorder, slot: usize| r.slots[slot].stats[Metric::Cpu as usize];
        assert_eq!(cpu(&r, 1).mean(), Some(100.0));
        // A rate that crosses a border counts only in the later slot.
        assert_eq!((cpu(&r, 2).mean(), cpu(&r, 2).weight), (Some(0.0), 3000.0));

        add(&mut r, Metric::Cpu, &[(8000, Value(100))]);
        let merged = cpu(&r, 1);
        assert_eq!((merged.mean(), merged.weight), (Some(25.0), 4000.0));
        assert_eq!(
            values(&merged),
            (2, 0.0, 7000, 100.0, 4000, 25.0, 4000, 7000)
        );
    }

    #[test]
    fn f10a_old_gaps_are_counted_when_discarded() {
        let readings: Vec<_> = (0..2003)
            .map(|i| (i * 1000, if i % 2 == 1 { DENIED } else { Value(1) }))
            .collect();
        let r = record(Metric::Rss, &readings);
        let log = r.events(r.last_ms);
        assert_eq!(log.kept.len(), 1000);
        assert_eq!(log.discarded, BTreeMap::from([("gap".into(), 1)]));
        assert_eq!(r.track(Metric::Rss).gaps(r.last_ms), (1001, 1_001_000));
    }

    #[test]
    fn f10b_old_programs_are_counted_when_discarded() {
        let mut r = recorder();
        for i in 0..33 {
            let mut sample = sample(i + 1, i * 1000);
            sample.readings.exe = exe(i);
            r.sample(sample).unwrap();
        }
        assert_eq!((r.programs.len(), r.programs_discarded), (32, 1));
    }

    #[test]
    fn f10c_only_twenty_children_are_named() {
        let mut r = recorder();
        let children = (0..25).map(|pid| Child {
            pid,
            name: "worker".into(),
        });
        r.children(0, 0, Value(children.collect()));
        assert_eq!(r.children.names.len(), 20);
        assert_eq!(r.children.count.last.unwrap().value, 25.0);
    }

    #[test]
    fn a_reset_counter_gives_no_rate_for_one_step() {
        let r = record(
            Metric::ReadBytes,
            &[
                (0, Value(500)),
                (1000, Value(600)),
                (2000, Value(10)),
                (3000, Value(40)),
            ],
        );
        let track = r.track(Metric::ReadBytes);
        assert_eq!((track.total.n, track.change()), (2, Some(130)));
        assert_eq!(track.total.last.unwrap().value, 30.0);
        assert_eq!(
            events(&r),
            [Event::CounterReset {
                at_ms: 2000,
                metric: "read_bytes".into()
            }]
        );
    }

    #[test]
    fn rates_continue_across_everything_but_failures() {
        // Skipped: a sample is missing, but the totals still include that time.
        let mut skipped = sample(2, 2000);
        skipped.skipped = 1;
        // Dropped: the sample was taken, but never arrived here.
        let dropped = sample(3, 2000);
        let mut program = sample(2, 2000);
        program.readings.exe = exe(2);
        let mut sleep = sample(2, 2000);
        sleep.asleep_ms = 3_600_000;

        for mut second in [skipped, dropped, program, sleep] {
            let mut r = record(Metric::Cpu, &[(0, Value(1000))]);
            second.readings.values[Metric::Cpu as usize] = Value(1150);
            r.sample(second.clone()).unwrap();
            assert_eq!(r.track(Metric::Cpu).total.mean(), Some(75.0));
            assert_eq!(r.skipped, second.skipped);
            assert_eq!(r.dropped, second.seq - 2);
        }
    }

    #[test]
    fn sleep_is_one_event() {
        let mut r = recorder();
        for (seq, asleep_ms) in [(1, 0), (2, 5000), (3, 5001)] {
            let mut sample = sample(seq, seq * 1000);
            sample.asleep_ms = asleep_ms;
            r.sample(sample).unwrap();
        }
        assert_eq!(
            events(&r),
            [Event::Sleep {
                at_ms: 2000,
                length_ms: 5000
            }]
        );
        assert_eq!(r.asleep_ms, 5000);
    }

    #[test]
    fn programs_and_names_are_told_apart() {
        let denied = || Reading::missing(Reason::Denied);
        let steps = [
            ("sh", exe(1)),
            ("sh", exe(2)),       // another program with the same name
            ("worker", exe(2)),   // the same program, renamed
            ("helper", denied()), // cannot tell
        ];
        let mut r = recorder();
        for (seq, (name, exe)) in (1..).zip(steps) {
            let mut sample = sample(seq, seq * 1000);
            sample.readings.name = Value(name.into());
            sample.readings.exe = exe;
            r.sample(sample).unwrap();
        }
        let kinds: Vec<_> = events(&r)
            .iter()
            .map(|event| match event {
                Event::ProgramChange { at_ms, .. } => (*at_ms, None),
                Event::NameChange { at_ms, origin, .. } => (*at_ms, Some(*origin)),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (2000, None),
                (3000, Some(NameOrigin::SameExecutable)),
                (4000, Some(NameOrigin::Unknown))
            ]
        );
    }

    #[test]
    fn replacing_the_file_on_disk_is_not_a_program_change() {
        let mut r = record(Metric::Rss, &[(0, Value(1))]);
        let mut second = sample(2, 1000);
        second.readings.exe = exe(1).map(|exe| Exe {
            path: exe.path + " (deleted)",
            ..exe
        });
        r.sample(second).unwrap();
        assert!(events(&r).is_empty());
    }

    #[test]
    fn a_program_change_splits_the_memory_figures() {
        let mut r = recorder();
        for (seq, inode, rss) in [(1, 1, 300), (2, 1, 312), (3, 2, 2), (4, 2, 4)] {
            let mut sample = sample(seq, (seq - 1) * 1000);
            sample.readings.exe = exe(inode);
            sample.readings.values[Metric::Rss as usize] = Value(rss);
            sample.readings.values[Metric::PeakRss as usize] = Value(rss);
            r.sample(sample).unwrap();
        }
        // The kernel starts a new peak for a new program, and that is a fall.
        assert_eq!(events(&r)[1..], [Event::PeakReset { at_ms: 2000 }]);
        assert_eq!((r.peak.since_ms, r.peak.rose()), (2000, Some(true)));
        let figures: Vec<_> = r
            .programs
            .iter()
            .map(|p| {
                (
                    p.start_ms,
                    p.end_ms,
                    p.rss.min.unwrap().value,
                    p.rss.max.unwrap().value,
                )
            })
            .collect();
        assert_eq!(figures, [(0, 1000, 300.0, 312.0), (2000, 3000, 2.0, 4.0)]);
        let flags: Vec<_> = r.slots.iter().map(|slot| slot.mixed_programs).collect();
        assert_eq!(flags, [false, false, true, false]);
    }

    #[test]
    fn a_spike_between_samples_shows_only_in_the_peak() {
        let mut r = recorder();
        for (seq, peak) in [(1, 12), (2, 411)] {
            let mut sample = sample(seq, seq * 1000);
            sample.readings.values[Metric::Rss as usize] = Value(12);
            sample.readings.values[Metric::PeakRss as usize] = Value(peak);
            r.sample(sample).unwrap();
        }
        assert_eq!(r.track(Metric::Rss).total.max.unwrap().value, 12.0);
        assert_eq!((r.peak.latest, r.peak.rose()), (Some(411), Some(true)));
        assert!(events(&r).is_empty());
    }

    #[test]
    fn a_falling_peak_is_one_event_and_never_compared() {
        let r = record(
            Metric::PeakRss,
            &[
                (0, Value(100)),
                (1000, Value(211)),
                (2000, Value(12)),
                (3000, Value(12)),
            ],
        );
        assert_eq!(events(&r), [Event::PeakReset { at_ms: 2000 }]);
        assert_eq!((r.peak.since_ms, r.peak.rose()), (2000, Some(false)));
    }

    #[test]
    fn a_changed_reason_starts_another_gap() {
        let failed = Reading::missing(Reason::Failed);
        let r = record(Metric::Rss, &[(0, DENIED), (1000, failed)]);
        // The second gap is still open, and lasts until the time asked for.
        let log = r.events(5000);
        assert_eq!(
            log.kept,
            [
                gap(Metric::Rss, Reason::Denied, 0, 1000),
                gap(Metric::Rss, Reason::Failed, 1000, 5000)
            ]
        );
        assert_eq!(r.track(Metric::Rss).gaps(5000), (2, 5000));
    }

    #[test]
    fn checkpoints_are_due_every_30_seconds() {
        let due = |times: &[u64]| -> Vec<bool> {
            let mut r = recorder();
            (1..)
                .zip(times)
                .map(|(seq, t_ms)| r.sample(sample(seq, *t_ms)).unwrap())
                .collect()
        };
        assert_eq!(
            due(&[0, 1000, 29_999, 30_001, 59_000, 60_000]),
            [true, false, false, true, false, true]
        );
        // With a longer interval, every sample is followed by a checkpoint.
        assert_eq!(due(&[0, 45_000, 90_000]), [true, true, true]);
    }

    #[test]
    fn a_million_changing_samples_stay_bounded() {
        let mut r = recorder();
        for i in 0..1_000_000 {
            let mut sample = sample(i + 1, i * 1000);
            sample.readings.exe = exe(i % 2);
            sample.readings.values[Metric::Cpu as usize] = Value(1000 - i % 7);
            sample.readings.values[Metric::PeakRss as usize] = Value(1000 - i % 5);
            if i % 2 == 1 {
                sample.readings.values[Metric::Swap as usize] = DENIED;
            }
            r.sample(sample).unwrap();
        }
        let log = r.events(r.last_ms);
        assert!(r.slots.len() <= SLOTS && r.slots.capacity() <= 2 * SLOTS);
        assert_eq!((r.recent.len(), log.kept.len()), (RECENT, EVENTS));
        assert_eq!(
            (r.programs.len(), r.programs_discarded),
            (PROGRAMS, 999_968)
        );

        // Every event is either kept or counted as discarded, by kind.
        let mut all = log.discarded.clone();
        for event in &log.kept {
            *all.entry(event.kind().into()).or_default() += 1;
        }
        assert_eq!(all["program_change"], 999_999);
        assert_eq!(all["gap"], 500_000);
        assert_eq!(r.track(Metric::Swap).gaps(r.last_ms).0, 500_000);
        assert!(all["counter_reset"] > 0 && all["peak_reset"] > 0);
    }
}
