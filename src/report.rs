//! The saved format and the printed summary.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::linux::{Exit, NoExit};
use crate::timeline::{
    Child, Event, Exe, METRICS, Metric, NameOrigin, Peak, Point, Reading, Reason, Recorder, Slot,
    Stat, Values,
};

pub const SCHEMA_VERSION: u64 = 1;

// ---------------------------------------------------------------- the format

/// UTC in milliseconds, saved as `2026-12-21T19:45:02.000Z`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Utc(pub i64);

impl Serialize for Utc {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let time = Timestamp::from_millisecond(self.0).map_err(serde::ser::Error::custom)?;
        serializer.collect_str(&format_args!("{time:.3}"))
    }
}

impl<'de> Deserialize<'de> for Utc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let time: Timestamp = String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)?;
        Ok(Utc(time.as_millisecond()))
    }
}

impl Utc {
    /// The part of a recording ID that comes from its start time.
    pub fn id(self, pid: u32) -> String {
        let time = Timestamp::from_millisecond(self.0).unwrap_or_default();
        format!("{}-{pid}", time.strftime("%Y%m%dT%H%M%SZ"))
    }

    pub fn local(self, tz: &TimeZone, format: &str) -> String {
        let time = Timestamp::from_millisecond(self.0).unwrap_or_default();
        let zoned = time.to_zoned_datetime(tz.clone());
        zoned.strftime(format).to_string()
    }
}

/// A figure. Whole numbers are saved without a fraction, and others are
/// rounded to three decimals, which is finer than any clock tick.
#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(transparent)]
pub struct Figure(pub f64);

impl Serialize for Figure {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let rounded = (self.0 * 1000.0).round() / 1000.0;
        // Every whole number below 2^53 is exact in both types.
        if rounded.fract() == 0.0 && (0.0..9_007_199_254_740_992.0).contains(&rounded) {
            serializer.serialize_u64(rounded as u64)
        } else {
            serializer.serialize_f64(rounded)
        }
    }
}

type Name = Cow<'static, str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Recording,
    Complete,
    Incomplete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Duration,
    Interrupt,
    Terminate,
    Hangup,
    TargetExited,
    IdentityLost,
    AnalyzerError,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stop {
    pub reason: StopReason,
    /// Null unless the target exited.
    pub exit: Option<Exit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The process that writes the report, and what it used so far.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Analyzer {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: String,
    pub cpu_ms: Figure,
    pub peak_memory_bytes: Reading<u64>,
    pub report_bytes_written: u64,
    /// Always false: a file cannot contain the cost of writing itself.
    pub final_save_included: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: String,
    pub started_utc: Utc,
    pub name: Reading<String>,
    pub exe: Reading<Exe>,
    pub control_group: Reading<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    pub interval_ms: u64,
    pub duration_ms: Option<u64>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct System {
    pub kernel: String,
    pub logical_cpus: u64,
    pub ticks_per_second: u64,
    /// Smallest step of `cpu_percent` at this interval. Not an accuracy.
    pub cpu_resolution_percent: Figure,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Samples {
    pub taken: u64,
    pub skipped: u64,
    pub dropped: u64,
    pub late: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Full,
    Partial,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Available,
    PartlyAvailable,
    Unavailable,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricCoverage {
    pub state: Access,
    pub missing: BTreeMap<Reason, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Coverage {
    pub level: Level,
    pub metrics: BTreeMap<Name, MetricCoverage>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Resolution {
    pub slot_ms: u64,
    pub interval_ms: u64,
    pub recent_from_ms: u64,
    pub recent_to_ms: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct At {
    pub value: Figure,
    pub at_ms: u64,
}

impl From<Point> for At {
    fn from(point: Point) -> Self {
        At {
            value: Figure(point.value),
            at_ms: point.at_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Gaps {
    pub count: u64,
    pub total_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Total {
    pub n: u64,
    pub first: Option<At>,
    pub last: Option<At>,
    pub min: Option<At>,
    pub max: Option<At>,
    pub mean: Option<Figure>,
    /// Only for rates: the time that they cover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_ms: Option<u64>,
    /// Only for counters: the total change, in the unit of the counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<u64>,
    pub missing: BTreeMap<Reason, u64>,
    #[serde(default)]
    pub gaps: Gaps,
}

/// The kernel's own peak. `rose` only compares values since `since_ms`, the
/// last time that it went down or that the program changed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelPeak {
    pub latest_bytes: Reading<u64>,
    pub rose: Option<bool>,
    pub since_ms: u64,
}

impl From<Peak> for KernelPeak {
    fn from(peak: Peak) -> Self {
        KernelPeak {
            latest_bytes: match peak.latest {
                Some(latest) => Reading::Value(latest),
                None => Reading::missing(peak.missing.unwrap_or(Reason::Failed)),
            },
            rose: peak.rose(),
            since_ms: peak.since_ms,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Program {
    pub start_ms: u64,
    pub end_ms: u64,
    pub name: Option<String>,
    pub exe: Reading<Exe>,
    pub rss_bytes: Total,
    pub swap_bytes: Total,
    pub kernel_peak: KernelPeak,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Children {
    pub last_check_ms: Option<u64>,
    pub last_check_utc: Option<Utc>,
    pub running: Total,
    /// At most 20, from the latest check.
    pub names: Vec<Child>,
    pub collected_cpu: Total,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Host {
    pub totals: BTreeMap<Name, Total>,
    pub timeline: Vec<TimelineSlot>,
    pub recent: Vec<Recent>,
}

/// The fields of [`Report::slot_fields`], in that order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlotFigures(
    pub u64,
    pub Option<Figure>,
    pub Option<u64>,
    pub Option<Figure>,
    pub Option<u64>,
    pub Option<Figure>,
    pub Option<u64>,
    pub Option<u64>,
    pub Option<u64>,
    pub BTreeMap<Reason, u64>,
);

const SLOT_FIELDS: [&str; 10] = [
    "n",
    "min",
    "min_ms",
    "max",
    "max_ms",
    "mean",
    "covered_ms",
    "first_ms",
    "last_ms",
    "missing",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineSlot {
    pub start_utc: Utc,
    pub start_ms: u64,
    pub end_ms: u64,
    pub mixed_programs: bool,
    #[serde(flatten)]
    pub figures: BTreeMap<Name, SlotFigures>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recent {
    pub seq: u64,
    pub utc: Utc,
    pub t_ms: u64,
    #[serde(flatten)]
    pub readings: BTreeMap<Name, Reading<u64>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u64,
    pub app_version: String,
    pub id: String,
    pub state: State,
    /// Null while recording.
    pub stop: Option<Stop>,
    pub analyzer: Analyzer,
    pub target: Target,
    pub settings: Settings,
    pub system: System,
    pub started_utc: Utc,
    /// Null while recording.
    pub ended_utc: Option<Utc>,
    pub saved_utc: Utc,
    /// Recorded time without sleep.
    pub duration_ms: u64,
    pub asleep_ms: u64,
    pub failed_saves: u64,
    pub samples: Samples,
    pub coverage: Coverage,
    pub resolution: Resolution,
    pub totals: BTreeMap<Name, Total>,
    pub kernel_peak: KernelPeak,
    /// The latest 32 programs that the target ran.
    pub programs: Vec<Program>,
    pub children: Children,
    pub host: Host,
    pub slot_fields: Vec<Name>,
    pub timeline: Vec<TimelineSlot>,
    pub recent: Vec<Recent>,
    pub events: Vec<Event>,
    /// Older events and programs that were not kept, by kind.
    pub discarded: BTreeMap<String, u64>,
}

/// Everything in a report that does not come from the recorder.
pub struct Facts {
    pub target: Target,
    pub settings: Settings,
    pub system: System,
}

/// How a recording ended.
pub struct End {
    pub at_ms: u64,
    pub utc_ms: i64,
    pub stop: Stop,
}

/// The smallest step of a CPU percentage: one tick in one interval.
pub fn cpu_resolution(ticks_per_second: u64, interval_ms: u64) -> Figure {
    Figure(100_000.0 / (ticks_per_second.max(1) * interval_ms.max(1)) as f64)
}

fn total(stat: &Stat, metric: Option<Metric>, recorder: &Recorder, now_ms: u64) -> Total {
    let counter = metric.filter(|metric| metric.is_counter());
    let gaps = metric.map(|metric| recorder.track(metric).gaps(now_ms));
    let (count, total_ms) = gaps.unwrap_or_default();
    Total {
        n: stat.n,
        first: stat.first.map(At::from),
        last: stat.last.map(At::from),
        min: stat.min.map(At::from),
        max: stat.max.map(At::from),
        mean: stat.mean().map(Figure),
        covered_ms: counter.map(|_| stat.weight as u64),
        change: counter.and_then(|metric| recorder.track(metric).change()),
        missing: stat.missing(),
        gaps: Gaps { count, total_ms },
    }
}

fn coverage_of(readings: u64, missing: BTreeMap<Reason, u64>) -> MetricCoverage {
    MetricCoverage {
        state: match (readings, missing.is_empty()) {
            (0, _) => Access::Unavailable,
            (_, true) => Access::Available,
            (_, false) => Access::PartlyAvailable,
        },
        missing,
    }
}

impl Report {
    pub fn build(
        id: &str,
        recorder: &Recorder,
        facts: &Facts,
        analyzer: Analyzer,
        failed_saves: u64,
        saved_utc_ms: i64,
        end: Option<&End>,
    ) -> Report {
        let now_ms = end.map_or(recorder.last_ms, |end| end.at_ms);
        let whole = |metric: Metric| {
            let stat = &recorder.track(metric).total;
            total(stat, Some(metric), recorder, now_ms)
        };
        let part = |stat: &Stat| total(stat, None, recorder, now_ms);
        let named = |host: bool| {
            let wanted =
                move |metric: &Metric| metric.is_host() == host && *metric != Metric::ChildrenCpu;
            let totals = METRICS.into_iter().filter(wanted);
            totals.map(|metric| (metric.name().into(), whole(metric)))
        };
        let slots = |host| {
            let slot = move |slot| timeline_slot(slot, recorder.width_ms, host);
            recorder.slots.iter().map(slot).collect()
        };
        let recent = |host| {
            let recent = recorder.recent.iter();
            let one = move |sample: &crate::timeline::RecentSample| Recent {
                seq: sample.seq,
                utc: Utc(sample.utc_ms),
                t_ms: sample.t_ms,
                readings: raw_readings(&sample.values, host),
            };
            recent.map(one).collect()
        };

        let events = recorder.events(now_ms);
        let mut discarded = events.discarded;
        if recorder.programs_discarded > 0 {
            discarded.insert("program_period".into(), recorder.programs_discarded);
        }

        let mut target = facts.target.clone();
        if let Some(name) = &recorder.name {
            target.name = Reading::Value(name.clone());
        }
        if let Some(exe) = &recorder.exe {
            target.exe = Reading::Value(exe.clone());
        }

        let children = &recorder.children;
        let last_check = children.last_check;
        Report {
            schema_version: SCHEMA_VERSION,
            app_version: env!("CARGO_PKG_VERSION").into(),
            id: id.into(),
            state: match end {
                Some(_) => State::Complete,
                None => State::Recording,
            },
            stop: end.map(|end| end.stop.clone()),
            analyzer,
            coverage: coverage(recorder, &target),
            target,
            settings: facts.settings.clone(),
            system: facts.system.clone(),
            started_utc: Utc(recorder.start_utc_ms),
            ended_utc: end.map(|end| Utc(end.utc_ms)),
            saved_utc: Utc(saved_utc_ms),
            duration_ms: now_ms,
            asleep_ms: recorder.asleep_ms,
            failed_saves,
            samples: Samples {
                taken: recorder.taken,
                skipped: recorder.skipped,
                dropped: recorder.dropped,
                late: recorder.late,
            },
            resolution: Resolution {
                slot_ms: recorder.width_ms,
                interval_ms: facts.settings.interval_ms,
                recent_from_ms: recorder.recent.front().map_or(0, |sample| sample.t_ms),
                recent_to_ms: recorder.recent.back().map_or(0, |sample| sample.t_ms),
            },
            totals: named(false).collect(),
            kernel_peak: recorder.peak.into(),
            programs: recorder
                .programs
                .iter()
                .map(|program| Program {
                    start_ms: program.start_ms,
                    end_ms: program.end_ms,
                    name: program.name.clone(),
                    exe: program.exe.clone(),
                    rss_bytes: part(&program.rss),
                    swap_bytes: part(&program.swap),
                    kernel_peak: program.peak.into(),
                })
                .collect(),
            children: Children {
                last_check_ms: last_check.map(|(at_ms, _)| at_ms),
                last_check_utc: last_check.map(|(_, utc_ms)| Utc(utc_ms)),
                running: part(&children.count),
                names: children.names.clone(),
                collected_cpu: whole(Metric::ChildrenCpu),
            },
            host: Host {
                totals: named(true).collect(),
                timeline: slots(true),
                recent: recent(true),
            },
            slot_fields: SLOT_FIELDS.map(Name::from).into(),
            timeline: slots(false),
            recent: recent(false),
            events: events.kept.into(),
            discarded,
        }
    }

    pub fn to_json(&self) -> String {
        // Serializing plain data into memory has no reason to fail, but a
        // report must never be replaced by something else if it does.
        let json = serde_json::to_string(self).expect("a report is always valid JSON");
        escape_json(&json) + "\n"
    }

    pub fn parse(bytes: &[u8]) -> Result<Report, String> {
        #[derive(Deserialize)]
        struct Version {
            schema_version: u64,
        }
        let version: Version =
            serde_json::from_slice(bytes).map_err(|error| format!("not a report: {error}"))?;
        if version.schema_version > SCHEMA_VERSION {
            return Err(format!(
                "this report uses format version {}, but this process-analyzer only reads version {SCHEMA_VERSION}. Use a newer release.",
                version.schema_version
            ));
        }
        serde_json::from_slice(bytes).map_err(|error| format!("not a valid report: {error}"))
    }
}

fn raw_readings(values: &Values, host: bool) -> BTreeMap<Name, Reading<u64>> {
    METRICS
        .into_iter()
        .filter(|metric| metric.is_host() == host)
        .map(|metric| (metric.raw_name().into(), values[metric as usize].clone()))
        .collect()
}

fn timeline_slot(slot: &Slot, width_ms: u64, host: bool) -> TimelineSlot {
    let figures = |metric: Metric| {
        let stat = &slot.stats[metric as usize];
        let value = |point: Option<Point>| point.map(|point| Figure(point.value));
        let time = |point: Option<Point>| point.map(|point| point.at_ms);
        SlotFigures(
            stat.n,
            value(stat.min),
            time(stat.min),
            value(stat.max),
            time(stat.max),
            stat.mean().map(Figure),
            metric.is_counter().then_some(stat.weight as u64),
            time(stat.first),
            time(stat.last),
            stat.missing(),
        )
    };
    TimelineSlot {
        start_utc: Utc(slot.start_utc_ms(width_ms)),
        start_ms: slot.index * width_ms,
        end_ms: (slot.index + 1) * width_ms,
        mixed_programs: slot.mixed_programs,
        figures: METRICS
            .into_iter()
            .filter(|metric| metric.is_host() == host)
            .map(|metric| (metric.name().into(), figures(metric)))
            .collect(),
    }
}

fn coverage(recorder: &Recorder, target: &Target) -> Coverage {
    let mut metrics: BTreeMap<Name, MetricCoverage> = BTreeMap::new();
    let mut level = Level::Full;
    for metric in METRICS {
        let track = recorder.track(metric);
        let missing = track.total.missing();
        if metric.is_activity() && missing.keys().any(|reason| *reason != Reason::Unsupported) {
            level = Level::Partial;
        }
        metrics.insert(
            metric.raw_name().into(),
            coverage_of(track.readings, missing),
        );
    }
    let mut add = |name: &'static str, stat: &Stat| {
        metrics.insert(name.into(), coverage_of(stat.n, stat.missing()));
    };
    add("name", &recorder.name_stat);
    add("exe", &recorder.exe_stat);
    add("children", &recorder.children.count);
    let missing = target.control_group.reason().map(|reason| (reason, 1));
    let readings = u64::from(missing.is_none());
    metrics.insert(
        "control_group".into(),
        coverage_of(readings, missing.into_iter().collect()),
    );
    Coverage { level, metrics }
}

// ------------------------------------------------------------ safe printing

/// Characters that could change what a reader sees: control characters, line
/// separators, and characters that change the direction of text.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Makes one line of text harmless to print.
pub fn escape(line: &str) -> String {
    let mut safe = String::with_capacity(line.len());
    for c in line.chars() {
        if is_deceptive(c) {
            safe.extend(c.escape_default());
        } else {
            safe.push(c);
        }
    }
    safe
}

/// Does the same for valid JSON without changing the data. JSON strings cannot
/// contain raw control characters below U+0020, so any that appear here are
/// only space between values.
pub fn escape_json(json: &str) -> String {
    let mut safe = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '\n' => safe.push(c),
            '\r' | '\t' => safe.push(' '),
            c if is_deceptive(c) => safe.push_str(&format!("\\u{:04x}", c as u32)),
            c => safe.push(c),
        }
    }
    safe
}

/// Prints to standard output. A closed terminal or pipe is not an error here,
/// because the report has already been saved.
pub fn print_out(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

pub fn print_lines(lines: &[String]) {
    let lines: String = lines.iter().map(|line| escape(line) + "\n").collect();
    print_out(&lines);
}

pub fn print_error(line: &str) {
    let _ = writeln!(std::io::stderr(), "{}", escape(line));
}

// -------------------------------------------------------------- the summary

/// What a summary needs besides the report.
pub struct View {
    pub tz: TimeZone,
    pub home: Option<String>,
    /// Whether the process that writes the report is running.
    pub running: bool,
    pub saved: bool,
}

pub fn explain(reason: Reason) -> &'static str {
    match reason {
        Reason::Denied => "permission denied",
        Reason::Unsupported => "not supported by this kernel",
        Reason::Failed => "could not be read",
        Reason::MainThreadExited => "the main thread has ended",
    }
}

fn explain_all(missing: &BTreeMap<Reason, u64>) -> String {
    let reasons: Vec<_> = missing.keys().map(|reason| explain(*reason)).collect();
    match reasons.is_empty() {
        true => "not read".into(),
        false => reasons.join(", "),
    }
}

/// Shortens the home folder at the start of a path.
pub fn shorten(path: &str, home: Option<&str>) -> String {
    let inside = home
        .filter(|home| home.len() > 1)
        .and_then(|home| path.strip_prefix(home.trim_end_matches('/')))
        .filter(|rest| rest.is_empty() || rest.starts_with('/'));
    match inside {
        Some(rest) => format!("~{rest}"),
        None => path.into(),
    }
}

pub fn bytes(value: f64) -> String {
    let mut value = value;
    let mut unit = "B";
    for larger in ["KiB", "MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = larger;
    }
    match value {
        0.0 => "0".into(),
        _ if unit == "B" || value >= 9.95 => format!("{value:.0} {unit}"),
        _ => format!("{value:.1} {unit}"),
    }
}

pub fn percent(value: f64) -> String {
    match value {
        0.0 => "0%".into(),
        _ if value < 0.995 => format!("{value:.2}%"),
        _ if value < 9.95 && value.fract() != 0.0 => format!("{value:.1}%"),
        _ => format!("{value:.0}%"),
    }
}

/// A count with thousands separators.
pub fn count(value: f64) -> String {
    let digits = format!("{value:.0}");
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

pub fn offset(ms: u64) -> String {
    let s = ms / 1000;
    format!("+{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

pub fn length(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        _ if ms < 60_000 && !ms.is_multiple_of(1000) => format!("{:.1} s", ms as f64 / 1000.0),
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        _ => format!("{} h {} min {} s", s / 3600, s / 60 % 60, s % 60),
    }
}

/// A width of time in seconds only, so that different widths compare easily.
fn seconds(ms: u64) -> String {
    format!("{} s", ms as f64 / 1000.0)
}

fn plural(count: u64, one: &str, many: &str) -> String {
    match count {
        0 => format!("no {many}"),
        1 => format!("1 {one}"),
        _ => format!("{count} {many}"),
    }
}

/// First, last and highest value of a snapshot metric.
fn change_over_time(total: &Total, highest: &str, show: fn(f64) -> String) -> String {
    let (Some(first), Some(last), Some(min), Some(max)) =
        (total.first, total.last, total.min, total.max)
    else {
        return format!("unavailable: {}", explain_all(&total.missing));
    };
    let mut text = match min.value.0 == max.value.0 {
        true => show(last.value.0),
        false => format!(
            "{} -> {}   {highest} {} at {}",
            show(first.value.0),
            show(last.value.0),
            show(max.value.0),
            offset(max.at_ms)
        ),
    };
    text.push_str(&gap_note(total));
    text
}

fn gap_note(total: &Total) -> String {
    match total.gaps.count {
        0 => String::new(),
        n => format!(
            "   ({}, {}: {})",
            plural(n, "gap", "gaps"),
            length(total.gaps.total_ms),
            explain_all(&total.missing)
        ),
    }
}

/// Why a counter has no rate.
fn no_rate(total: &Total, samples: u64) -> String {
    let failed = total
        .missing
        .values()
        .fold(0u64, |sum, n| sum.saturating_add(*n));
    if failed >= samples {
        format!("unavailable: {}", explain_all(&total.missing))
    } else if samples < 2 {
        format!("not enough samples ({samples} taken; at least 2 needed)")
    } else {
        format!("not enough neighbouring readings{}", gap_note(total))
    }
}

/// `from_ms` is when the described period began, and `when` names it.
fn peak_text(peak: &KernelPeak, from_ms: u64, when: &str) -> String {
    let latest = match &peak.latest_bytes {
        Reading::Value(latest) => bytes(*latest as f64),
        Reading::Missing { missing } => {
            return format!("kernel peak unavailable: {}", explain(*missing));
        }
    };
    let rose = match peak.rose {
        Some(true) => "rose",
        _ => "did not rise",
    };
    match peak.since_ms <= from_ms {
        true => format!("kernel peak {latest}, {rose} {when}"),
        // Values from before that moment are not comparable.
        false => format!(
            "kernel peak {latest}, {rose} since it started again at {}",
            offset(peak.since_ms)
        ),
    }
}

impl Report {
    fn total(&self, metric: Metric) -> Total {
        let totals = match metric.is_host() {
            true => &self.host.totals,
            false => &self.totals,
        };
        totals.get(metric.name()).cloned().unwrap_or(Total {
            n: 0,
            first: None,
            last: None,
            min: None,
            max: None,
            mean: None,
            covered_ms: None,
            change: None,
            missing: BTreeMap::new(),
            gaps: Gaps::default(),
        })
    }

    /// A report that still says `recording` was interrupted if its writer is
    /// gone. No program can write that about itself.
    pub fn state_text(&self, running: bool) -> &'static str {
        match self.state {
            State::Recording if running => "recording",
            State::Recording => "interrupted",
            State::Complete => "complete",
            State::Incomplete => "incomplete",
        }
    }

    pub fn target_name(&self) -> &str {
        self.target.name.value().map_or("unknown name", |name| name)
    }

    pub fn started(&self, tz: &TimeZone) -> String {
        self.started_utc.local(tz, "%Y-%m-%d %H:%M:%S")
    }

    pub fn summary(&self, view: &View) -> Vec<String> {
        let mut lines = Vec::new();
        if !view.saved {
            lines.push("NOT SAVED: the final save failed. See the error message.".into());
        }
        let title = self.settings.label.as_deref();
        let title = title.unwrap_or_else(|| self.target_name());
        lines.push(format!("{title:<38} recording {}", self.id));
        lines.push(String::new());

        let mut row = |label: &str, text: String| lines.push(format!("{label:<14}{text}"));
        let started = self
            .target
            .started_utc
            .local(&view.tz, "%-d %b %Y %H:%M:%S");
        row(
            "Process",
            format!(
                "{} (PID {}), started {started}",
                self.target_name(),
                self.target.pid
            ),
        );
        row(
            "Executable",
            match &self.target.exe {
                Reading::Value(exe) => shorten(&exe.path, view.home.as_deref()),
                Reading::Missing { missing } => format!("unavailable: {}", explain(*missing)),
            },
        );
        row(
            "Control group",
            match &self.target.control_group {
                Reading::Value(path) if path.len() > 1 => path.trim_start_matches('/').into(),
                Reading::Value(path) => path.clone(),
                Reading::Missing { missing } => format!("unavailable: {}", explain(*missing)),
            },
        );
        row("Recorded", self.recorded_text(view));
        row("Ended", self.ended_text(view));
        row("Access", self.access_text());
        row("", String::new());

        let cpu = self.total(Metric::Cpu);
        row(
            "CPU",
            match (cpu.mean, cpu.max, cpu.last) {
                (Some(mean), Some(max), Some(last)) => format!(
                    "mean {}   max {} at {}   last {}{}",
                    percent(mean.0),
                    percent(max.value.0),
                    offset(max.at_ms),
                    percent(last.value.0),
                    gap_note(&cpu)
                ),
                _ => no_rate(&cpu, self.samples.taken),
            },
        );
        if self.programs.len() > 1 {
            let changes = self.programs.len() as u64 - 1;
            let changes = plural(changes, "program change", "program changes");
            row(
                "Memory (RSS)",
                format!("shown separately for each program ({changes})"),
            );
            for program in &self.programs {
                let from = offset(program.start_ms);
                let name = program.name.as_deref().unwrap_or("unknown name");
                let rss = change_over_time(&program.rss_bytes, "highest sample", bytes);
                let swap = change_over_time(&program.swap_bytes, "max", bytes);
                let peak = peak_text(&program.kernel_peak, program.start_ms, "in this time");
                row("", format!("{name}, {from} to {}", offset(program.end_ms)));
                row("", format!("  RSS {rss}"));
                row("", format!("  swap {swap}"));
                row("", format!("  {peak}"));
            }
        } else {
            let rss = change_over_time(&self.total(Metric::Rss), "highest sample", bytes);
            row("Memory (RSS)", rss);
            row("", peak_text(&self.kernel_peak, 0, "during the recording"));
            row(
                "Swap",
                change_over_time(&self.total(Metric::Swap), "max", bytes),
            );
        }
        row(
            "Threads",
            change_over_time(&self.total(Metric::Threads), "max", count),
        );
        let limit = self.total(Metric::DescriptorLimit);
        let limit = match limit.last {
            Some(last) => format!("(soft limit {})", count(last.value.0)),
            None => format!("(soft limit unavailable: {})", explain_all(&limit.missing)),
        };
        let descriptors = change_over_time(&self.total(Metric::Descriptors), "max", count);
        row("Descriptors", format!("{descriptors}   {limit}"));
        self.storage_text(&mut row);
        self.children_text(&mut row);
        row("", String::new());

        let available = self.total(Metric::HostAvailable);
        let available = match available.min {
            Some(min) => format!(
                "lowest available memory {} at {}",
                bytes(min.value.0),
                offset(min.at_ms)
            ),
            None => format!(
                "available memory unavailable: {}",
                explain_all(&available.missing)
            ),
        };
        let kills = self.total(Metric::HostOomKills);
        let kills = match kills.change {
            Some(kills) => format!(
                "{} out-of-memory kills on the whole system",
                count(kills as f64)
            ),
            None => format!(
                "out-of-memory kills: {}",
                no_rate(&kills, self.samples.taken)
            ),
        };
        row("Host", format!("{available}; {kills}"));

        let resolution = &self.resolution;
        let interval = seconds(resolution.interval_ms);
        let covered = resolution
            .recent_to_ms
            .saturating_sub(resolution.recent_from_ms);
        row(
            "Detail",
            format!(
                "whole recording in {} slots; last {} at {interval}, covering {}",
                seconds(resolution.slot_ms),
                plural(self.recent.len() as u64, "sample", "samples"),
                length(covered)
            ),
        );
        let samples = &self.samples;
        row(
            "",
            format!(
                "{} skipped, {} late; {}",
                plural(samples.skipped, "sample", "samples"),
                samples.late,
                plural(self.interruptions(), "gap", "gaps")
            ),
        );
        self.events_text(&mut row);
        row(
            "Resolution",
            format!(
                "CPU steps of {}% (100% = one logical CPU); RSS is approximate",
                self.system.cpu_resolution_percent.0
            ),
        );
        let analyzer = &self.analyzer;
        let share = match self.duration_ms {
            0 => format!("{:.0} ms of CPU", analyzer.cpu_ms.0),
            ms => format!("{} CPU", percent(analyzer.cpu_ms.0 * 100.0 / ms as f64)),
        };
        let memory = match &analyzer.peak_memory_bytes {
            Reading::Value(peak) => format!("{} peak memory", bytes(*peak as f64)),
            Reading::Missing { missing } => {
                format!("peak memory unavailable: {}", explain(*missing))
            }
        };
        let written = bytes(analyzer.report_bytes_written as f64);
        row(
            "Analyzer",
            format!("{share}, {memory}, {written} written; the final save is not included"),
        );
        if self.failed_saves > 0 {
            row("", plural(self.failed_saves, "save failed", "saves failed"));
        }
        while lines.last().is_some_and(|line| line.trim().is_empty()) {
            lines.pop();
        }
        lines
            .iter()
            .map(|line| line.trim_end().to_string())
            .collect()
    }

    fn recorded_text(&self, view: &View) -> String {
        let end = self.ended_utc.unwrap_or(self.saved_utc);
        let day = |utc: Utc| utc.local(&view.tz, "%-d %b");
        let format = match day(end) == day(self.started_utc) {
            true => "%H:%M:%S",
            false => "%-d %b %H:%M:%S",
        };
        let asleep = match self.asleep_ms {
            0 => String::new(),
            ms => format!("; {} asleep not counted", length(ms)),
        };
        format!(
            "{} to {} ({}{asleep})",
            self.started_utc.local(&view.tz, "%-d %b %H:%M:%S"),
            end.local(&view.tz, format),
            length(self.duration_ms)
        )
    }

    fn ended_text(&self, view: &View) -> String {
        let saved = self.saved_utc.local(&view.tz, "%-d %b %H:%M:%S");
        let Some(stop) = &self.stop else {
            return match view.running {
                true => format!("still recording; last checkpoint {saved}"),
                false => format!(
                    "INTERRUPTED: this report is incomplete. Nothing after its last checkpoint, {saved}, was saved."
                ),
            };
        };
        match stop.reason {
            StopReason::Duration => "the requested duration was reached".into(),
            StopReason::Interrupt => "stopped with Ctrl+C (SIGINT)".into(),
            StopReason::Terminate => "stopped by a termination signal (SIGTERM)".into(),
            StopReason::Hangup => "stopped because the terminal was closed (SIGHUP)".into(),
            StopReason::IdentityLost => {
                "the original process could no longer be confirmed under this PID".into()
            }
            StopReason::AnalyzerError => format!(
                "process-analyzer failed: {}",
                stop.detail.as_deref().unwrap_or("no details")
            ),
            StopReason::TargetExited => match stop.exit {
                Some(Exit::Code(code)) => {
                    format!("target exited with code {code}, reported by the kernel")
                }
                Some(Exit::Signal(signal)) => {
                    let name = signal_hook::low_level::signal_name(signal.into());
                    let name = name.map(|name| format!(" ({name})")).unwrap_or_default();
                    format!("target was killed by signal {signal}{name}, reported by the kernel")
                }
                Some(Exit::Missing(why)) => format!(
                    "target exited; exit code or signal unavailable: {}",
                    match why {
                        NoExit::Unsupported => "not supported by this kernel",
                        NoExit::Timeout => "the kernel did not supply it within 2 s",
                        NoExit::Denied => "permission denied",
                        NoExit::Failed => "could not be read",
                    }
                ),
                None => "target exited".into(),
            },
        }
    }

    fn access_text(&self) -> String {
        let mut lost: Vec<String> = Vec::new();
        let mut unsupported: Vec<String> = Vec::new();
        for metric in METRICS.into_iter().filter(|metric| metric.is_activity()) {
            let Some(found) = self.coverage.metrics.get(metric.raw_name()) else {
                continue;
            };
            for reason in found.missing.keys() {
                let part = match found.state {
                    Access::PartlyAvailable => " for part of the recording",
                    _ => "",
                };
                let (list, text) = match reason {
                    Reason::Unsupported => (&mut unsupported, metric.label().to_string()),
                    _ => {
                        let text = format!("{} ({}{part})", metric.label(), explain(*reason));
                        (&mut lost, text)
                    }
                };
                // Metrics from one source share a label.
                if !list.contains(&text) {
                    list.push(text);
                }
            }
        }
        let mut text = match self.coverage.level {
            Level::Full => "full".to_string(),
            Level::Partial => format!("partial; unavailable: {}", lost.join(", ")),
        };
        if !unsupported.is_empty() {
            text += &format!("; not supported by this kernel: {}", unsupported.join(", "));
        }
        text
    }

    fn storage_text(&self, row: &mut impl FnMut(&str, String)) {
        let read = self.total(Metric::ReadBytes);
        let written = self.total(Metric::WriteBytes);
        let cancelled = self.total(Metric::CancelledWriteBytes);
        let (Some(read_change), Some(written_change)) = (read.change, written.change) else {
            return row("Storage I/O", no_rate(&read, self.samples.taken));
        };
        let part = |word: &str, change: u64, total: &Total| {
            let max = total
                .max
                .filter(|max| max.value.0 > 0.0)
                .map(|max| format!(" (max {}/s at {})", bytes(max.value.0), offset(max.at_ms)));
            format!("{word} {}{}", bytes(change as f64), max.unwrap_or_default())
        };
        let mut text = format!(
            "{}, {}{}",
            part("read", read_change, &read),
            part("written", written_change, &written),
            gap_note(&read)
        );
        if let Some(cancelled) = cancelled.change.filter(|change| *change > 0) {
            text += &format!(", {} of writes cancelled", bytes(cancelled as f64));
        }
        row("Storage I/O", text);
        row(
            "",
            "includes collected children, but not running ones".into(),
        );
    }

    fn children_text(&self, row: &mut impl FnMut(&str, String)) {
        let children = &self.children;
        let checked = match (children.last_check_ms, children.running.last) {
            (Some(at), Some(last)) if at == last.at_ms => {
                let most = children
                    .running
                    .max
                    .filter(|max| max.value.0 > last.value.0);
                let most = most
                    .map(|max| format!(", most {} at {}", count(max.value.0), offset(max.at_ms)));
                format!(
                    "{} at the last check at {}{} (checked every 30 s)",
                    count(last.value.0),
                    offset(at),
                    most.unwrap_or_default()
                )
            }
            _ => format!("unavailable: {}", explain_all(&children.running.missing)),
        };
        row("Children", checked);
        if !children.names.is_empty() {
            let shown = children.names.iter().take(5);
            let shown: Vec<_> = shown.map(|c| format!("{} ({})", c.name, c.pid)).collect();
            let more = match children.names.len() {
                0..=5 => "",
                _ => ", and more in the saved report",
            };
            row("", format!("{}{more}", shown.join(", ")));
        }
        let ticks_per_second = self.system.ticks_per_second.max(1) as f64;
        row(
            "",
            match children.collected_cpu.change {
                Some(ticks) => format!(
                    "collected children used {:.1} s of CPU",
                    ticks as f64 / ticks_per_second
                ),
                None => format!(
                    "CPU of collected children: {}",
                    no_rate(&children.collected_cpu, self.samples.taken)
                ),
            },
        );
    }

    fn interruptions(&self) -> u64 {
        interruptions(METRICS.into_iter().map(|metric| {
            let found = self.coverage.metrics.get(metric.raw_name());
            let was_read = found.is_some_and(|found| found.state != Access::Unavailable);
            let gaps = match metric {
                Metric::ChildrenCpu => self.children.collected_cpu.gaps.count,
                _ => self.total(metric).gaps.count,
            };
            (metric, was_read, gaps)
        }))
    }

    /// The latest few events that no other row shows.
    fn events_text(&self, row: &mut impl FnMut(&str, String)) {
        const SHOWN: usize = 5;
        let texts: Vec<String> = self.events.iter().filter_map(event_text).collect();
        let older = texts.len().saturating_sub(SHOWN);
        let mut label = "Events";
        if older > 0 {
            row(label, format!("{older} earlier in the saved report, then:"));
            label = "";
        }
        for text in texts.into_iter().skip(older) {
            row(label, text);
            label = "";
        }
    }
}

/// Counts gaps in metrics that could be read at some time. One that never could
/// is listed as unavailable instead. Metrics with one source fail together, so
/// they count once.
pub fn interruptions(metrics: impl Iterator<Item = (Metric, bool, u64)>) -> u64 {
    let mut seen = BTreeSet::new();
    metrics
        .filter(|(metric, was_read, _)| *was_read && seen.insert(metric.label()))
        .fold(0, |sum, (_, _, gaps)| sum.saturating_add(gaps))
}

fn event_text(event: &Event) -> Option<String> {
    let (at_ms, text) = match event {
        // Every row with a gap says so itself.
        Event::Gap { .. } => return None,
        Event::ProgramChange { at_ms, from, to } => {
            (at_ms, format!("the program changed from {from} to {to}"))
        }
        Event::NameChange {
            at_ms,
            from,
            to,
            origin,
        } => {
            let note = match origin {
                NameOrigin::SameExecutable => "the same executable",
                NameOrigin::Unknown => "the executable is unreadable, so the program may differ",
            };
            (
                at_ms,
                format!("the name changed from {from} to {to} ({note})"),
            )
        }
        Event::Sleep { at_ms, length_ms } => (
            at_ms,
            format!("the computer had slept for {}", length(*length_ms)),
        ),
        Event::CounterReset { at_ms, metric } => (at_ms, format!("the counter {metric} went down")),
        Event::PeakReset { at_ms } => (at_ms, "the kernel's memory peak went down".into()),
    };
    Some(format!("{} {text}", offset(*at_ms)))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::timeline::tests::{DENIED, exe, recorder, sample};

    pub fn facts() -> Facts {
        Facts {
            target: Target {
                pid: 42,
                start_ticks: 7,
                boot_id: "boot".into(),
                started_utc: Utc(1_799_999_000_000),
                name: Reading::Value("target".into()),
                exe: Reading::missing(Reason::Denied),
                control_group: Reading::Value("/system.slice/demo.service".into()),
            },
            settings: Settings {
                interval_ms: 1000,
                duration_ms: None,
                label: None,
            },
            system: System {
                kernel: "7.0.0".into(),
                logical_cpus: 4,
                ticks_per_second: 100,
                cpu_resolution_percent: cpu_resolution(100, 1000),
            },
        }
    }

    pub fn analyzer() -> Analyzer {
        Analyzer {
            pid: 1,
            start_ticks: 2,
            boot_id: "boot".into(),
            cpu_ms: Figure(10.0),
            peak_memory_bytes: Reading::Value(5 << 20),
            report_bytes_written: 0,
            final_save_included: false,
        }
    }

    pub fn build(recorder: &Recorder, stop: Option<(StopReason, Option<Exit>)>) -> Report {
        let end = stop.map(|(reason, exit)| End {
            at_ms: recorder.last_ms,
            utc_ms: recorder.last_utc_ms,
            stop: Stop {
                reason,
                exit,
                detail: None,
            },
        });
        let id = Utc(recorder.start_utc_ms).id(42);
        Report::build(
            &id,
            recorder,
            &facts(),
            analyzer(),
            0,
            recorder.last_utc_ms,
            end.as_ref(),
        )
    }

    pub fn view() -> View {
        View {
            tz: TimeZone::UTC,
            home: Some("/home/someone".into()),
            running: false,
            saved: true,
        }
    }

    fn summary(report: &Report) -> String {
        report.summary(&view()).join("\n")
    }

    /// Samples in which one metric is replaced.
    fn with(metric: Metric, readings: &[Reading<u64>]) -> Recorder {
        let mut recorder = recorder();
        for (seq, reading) in (1..).zip(readings) {
            let mut sample = sample(seq, (seq - 1) * 1000);
            sample.readings.values[metric as usize] = reading.clone();
            recorder.sample(sample).unwrap();
        }
        recorder
    }

    #[test]
    fn ids_use_utc() {
        assert_eq!(Utc(1_798_054_702_999).id(18432), "20261223T193822Z-18432");
    }

    #[test]
    fn the_example_in_the_design_has_this_shape() {
        let mut recorder = recorder();
        for (seq, t_ms, ticks, skipped) in [(1, 0, 1000, 0), (2, 2000, 1150, 1)] {
            let mut sample = sample(seq, t_ms);
            sample.skipped = skipped;
            sample.readings.values[Metric::Cpu as usize] = Reading::Value(ticks);
            sample.readings.values[Metric::WriteBytes as usize] = DENIED;
            recorder.sample(sample).unwrap();
        }
        let exit = Some(Exit::Signal(11));
        let report = build(&recorder, Some((StopReason::TargetExited, exit)));
        let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        let expect = |pointer: &str, expected: serde_json::Value| {
            assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
        };
        use serde_json::json;
        expect("/schema_version", json!(1));
        expect("/app_version", json!(env!("CARGO_PKG_VERSION")));
        expect("/state", json!("complete"));
        expect(
            "/stop",
            json!({"reason": "target_exited", "exit": {"signal": 11}}),
        );
        expect(
            "/samples",
            json!({"taken": 2, "skipped": 1, "dropped": 0, "late": 0}),
        );
        expect("/started_utc", json!("2027-01-15T08:00:00.000Z"));
        expect("/slot_fields", json!(SLOT_FIELDS));
        expect("/timeline/1/start_ms", json!(2000));
        expect("/timeline/1/end_ms", json!(3000));
        expect("/timeline/1/start_utc", json!("2027-01-15T08:00:02.000Z"));
        expect("/timeline/1/mixed_programs", json!(false));
        expect(
            "/timeline/1/cpu_percent",
            json!([1, 75, 2000, 75, 2000, 75, 2000, 2000, 2000, {}]),
        );
        expect(
            "/timeline/1/write_bytes_per_s",
            json!([0, null, null, null, null, null, 0, null, null, {"denied": 1}]),
        );
        expect("/recent/1/cpu_ticks", json!(1150));
        expect("/recent/1/write_bytes", json!({"missing": "denied"}));
        expect(
            "/totals/write_bytes_per_s/gaps",
            json!({"count": 1, "total_ms": 2000}),
        );
        expect("/coverage/level", json!("partial"));
        expect(
            "/coverage/metrics/write_bytes",
            json!({"state": "unavailable", "missing": {"denied": 2}}),
        );
    }

    #[test]
    fn every_listed_part_is_present() {
        let mut recorder = with(Metric::ReadBytes, &[DENIED, DENIED]);
        recorder.children(0, 0, Reading::Value(Vec::new()));
        let report = build(&recorder, None);
        let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        for part in [
            "schema_version",
            "app_version",
            "id",
            "state",
            "stop",
            "started_utc",
            "ended_utc",
            "saved_utc",
            "failed_saves",
            "analyzer/pid",
            "analyzer/start_ticks",
            "analyzer/boot_id",
            "analyzer/cpu_ms",
            "analyzer/peak_memory_bytes",
            "analyzer/report_bytes_written",
            "analyzer/final_save_included",
            "target/pid",
            "target/start_ticks",
            "target/boot_id",
            "target/name",
            "target/exe",
            "target/control_group",
            "settings/interval_ms",
            "settings/duration_ms",
            "settings/label",
            "system/kernel",
            "system/logical_cpus",
            "system/ticks_per_second",
            "system/cpu_resolution_percent",
            "coverage/level",
            "samples/taken",
            "samples/skipped",
            "samples/dropped",
            "samples/late",
            "resolution/slot_ms",
            "resolution/interval_ms",
            "resolution/recent_from_ms",
            "host/timeline/0/available_bytes",
            "host/recent/0/oom_kills",
            "children/running/first",
            "children/running/min",
            "children/running/max",
            "children/running/last",
            "children/names",
            "children/collected_cpu/change",
            "children/last_check_utc",
            "timeline/0/start_utc",
            "recent/0/utc",
            "events",
            "discarded",
        ] {
            assert!(json.pointer(&format!("/{part}")).is_some(), "{part}");
        }
        for metric in METRICS {
            let totals = match metric {
                Metric::ChildrenCpu => json["children"]["collected_cpu"].clone(),
                _ if metric.is_host() => json["host"]["totals"][metric.name()].clone(),
                _ => json["totals"][metric.name()].clone(),
            };
            for figure in ["first", "last", "min", "max", "mean", "missing", "gaps"] {
                assert!(totals.get(figure).is_some(), "{metric:?} {figure}");
            }
            assert!(json["coverage"]["metrics"].get(metric.raw_name()).is_some());
        }
        assert_eq!(json["totals"]["read_bytes_per_s"]["missing"]["denied"], 2);
    }

    #[test]
    fn a_report_survives_being_saved_and_opened() {
        let mut recorder = with(
            Metric::Rss,
            &[Reading::Value(100 << 20), DENIED, Reading::Value(1 << 20)],
        );
        recorder.children(
            2000,
            0,
            Reading::Value(vec![Child {
                pid: 9,
                name: "kid".into(),
            }]),
        );
        let report = build(&recorder, Some((StopReason::Duration, None)));
        let json = report.to_json();
        let opened = Report::parse(json.as_bytes()).unwrap();
        assert_eq!(opened.to_json(), json);
        assert_eq!(summary(&opened), summary(&report));
    }

    #[test]
    fn a_newer_format_is_refused_by_name() {
        let json = build(&with(Metric::Rss, &[DENIED]), None).to_json();
        let newer = json.replace("\"schema_version\":1", "\"schema_version\":2");
        let error = Report::parse(newer.as_bytes()).unwrap_err();
        assert!(
            error.contains("version 2") && error.contains("version 1"),
            "{error}"
        );
        assert!(
            Report::parse(b"{}")
                .unwrap_err()
                .starts_with("not a report")
        );
        assert!(Report::parse(b"").is_err());
    }

    #[test]
    fn zero_unavailable_and_too_few_samples_differ() {
        let text = summary(&build(&with(Metric::ReadBytes, &[DENIED]), None));
        assert!(
            text.contains("CPU           not enough samples (1 taken; at least 2 needed)"),
            "{text}"
        );
        assert!(text.contains("\nSwap          0\n"), "{text}");
        assert!(
            text.contains("\nStorage I/O   unavailable: permission denied\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "\nAccess        partial; unavailable: storage I/O (permission denied)\n"
            )
        );
        assert!(
            text.contains("no samples skipped, 0 late; no gaps"),
            "{text}"
        );
    }

    #[test]
    fn a_metric_that_fails_later_shows_its_gap() {
        let rss = [Reading::Value(100), DENIED, Reading::Value(100)];
        let report = build(&with(Metric::Rss, &rss), None);
        let text = summary(&report);
        assert!(
            text.contains("100 B   (1 gap, 1 s: permission denied)"),
            "{text}"
        );
        assert!(
            text.contains("memory (RSS) (permission denied for part of the recording)"),
            "{text}"
        );
        assert!(text.contains("0 late; 1 gap\n"), "{text}");
    }

    #[test]
    fn unsupported_metrics_do_not_lower_the_level() {
        let unsupported = Reading::missing(Reason::Unsupported);
        let report = build(&with(Metric::Swap, &[unsupported]), None);
        assert_eq!(report.coverage.level, Level::Full);
        assert!(
            summary(&report).contains("Access        full; not supported by this kernel: swap")
        );
    }

    #[test]
    fn the_resolution_follows_from_the_tick_rate() {
        assert_eq!(cpu_resolution(250, 1000).0, 0.4);
        assert_eq!(cpu_resolution(100, 1000).0, 1.0);
        assert_eq!(cpu_resolution(100, 100).0, 10.0);
        let mut report = build(&with(Metric::Rss, &[DENIED]), None);
        report.system.cpu_resolution_percent = cpu_resolution(250, 1000);
        assert!(summary(&report).contains("CPU steps of 0.4% (100% = one logical CPU)"));
    }

    #[test]
    fn f7_states_its_time_resolution() {
        let mut recorder = recorder();
        for i in 0..28_800 {
            recorder.sample(sample(i + 1, i * 1000)).unwrap();
        }
        let report = build(&recorder, Some((StopReason::Interrupt, None)));
        let text = summary(&report);
        assert!(
            text.contains(
                "whole recording in 64 s slots; last 600 samples at 1 s, covering 9 min 59 s"
            ),
            "{text}"
        );
        assert_eq!(
            (report.resolution.slot_ms, report.recent.len()),
            (64_000, 600)
        );
    }

    #[test]
    fn host_kills_are_never_connected_to_the_exit() {
        let recorder = with(
            Metric::HostOomKills,
            &[Reading::Value(1), Reading::Value(2)],
        );
        let stop = Some((StopReason::TargetExited, Some(Exit::Signal(9))));
        let text = summary(&build(&recorder, stop));
        assert!(text.contains(
            "\nEnded         target was killed by signal 9 (SIGKILL), reported by the kernel\n"
        ));
        assert!(text.contains("\n\nHost          lowest available memory 0 at +0:00:00; 1 out-of-memory kills on the whole system\n"), "{text}");
        assert!(
            !text.contains("because") && !text.contains("crash"),
            "{text}"
        );
    }

    #[test]
    fn every_ending_has_its_own_words() {
        let recorder = with(Metric::Rss, &[DENIED]);
        let ended = |reason, exit| {
            let text = summary(&build(&recorder, Some((reason, exit))));
            text.lines()
                .find(|line| line.starts_with("Ended"))
                .unwrap()
                .to_string()
        };
        let exited = |exit| ended(StopReason::TargetExited, Some(exit));
        assert!(
            exited(Exit::Code(3)).ends_with("target exited with code 3, reported by the kernel")
        );
        let mut seen = BTreeSet::from([exited(Exit::Code(3))]);
        for why in [
            NoExit::Unsupported,
            NoExit::Timeout,
            NoExit::Denied,
            NoExit::Failed,
        ] {
            let text = exited(Exit::Missing(why));
            assert!(text.contains("exit code or signal unavailable: "), "{text}");
            seen.insert(text);
        }
        for reason in [
            StopReason::Duration,
            StopReason::Interrupt,
            StopReason::Terminate,
            StopReason::Hangup,
            StopReason::IdentityLost,
            StopReason::AnalyzerError,
        ] {
            seen.insert(ended(reason, None));
        }
        assert_eq!(seen.len(), 11);
    }

    #[test]
    fn a_report_without_its_writer_is_interrupted() {
        let report = build(&with(Metric::Rss, &[DENIED]), None);
        assert_eq!(report.state_text(true), "recording");
        assert_eq!(report.state_text(false), "interrupted");
        let text = summary(&report);
        assert!(
            text.contains("INTERRUPTED: this report is incomplete")
                && text.contains("15 Jan 08:00:00")
        );
        let live = View {
            running: true,
            ..view()
        };
        assert!(
            report
                .summary(&live)
                .join("\n")
                .contains("still recording; last checkpoint")
        );
    }

    #[test]
    fn a_program_change_shows_two_sets_of_memory_figures() {
        let mut recorder = recorder();
        for (seq, inode, rss) in [(1, 1, 312), (2, 1, 300), (3, 2, 2), (4, 2, 4)] {
            let mut sample = sample(seq, (seq - 1) * 1000);
            sample.readings.exe = exe(inode);
            sample.readings.values[Metric::Rss as usize] = Reading::Value(rss << 20);
            sample.readings.values[Metric::PeakRss as usize] = Reading::Value(rss << 20);
            recorder.sample(sample).unwrap();
        }
        let text = summary(&build(&recorder, None));
        assert!(
            text.contains("RSS 312 MiB -> 300 MiB   highest sample 312 MiB at +0:00:00"),
            "{text}"
        );
        assert!(
            text.contains("RSS 2.0 MiB -> 4.0 MiB   highest sample 4.0 MiB at +0:00:03"),
            "{text}"
        );
        assert!(
            text.contains("+0:00:02 the program changed from target (/bin/1) to target (/bin/2)")
        );
    }

    #[test]
    fn hostile_text_is_printed_harmlessly() {
        let hostile = "a\x1b[2J\nFAKE  row)\u{202e}\u{2066}\u{9b}b";
        let safe = r"a\u{1b}[2J\nFAKE  row)\u{202e}\u{2066}\u{9b}b";
        assert_eq!(escape(hostile), safe);

        // As in a report that somebody else edited.
        let mut report = build(&with(Metric::Rss, &[DENIED]), None);
        report.settings.label = Some(hostile.into());
        report.target.name = Reading::Value(hostile.into());
        report.children.names = vec![Child {
            pid: 1,
            name: hostile.into(),
        }];
        let lines = report.summary(&view());
        let printed: Vec<_> = lines.iter().map(|line| escape(line)).collect();
        assert!(printed.iter().all(|line| !line.contains(is_deceptive)));
        assert!(printed[0].starts_with(safe));

        let json = report.to_json();
        assert!(!json.trim_end().contains(is_deceptive));
        let same: Report = Report::parse(json.as_bytes()).unwrap();
        assert_eq!(same.settings.label.as_deref(), Some(hostile));
        // Raw characters and space between values, as another program may write.
        let raw = "{\r\t\"label\":\"\u{202e}\u{9b}\"}";
        assert_eq!(escape_json(raw), "{  \"label\":\"\\u202e\\u009b\"}");
    }

    #[test]
    fn figures_are_readable() {
        let sizes = [0.0, 512.0, 1536.0, 212.0 * 1048576.0, 1.9 * 1073741824.0].map(bytes);
        assert_eq!(sizes, ["0", "512 B", "1.5 KiB", "212 MiB", "1.9 GiB"]);
        let shares = [0.0, 0.024, 0.4, 1.0, 5.25, 41.4, 187.0].map(percent);
        assert_eq!(
            shares,
            ["0%", "0.02%", "0.40%", "1%", "5.2%", "41%", "187%"]
        );
        assert_eq!(
            [0.0, 999.0, 1019.0, 1234567.0].map(count),
            ["0", "999", "1,019", "1,234,567"]
        );
        assert_eq!(
            [0, 400, 1000, 61_000, 10_032_000].map(length),
            ["0 s", "0.4 s", "1 s", "1 min 1 s", "2 h 47 min 12 s"]
        );
        assert_eq!(offset(1_930_000), "+0:32:10");
        let home = Some("/home/me");
        assert_eq!(shorten("/home/me/bin/x", home), "~/bin/x");
        assert_eq!(shorten("/home/menace/x", home), "/home/menace/x");
        assert_eq!(shorten("/x", Some("/")), "/x");
    }
}
