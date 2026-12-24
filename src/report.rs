mod compare;
mod page;

pub use compare::compare;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Write};
use std::os::fd::AsFd;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::docker;
use crate::linux::Exit;
use crate::profile::Profile;
use crate::timeline::{
    Event, Exe, KINDS, LISTED, Limits, Loss, METRICS, Metric, Peak, Point, Reading, Reason,
    Recorder, SLOTS, Slot, Stat, Values,
};
use crate::trace::{Call, SystemCalls};

/// Since version 2, the figures include child processes.
pub const SCHEMA_VERSION: u64 = 2;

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

/// Three decimals are finer than any clock tick.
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
    AccessLost,
    AnalyzerError,
    ConnectionLost,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stop {
    pub reason: StopReason,
    pub exit: Option<Exit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Analyzer {
    pub pid: u32,
    pub start_ticks: u64,
    pub boot_id: String,
    #[serde(flatten)]
    pub total: Use,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_memory_is: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<Use>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer: Option<Use>,
    /// As of its last answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_reader: Option<Use>,
    /// perf, without what it did after the last sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiler: Option<Use>,
    /// Always false: a file cannot contain the cost of writing itself.
    pub final_save_included: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Use {
    pub cpu_ms: Figure,
    pub peak_memory_bytes: Reading<u64>,
    pub report_bytes_written: u64,
}

impl Use {
    pub fn plus(&self, other: &Use) -> Use {
        let peaks = (&self.peak_memory_bytes, &other.peak_memory_bytes);
        Use {
            cpu_ms: Figure(self.cpu_ms.0 + other.cpu_ms.0),
            peak_memory_bytes: match peaks {
                (Reading::Value(one), Reading::Value(two)) => Reading::Value(one + two),
                (Reading::Value(_), missing) | (missing, _) => missing.clone(),
            },
            report_bytes_written: self.report_bytes_written + other.report_bytes_written,
        }
    }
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
    pub cpu_resolution_percent: Figure,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Samples {
    pub taken: u64,
    pub skipped: u64,
    pub dropped: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_at_end: Option<Loss>,
    pub late: u64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<u64>,
    pub missing: BTreeMap<Reason, u64>,
    #[serde(default)]
    pub gaps: Gaps,
}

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
    #[serde(alias = "rss_bytes")]
    pub memory_bytes: Total,
    pub swap_bytes: Total,
    pub kernel_peak: KernelPeak,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Children {
    /// Only in version 1, which did not include them in any figure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Total>,
    /// Of those that the chosen process itself has collected.
    pub collected_cpu: Total,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Share {
    /// Over the whole recording, and not only while the process ran.
    pub mean: Option<Figure>,
    pub max: Option<Figure>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub start_ticks: u64,
    pub name: Option<String>,
    pub first_ms: u64,
    pub last_ms: u64,
    pub cpu_percent: Share,
    pub memory_bytes: Share,
    pub gpu_percent: Share,
    pub gpu_memory_bytes: Share,
}

impl Process {
    fn means(&self) -> [Option<f64>; LISTED.len()] {
        [
            self.cpu_percent,
            self.memory_bytes,
            self.gpu_percent,
            self.gpu_memory_bytes,
        ]
        .map(|share| share.mean.map(|mean| mean.0))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Processes {
    /// From then on, memory and swap are PSS. Before, they are RSS.
    pub pss_from_ms: Option<u64>,
    /// The most descendants at once that require root. No figure has them.
    pub left_out: u64,
    /// The chosen one first, then those with the largest share of any figure.
    pub listed: Vec<Process>,
    /// The mean of everything that is not listed.
    pub others: BTreeMap<Name, Option<Figure>>,
}

/// If there is one, CPU, memory and swap are those of the whole container, as
/// Docker counts them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Container {
    #[serde(flatten)]
    pub is: docker::Container,
    /// The kills and the time at the CPU limit are those during the recording.
    #[serde(flatten)]
    pub limits: Limits,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Card {
    pub name: Reading<String>,
    pub memory_bytes: Reading<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gpu {
    /// Whether the target ever had a graphics device open.
    pub used: Reading<bool>,
    /// Whether the driver ever gave a figure.
    #[serde(default, alias = "listed", skip_serializing_if = "std::ops::Not::not")]
    pub answered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cards: Vec<Card>,
    /// The latest reason why a reading is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl Default for Gpu {
    fn default() -> Self {
        Gpu {
            used: Reading::missing(Reason::Failed),
            answered: false,
            driver: None,
            cards: Vec::new(),
            problem: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Host {
    pub totals: BTreeMap<Name, Total>,
    pub timeline: Vec<TimelineSlot>,
    pub recent: Vec<Recent>,
}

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
    pub stop: Option<Stop>,
    pub analyzer: Analyzer,
    pub target: Target,
    pub settings: Settings,
    pub system: System,
    pub started_utc: Utc,
    pub ended_utc: Option<Utc>,
    pub saved_utc: Utc,
    pub duration_ms: u64,
    pub asleep_ms: u64,
    pub failed_saves: u64,
    pub samples: Samples,
    pub coverage: Coverage,
    pub resolution: Resolution,
    pub totals: BTreeMap<Name, Total>,
    pub kernel_peak: KernelPeak,
    pub programs: Vec<Program>,
    pub children: Children,
    /// Absent in version 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<Processes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<Container>,
    /// Absent in reports from before this was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<Gpu>,
    /// Only with `--profile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// Only with `--trace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_calls: Option<SystemCalls>,
    pub host: Host,
    pub slot_fields: Vec<Name>,
    pub timeline: Vec<TimelineSlot>,
    pub recent: Vec<Recent>,
    pub events: Vec<Event>,
    pub discarded: BTreeMap<String, u64>,
}

pub struct Facts {
    pub target: Target,
    pub settings: Settings,
    pub system: System,
    pub container: Option<docker::Container>,
    pub gpu: Gpu,
    pub profile: Option<Profile>,
    pub system_calls: Option<SystemCalls>,
}

pub struct End {
    pub at_ms: u64,
    pub utc_ms: i64,
    pub stop: Stop,
}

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
            let totals = totals.filter(|metric| recorder.was_due(*metric));
            totals.map(|metric| (metric.name().into(), whole(metric)))
        };
        let slots = |host| {
            let slot = move |slot| timeline_slot(slot, recorder, host);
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

        Report {
            schema_version: SCHEMA_VERSION,
            app_version: env!("CARGO_PKG_VERSION").into(),
            id: id.into(),
            state: match end.map(|end| end.stop.reason) {
                Some(StopReason::ConnectionLost) => State::Incomplete,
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
                taken: recorder.taken + recorder.dropped,
                skipped: recorder.skipped,
                dropped: recorder.dropped,
                dropped_at_end: recorder.dropped_at_end,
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
                    memory_bytes: part(&program.memory),
                    swap_bytes: part(&program.swap),
                    kernel_peak: program.peak.into(),
                })
                .collect(),
            children: Children {
                running: None,
                collected_cpu: whole(Metric::ChildrenCpu),
            },
            processes: Some(processes(recorder, facts.target.pid)),
            container: facts.container.clone().map(|is| container(is, recorder)),
            gpu: Some(facts.gpu.clone()),
            profile: facts.profile.clone(),
            system_calls: facts.system_calls.clone(),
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
        let mut report: Report = serde_json::from_slice(bytes)
            .map_err(|error| format!("not a valid report: {error}"))?;
        if version.schema_version == 1 {
            report.rename("rss_bytes", Metric::Memory.name());
        }
        Ok(report)
    }

    fn rename(&mut self, old: &str, new: &'static str) {
        fn rename<T>(map: &mut BTreeMap<Name, T>, old: &str, new: &'static str) {
            if let Some(value) = map.remove(old) {
                map.insert(new.into(), value);
            }
        }
        rename(&mut self.totals, old, new);
        rename(&mut self.coverage.metrics, old, new);
        for slot in &mut self.timeline {
            rename(&mut slot.figures, old, new);
        }
        for sample in &mut self.recent {
            rename(&mut sample.readings, old, new);
        }
    }
}

fn container(is: docker::Container, recorder: &Recorder) -> Container {
    let limits = recorder.limits.as_ref();
    let missing = Reason::Failed;
    Container {
        is,
        limits: Limits {
            memory_limit_bytes: limits.map_or(Reading::missing(missing), |limits| {
                limits.memory_limit_bytes.clone()
            }),
            cpu_limit_percent: limits.map_or(Reading::missing(missing), |limits| {
                limits.cpu_limit_percent.clone()
            }),
            cpu_limited_ms: recorder.cpu_limited_ms(),
            oom_kills: recorder.oom_kills(),
        },
    }
}

fn processes(recorder: &Recorder, chosen: u32) -> Processes {
    let mut others = LISTED.map(|metric| recorder.track(metric).total.mean());
    let listed = recorder.processes(chosen).into_iter().map(|process| {
        let shares = recorder.shares(process);
        for (rest, (mean, _)) in others.iter_mut().zip(shares) {
            *rest = rest.map(|rest| rest - mean.unwrap_or(0.0));
        }
        let shares = shares.map(|(mean, max)| Share {
            mean: mean.map(Figure),
            max: max.map(Figure),
        });
        let [cpu_percent, memory_bytes, gpu_percent, gpu_memory_bytes] = shares;
        Process {
            pid: process.pid,
            start_ticks: process.start_ticks,
            name: process.name.clone(),
            first_ms: process.first_ms,
            last_ms: process.last_ms,
            cpu_percent,
            memory_bytes,
            gpu_percent,
            gpu_memory_bytes,
        }
    });
    Processes {
        pss_from_ms: recorder.pss_from_ms,
        left_out: recorder.left_out,
        listed: listed.collect(),
        // Rounding can leave a trace of what adds up to nothing.
        others: LISTED
            .into_iter()
            .zip(others)
            .map(|(metric, rest)| {
                let rest = rest.map(|rest| Figure((rest * 1000.0).round().max(0.0) / 1000.0));
                (metric.name().into(), rest)
            })
            .collect(),
    }
}

fn raw_readings(values: &Values, host: bool) -> BTreeMap<Name, Reading<u64>> {
    METRICS
        .into_iter()
        .filter(|metric| metric.is_host() == host)
        .map(|metric| (metric.raw_name().into(), values[metric as usize].clone()))
        .filter(|(_, reading)| reading.reason() != Some(Reason::NotDue))
        .collect()
}

fn timeline_slot(slot: &Slot, recorder: &Recorder, host: bool) -> TimelineSlot {
    let width_ms = recorder.width_ms;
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
            .filter(|metric| metric.is_host() == host && recorder.was_due(*metric))
            .map(|metric| (metric.name().into(), figures(metric)))
            .collect(),
    }
}

fn coverage(recorder: &Recorder, target: &Target) -> Coverage {
    let mut metrics: BTreeMap<Name, MetricCoverage> = BTreeMap::new();
    for metric in METRICS.into_iter().filter(|m| recorder.was_due(*m)) {
        let track = recorder.track(metric);
        let missing = track.total.missing();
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
    let missing = target.control_group.reason().map(|reason| (reason, 1));
    let readings = u64::from(missing.is_none());
    metrics.insert(
        "control_group".into(),
        coverage_of(readings, missing.into_iter().collect()),
    );
    Coverage { metrics }
}

/// Control characters, line separators, and characters that change the direction
/// of text.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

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

/// JSON strings cannot contain raw control characters below U+0020, so any that
/// appear here are only space between values.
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

/// A closed terminal or pipe is no error, because the report is already saved.
pub fn print_out(text: &str) {
    let _ = export(text);
}

/// For output that may be going to a file.
pub fn export(text: &str) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(format!("cannot write the output: {error}"))
        }
        _ => Ok(()),
    }
}

pub fn print_lines(lines: &[String]) {
    let lines: String = lines.iter().map(|line| escape(line) + "\n").collect();
    print_out(&lines);
}

pub fn print_error(line: &str) {
    let _ = writeln!(std::io::stderr(), "{}", escape(line));
}

pub fn say(message: &str) {
    let mut rest = message.chars();
    let first = rest.next().into_iter().flat_map(char::to_uppercase);
    print_error(&first.chain(rest).collect::<String>());
}

pub fn count(value: f64) -> String {
    if value > 0.0 && value < 0.05 {
        return "<0.1".into();
    }
    if value < 9.95 {
        let text = format!("{value:.1}");
        return text.strip_suffix(".0").unwrap_or(&text).into();
    }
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

pub fn percent(value: f64) -> String {
    count(value) + "%"
}

pub fn bytes(value: f64) -> String {
    let mut value = value;
    let mut unit = "B";
    for larger in ["KiB", "MiB", "GiB", "TiB"] {
        if value < 999.5 {
            break;
        }
        value /= 1024.0;
        unit = larger;
    }
    match value {
        0.0 => "0".into(),
        _ if value < 0.5 => format!("<1 {unit}"),
        _ if unit == "B" || value >= 9.95 => format!("{value:.0} {unit}"),
        _ => format!("{value:.1} {unit}"),
    }
}

fn rate(value: f64) -> String {
    match bytes(value).as_str() {
        "0" => "0".into(),
        text => format!("{text}/s"),
    }
}

pub fn clock(ms: u64) -> String {
    let s = ms / 1000;
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

pub fn length(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        return format!("{} s", (ms as f64 / 100.0).round() / 10.0);
    }
    let parts = [(s / 3600, "h"), (s / 60 % 60, "min"), (s % 60, "s")];
    let parts = parts.into_iter().filter(|(n, _)| *n > 0);
    let parts: Vec<_> = parts.map(|(n, unit)| format!("{n} {unit}")).collect();
    parts.join(" ")
}

/// Short enough for a column, unlike `length`.
fn time(ns: f64) -> String {
    let units = [
        ("h", 3.6e12),
        ("min", 6e10),
        ("s", 1e9),
        ("ms", 1e6),
        ("µs", 1e3),
    ];
    match units.into_iter().find(|(_, size)| ns >= *size) {
        Some((unit, size)) => format!("{} {unit}", count(ns / size)),
        None if ns > 0.0 => "<1 µs".into(),
        None => "0".into(),
    }
}

fn interval(report: &Report) -> String {
    match report.settings.interval_ms {
        ms @ ..1000 => format!("{ms} ms"),
        ms => length(ms),
    }
}

fn plural(count: u64, one: &str, many: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        _ => format!("{count} {many}"),
    }
}

type RowKind = (&'static str, Metric, fn(f64) -> String);
const ROWS: [RowKind; 14] = [
    ("Processes", Metric::Processes, count),
    ("CPU", Metric::Cpu, percent),
    ("Memory", Metric::Memory, bytes),
    ("Swap", Metric::Swap, bytes),
    ("Threads", Metric::Threads, count),
    ("Descriptors", Metric::Descriptors, count),
    ("  Files", Metric::Files, count),
    ("  Sockets", Metric::Sockets, count),
    ("  Pipes", Metric::Pipes, count),
    ("  Other", Metric::OtherDescriptors, count),
    ("Read", Metric::ReadBytes, rate),
    ("Write", Metric::WriteBytes, rate),
    ("GPU", Metric::Gpu, percent),
    ("GPU memory", Metric::GpuMemory, bytes),
];
const COLUMN: usize = 11;
const WIDEST: usize = 100;
const NARROWEST_CHART: usize = 8;
const NAME_COLUMN: usize = 22;
/// In the summary. The report has more.
const MOST_LISTED: usize = 5;
const LIST: &str = "Mean per process";
const LIST_HEADS: [&str; LISTED.len()] = ["CPU", "Memory", "GPU", "GPU memory"];
const FUNCTIONS: &str = "CPU time per function";
const FUNCTION_HEADS: [&str; 2] = ["own", "total"];
const FUNCTION_COLUMN: usize = NAME_COLUMN + 2 * COLUMN;
const MOST_FUNCTIONS: usize = 10;
const CALLS: &str = "System calls";
const CALL_HEADS: [&str; 3] = ["calls", "failed", "time"];
const MOST_CALLS: usize = 10;
type Shares = [String; LISTED.len()];
type FunctionListing = (Vec<(String, [String; 2])>, Option<String>);
/// The name, the figures and the errors.
type CallRow = (String, [String; 3], String);
type Listing<'a> = (Vec<(&'a Process, Shares)>, Option<Shares>);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Style {
    Plain,
    Bold,
    Dim,
    Chart,
    Alert,
}

#[derive(Clone, Debug, Default)]
pub struct Line(Vec<(Style, String)>);

impl Line {
    fn new(style: Style, text: impl Into<String>) -> Line {
        Line(vec![(style, text.into())])
    }

    fn add(&mut self, style: Style, text: impl Into<String>) {
        self.0.push((style, text.into()));
    }

    pub fn width(&self) -> usize {
        self.0.iter().map(|(_, part)| columns(part)).sum()
    }

    /// Every part is escaped, so no other codes than these reach the terminal.
    pub fn text(&self, color: bool) -> String {
        let mut text = String::new();
        for (style, part) in &self.0 {
            let code = match style {
                Style::Bold => "1",
                Style::Dim => "2",
                Style::Chart => "36",
                Style::Alert => "31",
                Style::Plain => "",
            };
            match color && !code.is_empty() {
                true => text += &format!("\x1b[{code}m{}\x1b[0m", escape(part)),
                false => text += &escape(part),
            }
        }
        text
    }
}

/// Columns that text takes in a terminal. Letters of East Asian scripts and
/// emoji take two. Counting too many only makes a line shorter.
fn columns(text: &str) -> usize {
    let is_wide = |c: char| matches!(c, '\u{1100}'..='\u{115f}' | '\u{2e80}'..);
    text.chars().map(|c| 1 + usize::from(is_wide(c))).sum()
}

fn fit(text: &str, room: usize) -> String {
    if columns(text) <= room {
        return text.into();
    }
    let mut short = String::new();
    for c in text.chars() {
        if columns(&short) + columns(c.encode_utf8(&mut [0; 4])) + 1 > room {
            break;
        }
        short.push(c);
    }
    short + "…"
}

pub fn terminal_size(stream: impl IsTerminal + AsFd) -> Option<(usize, usize)> {
    if !stream.is_terminal() {
        return None;
    }
    // A terminal that does not know its size says 0.
    let size = rustix::termios::tcgetwinsize(stream).ok();
    let size = size.filter(|size| size.ws_col > 0 && size.ws_row > 0);
    Some(size.map_or((80, 24), |size| (size.ws_col.into(), size.ws_row.into())))
}

pub fn wants_color() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
}

/// The titles stand before the target, the last one first if there is no room
/// for all.
fn header(
    titles: [Option<&str>; 2],
    name: &str,
    pid: u32,
    right: String,
    width: usize,
) -> Vec<Line> {
    let pid = pid.to_string();
    let name = fit(&escape(name), width.saturating_sub(pid.len() + 1));
    let mut parts = vec![format!("{name} {pid}")];
    let mut room = width.saturating_sub(columns(&parts[0]));
    for title in titles.into_iter().rev().flatten() {
        let title = fit(&escape(title), room.saturating_sub(2));
        if columns(&title) > usize::from(title.ends_with('…')) {
            room -= columns(&title) + 2;
            parts.insert(0, title);
        }
    }

    let mut line = Line::new(Style::Bold, parts.remove(0));
    for part in parts {
        line.add(Style::Plain, format!("  {part}"));
    }
    let right = Line::new(Style::Dim, right);
    let used = line.width() + right.width();
    if used + 2 > width {
        return vec![line, right];
    }
    line.add(Style::Plain, " ".repeat(width - used));
    line.0.extend(right.0);
    vec![line]
}

enum Step {
    Read(Option<f64>),
    NotDue,
}

impl Step {
    fn new(metric: Metric, readings: u64, has_missing: bool, highest: Option<f64>) -> Step {
        match metric.is_occasional() && readings == 0 && !has_missing {
            true => Step::NotDue,
            false => Step::Read(highest),
        }
    }
}

struct Row {
    label: &'static str,
    figures: Vec<String>,
    slots: Vec<Option<f64>>,
    beside: Option<String>,
}

impl Row {
    fn new(label: &'static str, figures: Vec<Option<String>>) -> Row {
        let figures = figures.into_iter();
        Row {
            label,
            figures: figures
                .map(|figure| figure.unwrap_or("n/a".into()))
                .collect(),
            slots: Vec::new(),
            beside: None,
        }
    }

    fn chart(
        &mut self,
        range: Option<(f64, f64)>,
        has_failed: bool,
        found: impl Iterator<Item = (u64, Step)>,
        slots: u64,
    ) {
        if range.is_none_or(|(min, max)| min == max && !has_failed) {
            return;
        }
        // An opened report can contain anything, so this has a limit.
        self.slots = vec![None; slots.min(SLOTS as u64) as usize];
        let mut before = None;
        for (index, step) in found {
            if let Step::Read(highest) = step {
                before = highest;
            }
            let slot = usize::try_from(index).ok();
            if let Some(slot) = slot.and_then(|index| self.slots.get_mut(index)) {
                *slot = before;
            }
        }
    }
}

fn highest(values: &[Option<f64>]) -> Option<f64> {
    values.iter().flatten().copied().reduce(f64::max)
}

/// At most this many steps, each with its first slot and its highest value.
fn steps(slots: &[Option<f64>], most: usize) -> Vec<(usize, Option<f64>)> {
    let count = most.min(slots.len());
    let start = |i: usize| i * slots.len() / count;
    let step = |i: usize| (start(i), highest(&slots[start(i)..start(i + 1)]));
    (0..count).map(step).collect()
}

fn draw(slots: &[Option<f64>], columns: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let top = highest(slots).unwrap_or(0.0);
    let column = |(_, value): (usize, Option<f64>)| match value {
        Some(value) => BARS[((value / top * 8.0) as usize).min(7)],
        None => '·',
    };
    steps(slots, columns).into_iter().map(column).collect()
}

fn table(heads: &[&str], rows: &[Row], width: usize) -> Vec<Line> {
    let start = 2 + COLUMN * (1 + rows.first().map_or(0, |row| row.figures.len()));
    if start > width {
        let mut lines = Vec::new();
        if !heads.is_empty() {
            lines.push(Line::new(Style::Dim, heads.join(" ")));
        }
        for row in rows {
            let figures = format!("{} {}", row.label, row.figures.join(" "));
            lines.push(Line::new(Style::Plain, figures));
            lines.extend(row.beside.iter().map(|text| Line::new(Style::Dim, text)));
        }
        return lines;
    }

    let charted = rows.iter().filter(|row| !row.slots.is_empty());
    let beside = charted.filter_map(|row| Some(row.beside.as_ref()?.len() + 2));
    let whole = width.saturating_sub(start + 2);
    let room = whole.saturating_sub(beside.max().unwrap_or(0));
    // A long text goes below its row instead of taking the charts away.
    let room = if room < NARROWEST_CHART { whole } else { room };
    let mut lines = Vec::new();
    if !heads.is_empty() {
        let heads: String = heads
            .iter()
            .map(|head| format!("{head:>COLUMN$}"))
            .collect();
        lines.push(Line::new(Style::Dim, " ".repeat(2 + COLUMN) + &heads));
    }
    for row in rows {
        let mut line = Line::new(Style::Dim, format!("  {:<COLUMN$}", row.label));
        for figure in &row.figures {
            line.add(Style::Plain, format!("{figure:>COLUMN$}"));
        }
        if !row.slots.is_empty() && room >= NARROWEST_CHART {
            line.add(Style::Chart, format!("  {}", draw(&row.slots, room)));
        }
        let mut below = None;
        if let Some(text) = &row.beside {
            let beside = format!("  {text}");
            match line.width() + beside.len() <= width {
                true => line.add(Style::Dim, beside),
                false => below = Some(Line::new(Style::Dim, format!("    {text}"))),
            }
        }
        lines.push(line);
        lines.extend(below);
    }
    lines
}

/// A name with figures. The heads have the same columns.
fn listed<const N: usize>(
    style: Style,
    name: String,
    room: usize,
    figures: [String; N],
    width: usize,
) -> Line {
    if 2 + room + N * COLUMN > width {
        let figures = figures.join(" ");
        let name = fit(&name, width.saturating_sub(columns(&figures) + 1));
        return Line::new(style, format!("{name} {figures}"));
    }
    let mut line = Line::new(Style::Dim, format!("  {name}"));
    let gap = room.saturating_sub(columns(&name));
    line.add(Style::Plain, " ".repeat(gap));
    for figure in figures {
        line.add(style, format!("{figure:>COLUMN$}"));
    }
    line
}

fn soft_limit(limit: Option<f64>) -> String {
    format!("soft limit {}", limit.map_or("n/a".into(), count))
}

fn container_limit(metric: Metric, limits: &Limits) -> Option<String> {
    let limit = match metric {
        Metric::Cpu => limits
            .cpu_limit_percent
            .clone()
            .map(|limit| limit.map(percent)),
        Metric::Memory => {
            let limit = limits.memory_limit_bytes.clone();
            limit.map(|limit| limit.map(|limit| bytes(limit as f64)))
        }
        _ => return None,
    };
    match limit {
        Reading::Value(limit) => limit.map(|limit| format!("limit {limit}")),
        Reading::Missing { .. } => Some("limit n/a".into()),
    }
}

pub fn panel(recorder: &Recorder, facts: &Facts, now_ms: u64, columns: usize) -> Vec<Line> {
    let width = columns.min(WIDEST);
    let value = |metric: Metric| {
        let was_due = |sample: &&crate::timeline::RecentSample| {
            sample.values[metric as usize].reason() != Some(Reason::NotDue)
        };
        let latest = recorder.recent.iter().rev().find(was_due)?;
        if metric.is_counter() {
            // An earlier rate is not the current one.
            let rate = recorder.track(metric).total.last?;
            return (rate.at_ms == latest.t_ms).then_some(rate.value);
        }
        latest.values[metric as usize].value().map(|v| *v as f64)
    };
    let slots = recorder.slots.last().map_or(0, |slot| slot.index + 1);
    let rows = ROWS.map(|(label, metric, show)| {
        let stat = &recorder.track(metric).total;
        let mut row = Row::new(label, vec![value(metric).map(show)]);
        let found = recorder.slots.iter().map(|slot| {
            let stat = &slot.stats[metric as usize];
            let highest = stat.max.map(|max| max.value);
            let has_missing = !stat.missing().is_empty();
            (slot.index, Step::new(metric, stat.n, has_missing, highest))
        });
        row.chart(
            stat.min
                .zip(stat.max)
                .map(|(min, max)| (min.value, max.value)),
            !stat.missing().is_empty(),
            found,
            slots.max(now_ms / recorder.width_ms + 1),
        );
        // It applies to each process by itself, and not to their sum.
        let is_alone = value(Metric::Processes) == Some(1.0);
        if metric == Metric::Descriptors && value(metric).is_some() && is_alone {
            row.beside = Some(soft_limit(value(Metric::DescriptorLimit)));
        }
        let limits = recorder.limits.as_ref();
        let limit = limits.and_then(|limits| container_limit(metric, limits));
        row.beside = limit.or(row.beside);
        row
    });

    let mut time = clock(now_ms);
    if let Some(duration_ms) = facts.settings.duration_ms {
        time += &format!(" / {}", clock(duration_ms));
    }
    let name = recorder.name.as_deref().unwrap_or("unknown");
    let container = facts.container.as_ref();
    let titles = [
        facts.settings.label.as_deref(),
        container.map(|found| found.name.as_str()),
    ];
    let mut lines = header(titles, name, facts.target.pid, time, width);
    lines.push(Line::default());
    lines.extend(table(&[], &rows, width));
    lines
}

pub fn print_summary(report: &Report, running: bool, saved: bool) {
    let size = terminal_size(std::io::stdout());
    let view = View {
        tz: TimeZone::system(),
        running,
        saved,
        columns: size.map_or(80, |(columns, _)| columns),
    };
    let color = size.is_some() && wants_color();
    let lines = report.summary(&view).into_iter();
    print_out(
        &lines
            .map(|line| line.text(color) + "\n")
            .collect::<String>(),
    );
}

pub struct View {
    pub tz: TimeZone,
    pub running: bool,
    pub saved: bool,
    pub columns: usize,
}

impl Report {
    fn total(&self, metric: Metric) -> Option<&Total> {
        let totals = match metric.is_host() {
            true => &self.host.totals,
            false => &self.totals,
        };
        totals.get(metric.name())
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
        self.target.name.value().map_or("unknown", |name| name)
    }

    pub fn started(&self, tz: &TimeZone) -> String {
        self.started_utc.local(tz, "%Y-%m-%d %H:%M:%S")
    }

    fn slot_ms(&self) -> u64 {
        self.resolution.slot_ms.max(1)
    }

    fn rows(&self) -> [Row; ROWS.len()] {
        let slot_ms = self.slot_ms();
        ROWS.map(|(label, metric, show)| {
            let Some(total) = self.total(metric) else {
                return Row::new(label, vec![None; 3]);
            };
            let point = |at: Option<At>| at.map(|at| at.value.0);
            let figures = [
                total.mean.map(|mean| mean.0),
                point(total.max),
                point(total.last),
            ];
            let mut row = Row::new(label, figures.map(|figure| figure.map(show)).into());
            row.chart(
                point(total.min).zip(point(total.max)),
                !total.missing.is_empty(),
                self.timeline.iter().map(|slot| {
                    let step = match slot.figures.get(metric.name()) {
                        Some(SlotFigures(n, _, _, highest, .., missing)) => {
                            let highest = highest.map(|highest| highest.0);
                            Step::new(metric, *n, !missing.is_empty(), highest)
                        }
                        None => Step::Read(None),
                    };
                    (slot.start_ms / slot_ms, step)
                }),
                self.duration_ms / slot_ms + 1,
            );
            if metric == Metric::Descriptors && total.last.is_some() && !self.had_children() {
                let limit = self.total(Metric::DescriptorLimit);
                row.beside = Some(soft_limit(limit.and_then(|limit| point(limit.last))));
            }
            let limits = self.container.as_ref().map(|container| &container.limits);
            let limit = limits.and_then(|limits| container_limit(metric, limits));
            row.beside = limit.or(row.beside);
            row
        })
    }

    fn titles(&self) -> [Option<&str>; 2] {
        let container = self.container.as_ref();
        [
            self.settings.label.as_deref(),
            container.map(|container| container.is.name.as_str()),
        ]
    }

    fn heading(&self, tz: &TimeZone, width: usize) -> Vec<Line> {
        let started = self.started_utc.local(tz, "%-d %b %Y %H:%M");
        let time = format!("{started} · {}", length(self.duration_ms));
        let (name, pid) = (self.target_name(), self.target.pid);
        header(self.titles(), name, pid, time, width)
    }

    pub fn summary(&self, view: &View) -> Vec<Line> {
        let width = view.columns.min(WIDEST);
        let mut lines = self.heading(&view.tz, width);
        lines.push(Line::default());
        lines.extend(table(&["mean", "max", "last"], &self.rows(), width));
        lines.extend(self.process_list(width));
        lines.extend(self.function_list(width));
        lines.extend(self.call_list(width));
        let notes = self.notes(view);
        if !notes.is_empty() {
            lines.push(Line::default());
        }
        for (style, note) in notes {
            let mut line = Line::new(Style::Plain, "  ");
            line.add(style, note);
            lines.push(line);
        }
        lines
    }

    fn had_children(&self) -> bool {
        let most = self.total(Metric::Processes).and_then(|total| total.max);
        most.is_some_and(|most| most.value.0 > 1.0)
    }

    /// Which process the means in the rows come from, and those of all others.
    fn shares(&self, most: usize) -> Option<Listing<'_>> {
        const SHOW: [fn(f64) -> String; LISTED.len()] = [percent, bytes, percent, bytes];
        let found = self.processes.as_ref();
        let processes = found.filter(|found| !found.listed.is_empty())?;
        let mut others = LISTED.map(|metric| {
            let others = processes.others.get(metric.name()).copied();
            others.flatten().map(|mean| mean.0)
        });
        let (shown, rest) = processes.listed.split_at(processes.listed.len().min(most));
        for process in rest {
            for (others, mean) in others.iter_mut().zip(process.means()) {
                *others = others.map(|others| others + mean.unwrap_or(0.0));
            }
        }
        let figures = |means: [Option<f64>; LISTED.len()]| -> Shares {
            std::array::from_fn(|i| means[i].map_or("n/a".into(), SHOW[i]))
        };
        let others = figures(others);
        let is_nothing = |figure: &String| ["0", "0%", "n/a"].contains(&figure.as_str());
        let has_others = !rest.is_empty() || !others.iter().all(is_nothing);
        if !self.had_children() && !has_others {
            return None;
        }
        let shown = shown.iter();
        let shown = shown.map(|process| (process, figures(process.means())));
        Some((shown.collect(), has_others.then_some(others)))
    }

    fn process_list(&self, width: usize) -> Vec<Line> {
        let Some((shown, others)) = self.shares(MOST_LISTED) else {
            return Vec::new();
        };
        let line = |style, name, figures| listed(style, name, NAME_COLUMN, figures, width);
        let mut lines = vec![
            Line::default(),
            line(Style::Dim, LIST.into(), LIST_HEADS.map(String::from)),
        ];
        for (process, figures) in shown {
            let pid = process.pid.to_string();
            let name = escape(process.name.as_deref().unwrap_or("unknown"));
            let name = fit(&name, NAME_COLUMN - pid.len() - 1);
            lines.push(line(Style::Plain, format!("{name} {pid}"), figures));
        }
        if let Some(others) = others {
            lines.push(line(Style::Plain, "Others".into(), others));
        }
        lines
    }

    /// The functions with the highest own share, and the rest of it.
    fn functions(&self, most: usize) -> Option<FunctionListing> {
        let profile = self.profile.as_ref()?;
        let share = |count: u64| percent(count as f64 * 100.0 / profile.stacks.max(1) as f64);
        let counts = profile.counts().into_iter();
        let mut rest = profile.stacks;
        let shown = counts.filter(|(_, count)| count.own > 0).take(most);
        let shown = shown.map(|(function, count)| {
            rest = rest.saturating_sub(count.own);
            (function.title(), [share(count.own), share(count.total)])
        });
        let shown = shown.collect();
        Some((shown, (rest > 0).then(|| share(rest))))
    }

    /// How far the stacks can be trusted.
    fn basis(&self) -> Option<String> {
        let profile = self.profile.as_ref()?;
        let stacks = profile.stacks as f64;
        let of = |part: u64, all: f64| percent((part as f64 * 100.0 / all.max(1.0)).min(100.0));
        let per_second = profile.stacks_per_cpu_second;
        let mut parts = vec![match profile.stacks {
            1 => format!("1 stack at {per_second} per second"),
            _ => format!("{} stacks at {per_second} per second", count(stacks)),
        }];
        let ticks = self.total(Metric::Cpu).and_then(|cpu| cpu.change);
        let seconds = ticks.map(|ticks| ticks as f64 / self.system.ticks_per_second.max(1) as f64);
        if let Some(seconds) = seconds.filter(|seconds| *seconds > 0.0) {
            let expected = seconds * per_second as f64;
            parts.push(format!("{} of the CPU time", of(profile.stacks, expected)));
        }
        if profile.incomplete > 0 {
            parts.push(format!("{} incomplete", of(profile.incomplete, stacks)));
        }
        if profile.lost > 0 {
            let all = stacks + profile.lost as f64;
            parts.push(format!("{} lost", of(profile.lost, all)));
        }
        if profile.can_miss_callers {
            parts.push("callers can be missing".into());
        }
        Some(parts.join(" · "))
    }

    fn function_list(&self, width: usize) -> Vec<Line> {
        let (Some((shown, others)), Some(basis)) = (self.functions(MOST_FUNCTIONS), self.basis())
        else {
            return Vec::new();
        };
        let line = |style, name, figures| listed(style, name, FUNCTION_COLUMN, figures, width);
        let mut lines = vec![
            Line::default(),
            line(
                Style::Dim,
                FUNCTIONS.into(),
                FUNCTION_HEADS.map(String::from),
            ),
        ];
        for (name, figures) in shown {
            let name = fit(&escape(&name), FUNCTION_COLUMN);
            lines.push(line(Style::Plain, name, figures));
        }
        if let Some(others) = others {
            lines.push(line(Style::Plain, "Others".into(), [others, String::new()]));
        }
        lines.push(Line::new(Style::Dim, format!("  {basis}")));
        lines
    }

    /// The calls that took the longest, and all others together.
    fn call_rows(&self, most: usize) -> Option<Vec<CallRow>> {
        let calls = &self.system_calls.as_ref()?.calls;
        let row = |call: &Call| {
            let mut errors: Vec<_> = call.errors.iter().collect();
            errors.sort_by_key(|(_, count)| std::cmp::Reverse(**count));
            let errors = errors.into_iter();
            let errors = errors.map(|(name, times)| format!("{name} {}", count(*times as f64)));
            let figures = [
                count(call.calls as f64),
                count(call.failed() as f64),
                time(call.time_ns as f64),
            ];
            let errors = errors.collect::<Vec<_>>().join(", ");
            (call.name.clone(), figures, errors)
        };
        let (shown, rest) = calls.split_at(calls.len().min(most));
        let mut others = Call {
            name: "Others".into(),
            ..Call::default()
        };
        for call in rest {
            others.calls = others.calls.saturating_add(call.calls);
            others.time_ns = others.time_ns.saturating_add(call.time_ns);
            for (error, times) in &call.errors {
                let sum = others.errors.entry(error.clone()).or_default();
                *sum = sum.saturating_add(*times);
            }
        }
        let others = (!rest.is_empty()).then_some(&others);
        Some(shown.iter().chain(others).map(row).collect())
    }

    fn call_basis(&self) -> Option<String> {
        let SystemCalls {
            calls,
            without_time,
            has_32_bit_program,
            problem,
        } = self.system_calls.as_ref()?;
        let all: f64 = calls.iter().map(|call| call.calls as f64).sum();
        let mut parts = vec![match all {
            1.0 => "1 call".into(),
            _ => format!("{} calls", count(all)),
        }];
        if self.duration_ms > 0 && problem.is_none() {
            let per_second = all * 1000.0 / self.duration_ms as f64;
            parts.push(format!("{} per second", count(per_second)));
        }
        if *without_time > 0 {
            let share = *without_time as f64 * 100.0 / all.max(1.0);
            parts.push(format!("{} without a time", percent(share.min(100.0))));
        }
        if *has_32_bit_program {
            parts.push("names of 32-bit programs are wrong".into());
        }
        Some(parts.join(" · "))
    }

    fn call_list(&self, width: usize) -> Vec<Line> {
        let (Some(rows), Some(basis)) = (self.call_rows(MOST_CALLS), self.call_basis()) else {
            return Vec::new();
        };
        let heads = CALL_HEADS.map(String::from);
        let mut lines = vec![
            Line::default(),
            listed(Style::Dim, CALLS.into(), NAME_COLUMN, heads, width),
        ];
        for (name, figures, errors) in rows {
            let name = fit(&escape(&name), NAME_COLUMN);
            let mut line = listed(Style::Plain, name, NAME_COLUMN, figures, width);
            let room = width.saturating_sub(2 + NAME_COLUMN + 3 * COLUMN + 2);
            if room >= NARROWEST_CHART && !errors.is_empty() {
                line.add(Style::Dim, format!("  {}", fit(&escape(&errors), room)));
            }
            lines.push(line);
        }
        lines.push(Line::new(Style::Dim, format!("  {basis}")));
        lines
    }

    fn notes(&self, view: &View) -> Vec<(Style, String)> {
        let mut notes = Vec::new();
        let mut alert = |text: String| notes.push((Style::Alert, text));
        let saved = self.saved_utc.local(&view.tz, "%H:%M:%S");
        if !view.saved {
            alert("Not saved".into());
        }
        match self.state {
            State::Recording if view.running => {
                alert(format!("Still recording, last saved {saved}"))
            }
            State::Recording => alert(format!("Interrupted, last saved {saved}")),
            State::Incomplete => alert("Incomplete".into()),
            State::Complete => {}
        }
        let stop = self.stop.as_ref();
        match stop.map(|stop| (stop.reason, stop.exit)) {
            Some((StopReason::AccessLost, _)) => alert("Lost access to the process".into()),
            Some((StopReason::IdentityLost, _)) => alert("Lost track of the process".into()),
            Some((StopReason::AnalyzerError, _)) => alert("Stopped by an internal error".into()),
            Some((StopReason::TargetExited, exit)) => match exit {
                Some(Exit::Signal(signal)) => {
                    let name = signal_hook::low_level::signal_name(signal.into());
                    let name = name.map_or(format!("signal {signal}"), String::from);
                    alert(format!("Killed by {name}"));
                }
                Some(Exit::Code(0)) => notes.push((Style::Plain, "Exited with code 0".into())),
                Some(Exit::Code(code)) => alert(format!("Exited with code {code}")),
                Some(Exit::Missing(_)) | None => alert("Exited, cause unknown".into()),
            },
            _ => {}
        }

        let profile = self.profile.as_ref();
        if profile.is_some_and(|profile| profile.problem.is_some()) {
            notes.push((Style::Alert, "Profiling stopped early".into()));
        }
        let calls = self.system_calls.as_ref();
        if calls.is_some_and(|calls| calls.problem.is_some()) {
            notes.push((Style::Alert, "Tracing stopped early".into()));
        }

        let container = self.container.as_ref();
        let killed = container.map(|container| container.limits.oom_kills.value());
        match killed {
            None | Some(Some(0)) => {}
            Some(None) => {
                let unknown = "Out-of-memory kills not readable";
                notes.push((Style::Alert, unknown.into()));
            }
            Some(Some(killed)) => {
                let killed = plural(*killed, "process", "processes");
                notes.push((Style::Alert, format!("{killed} killed, out of memory")));
            }
        }

        notes.extend(self.findings().map(|text| (Style::Alert, text)));

        let mut note = |text: String| notes.push((Style::Plain, text));
        let samples = &self.samples;
        if samples.skipped > 0 {
            let skipped = plural(samples.skipped, "sample", "samples");
            note(format!("{skipped} skipped"));
        }
        if samples.dropped > 0 {
            let dropped = plural(samples.dropped, "sample", "samples");
            note(format!("{dropped} dropped"));
        }
        let gaps = self.gaps();
        if gaps.count > 0 {
            let count = plural(gaps.count, "gap", "gaps");
            note(format!("{count}, {} in total", length(gaps.total_ms)));
        }
        let gpu = self.gpu.as_ref();
        if gpu.is_some_and(|gpu| !gpu.answered && gpu.problem.is_some()) {
            note("GPU not readable".into());
        }
        let changes = self.events.iter().filter_map(|event| match event {
            Event::ProgramChange { at_ms, .. } => Some(clock(*at_ms)),
            _ => None,
        });
        let changes: Vec<_> = changes.collect();
        if let Some(latest) = changes.last() {
            let older = self.discarded.get("program_change").copied();
            match older.unwrap_or(0).saturating_add(changes.len() as u64) {
                1 => note(format!("Program changed at {latest}")),
                n => note(format!("Program changed {n} times, last at {latest}")),
            }
        }
        if self.asleep_ms > 0 {
            note(format!("Slept for {}", length(self.asleep_ms)));
        }
        if let Some(peak) = self.hidden_peak() {
            note(format!("Memory reached {} between samples", bytes(peak)));
        }
        let left_out = self.processes.as_ref().map_or(0, |found| found.left_out);
        if left_out > 0 {
            let why = match (self.analyzer.collector.is_some(), left_out) {
                (true, _) => "not readable",
                (false, 1) => "requires root",
                (false, _) => "require root",
            };
            let left_out = plural(left_out, "process", "processes");
            note(match container {
                Some(_) => format!("{left_out} {why}, included only in CPU and memory"),
                None => format!("{left_out} {why}, not included"),
            });
        }
        let children = self.children.running.as_ref();
        let children = children.and_then(|running| running.last);
        if let Some(children) = children.filter(|children| children.value.0 > 0.0) {
            let children = plural(children.value.0 as u64, "running child", "running children");
            note(format!("{children}, not included"));
        }
        // The host counts those in the container, too.
        let host = self.total(Metric::HostOomKills);
        let kills = host.filter(|_| killed.flatten().is_none());
        if let Some(kills) = kills.and_then(|kills| kills.change).filter(|n| *n > 0) {
            let kills = plural(kills, "out-of-memory kill", "out-of-memory kills");
            note(format!("Host: {kills}"));
        }
        notes
    }

    /// What the figures prove, without a guess about the cause.
    fn findings(&self) -> impl Iterator<Item = String> {
        let limits = self.container.as_ref().map(|container| &container.limits);
        let limited_ms = limits.and_then(|limits| limits.cpu_limited_ms);
        let limited = limited_ms.unwrap_or(0) as f64 * 100.0 / self.duration_ms.max(1) as f64;
        // Less than that cannot slow anything down noticeably.
        let limited = (limited >= 1.0).then(|| {
            let limited = percent(limited.min(100.0));
            format!("CPU limit reached {limited} of the time")
        });

        let highest = |metric| Some(self.total(metric)?.max?.value.0);
        let soft_limit = self.total(Metric::DescriptorLimit);
        let soft_limit = soft_limit.and_then(|limit| Some(limit.last?.value.0));
        // Some programs give up the right to open anything, with a limit of 0.
        let soft_limit = soft_limit.filter(|limit| *limit > 0.0 && !self.had_children());
        let is_full = highest(Metric::Descriptors)
            .zip(soft_limit)
            .is_some_and(|(open, limit)| open >= limit);
        let full = is_full.then(|| "Descriptors reached the soft limit".into());

        let mut grew: Vec<_> = ROWS
            .into_iter()
            .filter_map(|(label, metric, show)| Some((label, metric, show, self.growth(metric)?)))
            .collect();
        let has = |found: &[Metric]| grew.iter().any(|(_, metric, ..)| found.contains(metric));
        let (kinds, processes) = (has(&KINDS), has(&[Metric::Processes]));
        grew.retain(|(_, metric, ..)| match metric {
            Metric::Descriptors => !kinds,
            Metric::Threads => !processes,
            _ => true,
        });
        let grew = grew.into_iter().map(|(label, _, show, per_ms)| {
            let units = [("min", 6e4), ("h", 3.6e6), ("day", 8.64e7)];
            let unit = units.into_iter().find(|(_, ms)| per_ms * ms >= 1.0);
            let (unit, ms) = unit.unwrap_or(units[2]);
            format!(
                "{} kept growing, {}/{unit}",
                label.trim_start(),
                show(per_ms * ms)
            )
        });
        limited.into_iter().chain(full).chain(grew)
    }

    /// By how much per millisecond, if the lowest value rose in each of the last
    /// seven tenths of the recording or more. Unrelated values are in that order
    /// once in 5,040 times.
    fn growth(&self, metric: Metric) -> Option<f64> {
        const PARTS: usize = 10;
        const ENOUGH: usize = 7;
        if metric.is_counter() || metric == Metric::Gpu {
            return None;
        }
        let since_ms = match metric {
            // Another program, or the change from RSS to PSS, starts anew.
            Metric::Memory | Metric::Swap if self.container.is_none() => {
                let program = self.programs.last().map(|program| program.start_ms);
                let processes = self.processes.as_ref();
                let shared = processes.and_then(|processes| processes.pss_from_ms);
                program.max(shared).unwrap_or(0)
            }
            _ => 0,
        };
        let slots = self
            .timeline
            .iter()
            .filter(|slot| slot.start_ms >= since_ms);
        let slots: Vec<_> = slots
            .filter_map(|slot| {
                let SlotFigures(readings, lowest, ..) = slot.figures.get(metric.name())?;
                Some((slot.start_ms, *readings, lowest.as_ref()?.0))
            })
            .collect();
        let start = slots.first()?.0;
        let end = slots.last()?.0.saturating_add(self.slot_ms());
        let length = end.saturating_sub(start).max(1);
        let mut lowest = [f64::INFINITY; PARTS];
        for (at, _, value) in &slots {
            let part = at.saturating_sub(start).saturating_mul(PARTS as u64) / length;
            if let Some(part) = lowest.get_mut(part as usize) {
                *part = part.min(*value);
            }
        }
        let readings = slots.iter().map(|(_, readings, _)| *readings);
        let readings = readings.fold(0, u64::saturating_add);
        if readings < 2 * PARTS as u64 || lowest[PARTS - 1].is_infinite() {
            return None;
        }
        let steps = lowest.windows(2).rev();
        let steps = steps.take_while(|pair| pair[0] < pair[1]).count();
        let grew = lowest[PARTS - 1] - lowest[PARTS - 1 - steps];
        let grew_for = length as f64 * steps as f64 / PARTS as f64;
        (steps + 1 >= ENOUGH).then(|| grew / grew_for)
    }

    /// The kernel has such a peak only for each process by itself.
    fn hidden_peak(&self) -> Option<f64> {
        let processes = self.processes.as_ref();
        let is_sum = processes.is_some_and(|found| found.pss_from_ms.is_some());
        if is_sum || self.container.is_some() {
            return None;
        }
        let peaks = self.programs.iter().map(|program| &program.kernel_peak);
        let rose = peaks.filter(|peak| peak.rose == Some(true));
        let highest = rose.filter_map(|peak| peak.latest_bytes.value()).max()?;
        let sampled = self.total(Metric::Memory)?.max?.value.0;
        let peak = *highest as f64;
        (peak > sampled && bytes(peak) != bytes(sampled)).then_some(peak)
    }

    /// Metrics from one file fail together, so they count once.
    fn gaps(&self) -> Gaps {
        let mut seen = BTreeSet::new();
        let mut all = Gaps::default();
        for metric in METRICS {
            let found = self.coverage.metrics.get(metric.raw_name());
            let gaps = match metric {
                Metric::ChildrenCpu => Some(self.children.collected_cpu.gaps),
                _ => self.total(metric).map(|total| total.gaps),
            };
            if let Some(gaps) = gaps
                && found.is_some_and(|found| found.state != Access::Unavailable)
                && seen.insert(metric.source())
            {
                all.count = all.count.saturating_add(gaps.count);
                all.total_ms = all.total_ms.saturating_add(gaps.total_ms);
            }
        }
        all
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::timeline::Part;
    use crate::timeline::tests::{
        FAILED, add_container, add_group, exe, not_weighed, part, recorder, sample,
    };

    pub fn facts() -> Facts {
        Facts {
            target: Target {
                pid: 42,
                start_ticks: 7,
                boot_id: "boot".into(),
                started_utc: Utc(1_799_999_000_000),
                name: Reading::Value("target".into()),
                exe: Reading::missing(Reason::Failed),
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
            container: None,
            gpu: Gpu::default(),
            profile: None,
            system_calls: None,
        }
    }

    pub fn analyzer() -> Analyzer {
        Analyzer {
            pid: 1,
            start_ticks: 2,
            boot_id: "boot".into(),
            total: Use {
                cpu_ms: Figure(10.0),
                peak_memory_bytes: Reading::Value(5 << 20),
                report_bytes_written: 0,
            },
            peak_memory_is: None,
            collector: None,
            writer: None,
            gpu_reader: None,
            profiler: None,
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
            running: false,
            saved: true,
            columns: 80,
        }
    }

    fn print(lines: &[Line]) -> String {
        lines.iter().map(|line| line.text(false) + "\n").collect()
    }

    pub fn summary(report: &Report) -> String {
        print(&report.summary(&view()))
    }

    fn notes(report: &Report, view: &View) -> Vec<String> {
        let notes = report.notes(view);
        notes.into_iter().map(|(_, note)| note).collect()
    }

    fn row<'a>(text: &'a str, label: &str) -> &'a str {
        let mut lines = text.lines().map(str::trim);
        lines.find(|line| line.starts_with(label)).unwrap()
    }

    pub fn with(metric: Metric, readings: &[Reading<u64>]) -> Recorder {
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
            sample.readings.values[Metric::WriteBytes as usize] = FAILED;
            recorder.sample(sample).unwrap();
        }
        let exit = Some(Exit::Signal(11));
        let report = build(&recorder, Some((StopReason::TargetExited, exit)));
        let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        let expect = |pointer: &str, expected: serde_json::Value| {
            assert_eq!(json.pointer(pointer), Some(&expected), "{pointer}");
        };
        use serde_json::json;
        expect("/schema_version", json!(2));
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
            json!([0, null, null, null, null, null, 0, null, null, {"failed": 1}]),
        );
        expect("/recent/1/cpu_ticks", json!(1150));
        expect("/recent/1/write_bytes", json!({"missing": "failed"}));
        expect(
            "/totals/write_bytes_per_s/gaps",
            json!({"count": 1, "total_ms": 2000}),
        );
        expect(
            "/coverage/metrics/write_bytes",
            json!({"state": "unavailable", "missing": {"failed": 2}}),
        );
    }

    pub fn profiled() -> Report {
        let mut report = family();
        let burn: &[&str] = &["burn (/bin/demo)", "main (/bin/demo)", "_start (/bin/demo)"];
        let copy: &[&str] = &["copy ([kernel.kallsyms])", "main (/bin/demo)"];
        let text = [vec![burn; 9], vec![copy; 1]].concat();
        let mut profile = crate::profile::tests::profile(&crate::profile::tests::stacks(&text));
        profile.stacks_per_cpu_second = 99;
        report.profile = Some(profile);
        report
    }

    #[test]
    fn functions_are_listed_by_their_own_time() {
        let mut report = profiled();
        let text = summary(&report);
        let list = "
  CPU time per function                               own      total
  burn (demo)                                         90%        90%
  copy [kernel]                                       10%        10%
  10 stacks at 99 per second";
        assert!(text.contains(list), "{text}");
        assert!(text.contains(" · 10% incomplete\n"), "{text}");
        assert!(!text.contains("callers can be missing") && !text.contains("Profiling"));

        let profile = report.profile.as_mut().unwrap();
        (profile.lost, profile.others) = (10, 1);
        profile.can_miss_callers = true;
        profile.problem = Some("perf ended early".into());
        let text = summary(&report);
        assert!(
            text.contains(" · 50% lost · callers can be missing\n"),
            "{text}"
        );
        assert!(text.contains("\n  Profiling stopped early\n"), "{text}");
        let json = report.to_json();
        assert_eq!(Report::parse(json.as_bytes()).unwrap().to_json(), json);
        for width in [40, 66, 67, 200] {
            let list = report.function_list(width);
            for line in &list[..list.len() - 1] {
                assert!(line.width() <= width, "{width}: {}", line.text(false));
            }
        }
    }

    #[test]
    fn every_listed_part_is_present() {
        let mut recorder = with(Metric::ReadBytes, &[FAILED, FAILED]);
        add_group(&mut recorder, 0, 0, vec![part(42, 7, 0, 1)]);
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
            "samples/taken",
            "samples/skipped",
            "samples/dropped",
            "samples/late",
            "resolution/slot_ms",
            "resolution/interval_ms",
            "resolution/recent_from_ms",
            "host/timeline/0/available_bytes",
            "host/recent/0/oom_kills",
            "gpu/used",
            "children/collected_cpu/change",
            "processes/pss_from_ms",
            "processes/left_out",
            "processes/listed/0/pid",
            "processes/listed/0/start_ticks",
            "processes/listed/0/name",
            "processes/listed/0/first_ms",
            "processes/listed/0/last_ms",
            "processes/listed/0/cpu_percent/mean",
            "processes/listed/0/memory_bytes/max",
            "processes/listed/0/gpu_percent/mean",
            "processes/listed/0/gpu_memory_bytes/max",
            "processes/others/cpu_percent",
            "processes/others/memory_bytes",
            "processes/others/gpu_percent",
            "processes/others/gpu_memory_bytes",
            "timeline/0/start_utc",
            "recent/0/utc",
            "events",
            "discarded",
        ] {
            assert!(json.pointer(&format!("/{part}")).is_some(), "{part}");
        }
        let occasional = serde_json::to_value(build(&once_per_second(), None)).unwrap();
        for metric in METRICS {
            let json = match metric.is_occasional() {
                true => &occasional,
                false => &json,
            };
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
        assert_eq!(json["totals"]["read_bytes_per_s"]["missing"]["failed"], 2);
        assert!(json.pointer("/children/running").is_none());
    }

    #[test]
    fn a_report_survives_being_saved_and_opened() {
        let mut recorder = with(
            Metric::Memory,
            &[Reading::Value(100 << 20), FAILED, Reading::Value(1 << 20)],
        );
        add_group(
            &mut recorder,
            0,
            0,
            vec![part(42, 7, 0, 1), part(43, 8, 0, 1)],
        );
        let report = build(&recorder, Some((StopReason::Duration, None)));
        let json = report.to_json();
        let opened = Report::parse(json.as_bytes()).unwrap();
        assert_eq!(opened.to_json(), json);
        assert_eq!(summary(&opened), summary(&report));
    }

    #[test]
    fn a_lost_connection_leaves_an_incomplete_report() {
        let mut recorder = with(Metric::Memory, &[Reading::Value(1), Reading::Value(2)]);
        recorder.close(None);
        let report = build(&recorder, Some((StopReason::ConnectionLost, None)));
        assert_eq!(report.state, State::Incomplete);
        assert_eq!(notes(&report, &view()), ["Incomplete"]);
        let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        assert_eq!(json["stop"]["reason"], "connection_lost");
        assert_eq!(json["samples"]["dropped_at_end"], "unknown");
        let opened = Report::parse(report.to_json().as_bytes()).unwrap();
        assert_eq!(opened.samples.dropped_at_end, Some(Loss::Unknown));
    }

    #[test]
    fn the_use_of_two_processes_adds_up() {
        let used = |cpu_ms, peak_memory_bytes| Use {
            cpu_ms: Figure(cpu_ms),
            peak_memory_bytes,
            report_bytes_written: 7,
        };
        let both = used(1.5, Reading::Value(10)).plus(&used(2.0, Reading::Value(20)));
        assert_eq!(both.cpu_ms, Figure(3.5));
        assert_eq!(both.peak_memory_bytes, Reading::Value(30));
        assert_eq!(both.report_bytes_written, 14);
        let unknown = used(1.0, Reading::Value(10)).plus(&used(1.0, FAILED));
        assert_eq!(unknown.peak_memory_bytes, FAILED);
    }

    #[test]
    fn a_newer_format_is_refused_by_name() {
        let json = build(&with(Metric::Memory, &[FAILED]), None).to_json();
        let newer = json.replace("\"schema_version\":2", "\"schema_version\":3");
        let error = Report::parse(newer.as_bytes()).unwrap_err();
        assert!(
            error.contains("version 3") && error.contains("version 2"),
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
    fn a_report_with_refused_readings_still_opens() {
        let recorder = with(Metric::WriteBytes, &[FAILED, FAILED]);
        let json = build(&recorder, Some((StopReason::Duration, None))).to_json();
        let old = json
            .replace("\"failed\"", "\"denied\"")
            .replace("\"coverage\":{", "\"coverage\":{\"level\":\"partial\",");
        assert_eq!(
            old.matches("denied").count(),
            json.matches("\"failed\"").count()
        );
        assert!(old.contains("\"partial\""));
        let text = summary(&Report::parse(old.as_bytes()).unwrap());
        let figures: Vec<_> = row(&text, "Write").split_whitespace().collect();
        assert_eq!(figures, ["Write", "n/a", "n/a", "n/a"]);
        assert!(!text.contains("partial") && !text.contains("denied"));
    }

    #[test]
    fn the_summary_is_exactly_this() {
        let mut recorder = recorder();
        for (seq, rss, cpu, fds) in [
            (1, 0, 0, 5),
            (2, 50, 50, 5),
            (3, 100, 300, 5),
            (4, 25, 300, 5),
        ] {
            let mut sample = sample(seq, (seq - 1) * 1000);
            let mut set = |metric: Metric, value| {
                sample.readings.values[metric as usize] = Reading::Value(value);
            };
            set(Metric::Memory, rss << 20);
            set(Metric::Cpu, cpu);
            set(Metric::Descriptors, fds);
            set(Metric::DescriptorLimit, 1024);
            set(Metric::Files, 1);
            set(Metric::Sockets, seq);
            set(Metric::Pipes, 0);
            set(Metric::OtherDescriptors, 4 - seq);
            set(Metric::Gpu, 0);
            set(Metric::GpuMemory, 0);
            sample.readings.values[Metric::Swap as usize] = Reading::missing(Reason::Unsupported);
            recorder.sample(sample).unwrap();
        }
        let mut report = build(&recorder, Some((StopReason::Duration, None)));
        report.settings.label = Some("a label".into());
        let expected = "\
a label  target 42                                       15 Jan 2027 08:00 · 3 s

                    mean        max       last
  Processes            1          1          1
  CPU               100%       250%         0%  ·▂█▁
  Memory          44 MiB    100 MiB     25 MiB  ▁▅█▃
  Swap               n/a        n/a        n/a
  Threads              0          0          0
  Descriptors          5          5          5  soft limit 1,024
    Files              1          1          1
    Sockets          2.5          4          4  ▃▅▇█
    Pipes              0          0          0
    Other            1.5          3          0  █▆▃▁
  Read                 0          0          0
  Write                0          0          0
  GPU                 0%         0%         0%
  GPU memory           0          0          0
";
        assert_eq!(summary(&report), expected);
    }

    #[test]
    fn the_panel_has_the_same_rows() {
        let recorder = with(
            Metric::Memory,
            &[Reading::Value(1 << 20), FAILED, Reading::Value(4 << 20)],
        );
        let mut facts = facts();
        let text = print(&panel(&recorder, &facts, 2_500, 77));
        let labels: Vec<_> = text.lines().skip(2).map(|line| &line[2..13]).collect();
        let labels: Vec<_> = labels.iter().map(|label| label.trim()).collect();
        assert_eq!(labels, ROWS.map(|(label, ..)| label.trim()));
        assert!(text.lines().next().unwrap().starts_with("target 42 "));
        assert!(text.lines().next().unwrap().ends_with(" 0:00:02"));
        assert_eq!(row(&text, "Memory"), "Memory         4.0 MiB  ▃·█");
        assert_eq!(row(&text, "Swap"), "Swap                 0");
        facts.settings.duration_ms = Some(30_000);
        let text = print(&panel(&recorder, &facts, 2_500, 77));
        assert!(text.lines().next().unwrap().ends_with(" 0:00:02 / 0:00:30"));

        let missing = with(Metric::Memory, &[Reading::Value(1), FAILED]);
        let text = print(&panel(&missing, &facts, 1_000, 77));
        assert_eq!(row(&text, "Memory"), "Memory             n/a  █·");
        let cpu = [Reading::Value(1), Reading::Value(9), FAILED];
        let text = print(&panel(&with(Metric::Cpu, &cpu), &facts, 2_000, 77));
        assert_eq!(row(&text, "CPU"), "CPU                n/a  ·█·");
    }

    /// Samples every 100 ms for 2.5 s, where some metrics are read once per second.
    fn once_per_second() -> Recorder {
        let mut recorder = Recorder::new(7, 100, 100);
        for number in 0..25 {
            let mut sample = sample(number + 1, number * 100);
            let mut set = |metric: Metric, reading| {
                sample.readings.values[metric as usize] = reading;
            };
            match number {
                1 => set(Metric::Gpu, Reading::Value(50)),
                11 => set(Metric::Gpu, Reading::Value(100)),
                21 => set(Metric::Gpu, FAILED),
                _ => {}
            }
            if let 1 | 11 | 21 = number {
                set(Metric::GpuMemory, Reading::Value(768 << 20));
                for kind in crate::timeline::KINDS {
                    set(kind, Reading::Value(number));
                }
            }
            recorder.sample(sample).unwrap();
        }
        recorder
    }

    #[test]
    fn a_chart_step_without_a_due_reading_looks_like_the_one_before() {
        let recorder = once_per_second();
        let text = summary(&build(&recorder, Some((StopReason::Duration, None))));
        let expected = "
  GPU                75%       100%       100%  ·▅▅▅▅▅▅▅▅▅▅██████████····
  GPU memory     768 MiB    768 MiB    768 MiB

  1 gap, ";
        assert!(text.contains(expected), "{text}");
        let expected = "Sockets          8.5         21         21  ·▁▁▁▁▁▁▁▁▁▁▅▅▅▅▅▅▅▅▅▅████";
        assert_eq!(row(&text, "Sockets"), expected);

        let text = print(&panel(&recorder, &facts(), 2_400, 77));
        assert_eq!(row(&text, "GPU memory"), "GPU memory     768 MiB");
        let expected = "GPU                n/a  ·▅▅▅▅▅▅▅▅▅▅██████████····";
        assert_eq!(row(&text, "GPU  "), expected);
    }

    #[test]
    fn a_card_that_cannot_be_read_has_a_note() {
        let mut report = build(&recorder_with_one_sample(), None);
        let gpu = |answered, problem: Option<&str>| {
            Some(Gpu {
                used: Reading::Value(true),
                answered,
                problem: problem.map(String::from),
                ..Gpu::default()
            })
        };
        let note = String::from("GPU not readable");
        for (answered, problem, expected) in [
            (false, None, false),
            (false, Some("why"), true),
            (true, Some("why"), false),
        ] {
            report.gpu = gpu(answered, problem);
            assert_eq!(notes(&report, &view()).contains(&note), expected);
        }
    }

    #[test]
    fn a_report_from_before_the_later_rows_still_opens() {
        let report = build(&recorder_with_one_sample(), None);
        let mut json = serde_json::to_value(&report).unwrap();
        for part in ["gpu", "processes"] {
            json.as_object_mut().unwrap().remove(part).unwrap();
        }
        assert!(!json.to_string().contains("gpu") && !json.to_string().contains("sockets"));
        let opened = Report::parse(json.to_string().as_bytes()).unwrap();
        assert!(opened.gpu.is_none());
        let text = summary(&opened);
        assert_eq!(text, summary(&report));
        let page = |report: &Report| report.page_in(TimeZone::UTC, false);
        assert_eq!(page(&opened), page(&report));
        for label in ["Files", "Sockets", "Pipes", "Other", "GPU  ", "GPU memory"] {
            assert!(row(&text, label).ends_with(" n/a        n/a        n/a"));
        }
        assert_eq!(serde_json::to_value(&opened).unwrap(), json);
    }

    /// Version 1 had another name for memory, and children beside the figures.
    #[test]
    fn a_report_from_before_child_processes_still_opens() {
        let report = build(&recorder_with_one_sample(), None);
        let mut json = serde_json::to_value(&report).unwrap();
        json["schema_version"] = 1.into();
        json.as_object_mut().unwrap().remove("processes").unwrap();
        json["children"]["running"] = json["totals"]["threads"].clone();
        json["children"]["running"]["last"]["value"] = 2.into();
        json["children"]["names"] = serde_json::json!([{"pid": 43, "name": "kid"}]);
        json["children"]["last_check_ms"] = 0.into();
        for map in ["/totals", "/coverage/metrics", "/timeline/0", "/recent/0"] {
            let map = json.pointer_mut(map).unwrap().as_object_mut().unwrap();
            map.remove("processes").unwrap();
        }
        let old = json
            .to_string()
            .replace("\"memory_bytes\"", "\"rss_bytes\"");
        assert!(old.contains("\"rss_bytes\"") && !old.contains("processes"));
        let opened = Report::parse(old.as_bytes()).unwrap();
        assert!(
            opened
                .page_in(TimeZone::UTC, false)
                .contains("<td>1.0 MiB</td>")
        );
        let table = compare(&opened, &report, &TimeZone::UTC).join("\n");
        assert!(row(&table, "Memory").starts_with("Memory         1.0 MiB    1.0 MiB "));
        let text = summary(&opened);
        assert!(row(&text, "Memory").ends_with(" 1.0 MiB    1.0 MiB    1.0 MiB"));
        assert!(row(&text, "Processes").ends_with(" n/a        n/a        n/a"));
        assert!(text.contains("\n  2 running children, not included\n"));
        assert!(!text.contains("Mean per process"));
    }

    pub fn family() -> Report {
        let mut recorder = recorder();
        let gib = 1 << 30;
        let parts = |cpu: u64| {
            let child =
                |pid: u32| part(pid, 8, cpu * u64::from(pid - 42), u64::from(pid) * gib / 8);
            std::iter::once(part(42, 7, 0, gib))
                .chain((43..49).map(child))
                .collect()
        };
        for step in 0..3 {
            add_group(&mut recorder, step * 30, 0, parts(step));
        }
        build(&recorder, Some((StopReason::Interrupt, None)))
    }

    #[test]
    fn the_list_adds_up_to_the_rows() {
        let text = summary(&family());
        let expected = "
  Processes            7          7          7
  CPU                30%        30%        30%
  Memory          35 GiB     35 GiB     35 GiB
";
        assert!(text.contains(expected), "{text}");
        let expected = "
  Mean per process              CPU     Memory        GPU GPU memory
  process 42 42                  0%    1.0 GiB        n/a        n/a
  process 48 48                  6%    6.0 GiB        n/a        n/a
  process 47 47                  5%    5.9 GiB        n/a        n/a
  process 46 46                  4%    5.8 GiB        n/a        n/a
  process 45 45                  3%    5.6 GiB        n/a        n/a
  Others                        12%     11 GiB        n/a        n/a
";
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("soft limit"));

        // The work of a child that no sample saw.
        let mut recorder = recorder();
        for ticks in [0, 0, 60] {
            add_group(&mut recorder, ticks, 0, vec![part(42, 7, 0, 1 << 20)]);
        }
        let text = summary(&build(&recorder, None));
        let expected = "
  process 42 42                  0%    1.0 MiB        n/a        n/a
  Others                        30%          0        n/a        n/a
";
        assert!(text.contains(expected), "{text}");
    }

    #[test]
    fn a_container_has_its_name_and_limits() {
        const MIB: u64 = 1 << 20;
        let mut recorder = recorder();
        let weighed = vec![part(42, 7, 0, 90 * MIB), part(50, 8, 0, 30 * MIB)];
        let later = vec![
            not_weighed(part(42, 7, 10, 0)),
            not_weighed(part(51, 9, 0, 0)),
        ];
        add_container(&mut recorder, 0, 200 * MIB, weighed, 1);
        add_container(&mut recorder, 50, 400 * MIB, later, 3);
        let mut report = build(&recorder, None);
        let is = docker::Container {
            id: "ab".repeat(32),
            name: "shop-db".into(),
            image: "postgres:17".into(),
        };
        report.container = Some(container(is.clone(), &recorder));
        let text = summary(&report);
        assert!(text.starts_with("shop-db  target 42   "), "{text}");
        let expected = "
  CPU                50%        50%        50%  limit 200%
  Memory         300 MiB    400 MiB    400 MiB  ▅█  limit 512 MiB
";
        assert!(text.contains(expected), "{text}");
        let expected = "
  process 42 42                 10%     90 MiB        n/a        n/a
  process 50 50                  0%     15 MiB        n/a        n/a
  process 51 51                  0%        n/a        n/a        n/a
  Others                        40%    195 MiB        n/a        n/a
";
        assert!(text.contains(expected), "{text}");
        assert!(text.contains("\n  2 processes killed, out of memory\n"));

        report.processes.as_mut().unwrap().left_out = 1;
        let found = notes(&report, &view());
        let left_out = "1 process requires root, included only in CPU and memory";
        assert!(found.iter().any(|note| note == left_out), "{found:?}");

        let mut facts = facts();
        facts.settings.label = Some("a label".into());
        facts.container = Some(is.clone());
        let text = print(&panel(&recorder, &facts, 1_500, 77));
        assert!(text.starts_with("a label  shop-db  target 42 "), "{text}");
        assert!(row(&text, "CPU").ends_with("  limit 200%"));
        assert!(row(&text, "Memory").ends_with("  limit 512 MiB"));
        let narrow = print(&panel(&recorder, &facts, 1_500, 25));
        assert!(
            narrow.starts_with("a la…  shop-db  target 42\n"),
            "{narrow}"
        );

        let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        let expected = serde_json::json!({
            "id": is.id, "name": "shop-db", "image": "postgres:17",
            "memory_limit_bytes": 536_870_912, "cpu_limit_percent": 200.0, "oom_kills": 2,
        });
        assert_eq!(json["container"], expected);
        let mut opened = Report::parse(report.to_json().as_bytes()).unwrap();
        assert_eq!(summary(&opened), summary(&report));

        let limits = &mut opened.container.as_mut().unwrap().limits;
        limits.cpu_limit_percent = Reading::Value(None);
        limits.memory_limit_bytes = Reading::missing(Reason::Failed);
        let text = summary(&Report::parse(opened.to_json().as_bytes()).unwrap());
        assert!(row(&text, "CPU").ends_with("  50%"), "{text}");
        assert!(row(&text, "Memory").ends_with("  limit n/a"), "{text}");
    }

    #[test]
    fn a_container_has_no_notes_about_its_host() {
        let mut recorder = recorder();
        for kills in 0..2 {
            add_container(&mut recorder, 0, 1, Vec::new(), kills);
        }
        let mut report = build(&recorder, None);
        let change = |report: &mut Report| {
            let host = report.host.totals.get_mut("oom_kills_per_s").unwrap();
            host.change = Some(1);
        };
        change(&mut report);
        assert_eq!(
            notes(&report, &view()).last().unwrap(),
            "Host: 1 out-of-memory kill"
        );
        report.container = Some(container(docker::Container::default(), &recorder));
        assert_eq!(
            notes(&report, &view()).last().unwrap(),
            "1 process killed, out of memory"
        );

        recorder.count_kills(Reading::Value(0));
        recorder.count_kills(Reading::missing(Reason::Failed));
        report.container = Some(container(docker::Container::default(), &recorder));
        let found = notes(&report, &view());
        let expected = [
            "Out-of-memory kills not readable",
            "Host: 1 out-of-memory kill",
        ];
        assert_eq!(found[found.len() - 2..], expected);
    }

    fn found(metric: Metric, readings: impl IntoIterator<Item = u64>) -> Vec<String> {
        let readings: Vec<_> = readings.into_iter().map(Reading::Value).collect();
        let report = build(&with(metric, &readings), None);
        report.findings().collect()
    }

    #[test]
    fn only_steady_growth_is_a_finding() {
        const MIB: u64 = 1 << 20;
        let grew = ["Sockets kept growing, 60/min"];
        assert_eq!(found(Metric::Sockets, 0..40), grew);
        let late = |start: u64| (0..40).map(move |n: u64| n.saturating_sub(start));
        assert_eq!(found(Metric::Sockets, late(11)).len(), 1);
        assert_eq!(found(Metric::Sockets, late(16)).len(), 0);
        // A garbage collector lets the memory fall again and again.
        let sawtooth = |n: u64| (n / 4 * 10 + n % 4 * 50) * MIB;
        let grew = ["Memory kept growing, 150 MiB/min"];
        assert_eq!(found(Metric::Memory, (0..40).map(sawtooth)), grew);

        let nothing: [Vec<u64>; 7] = [
            vec![5; 40],
            (0..40).rev().collect(),
            (0..40).map(|n| n.min(30)).collect(),
            (0..40).map(|n| n % 20).collect(),
            (0..40).map(|n| n * 7919 % 101).collect(),
            (0..40).map(|n| n / 5).collect(),
            (0..19).collect(),
        ];
        for readings in nothing {
            assert!(
                found(Metric::Sockets, readings.clone()).is_empty(),
                "{readings:?}"
            );
        }
        assert!(found(Metric::Cpu, (0..40).map(|n| n * n)).is_empty());
    }

    #[test]
    fn growth_needs_readings_in_every_part() {
        let mut readings: Vec<_> = (0..40).map(Reading::Value).collect();
        readings[21] = FAILED;
        let one = build(&with(Metric::Sockets, &readings), None);
        assert_eq!(one.findings().count(), 1);
        readings[20..24].fill(FAILED);
        let part = build(&with(Metric::Sockets, &readings), None);
        assert_eq!(part.findings().count(), 0);
    }

    #[test]
    fn a_damaged_report_has_no_growth() {
        let readings: Vec<_> = (0..40).map(Reading::Value).collect();
        let mut report = build(&with(Metric::Sockets, &readings), None);
        report.timeline.reverse();
        report.timeline[20].start_ms = u64::MAX;
        assert_eq!(report.findings().count(), 0);
    }

    #[test]
    fn slow_growth_has_a_longer_unit() {
        let readings: Vec<_> = (0..40).map(Reading::Value).collect();
        let recorder = with(Metric::Sockets, &readings);
        for (width_ms, pace) in [(60_000, "1/min"), (120_000, "30/h")] {
            let mut report = build(&recorder, None);
            for slot in &mut report.timeline {
                slot.start_ms *= width_ms / 1000;
            }
            report.resolution.slot_ms = width_ms;
            let expected = format!("Sockets kept growing, {pace}");
            assert_eq!(report.findings().collect::<Vec<_>>(), [expected]);
        }
    }

    #[test]
    fn growth_is_said_once() {
        let mut recorder = recorder();
        for n in 0..40 {
            let mut sample = sample(n + 1, n * 1000);
            let mut set = |metric: Metric, value| {
                sample.readings.values[metric as usize] = Reading::Value(value);
            };
            set(Metric::Processes, n + 1);
            set(Metric::Threads, 3 * n);
            set(Metric::Descriptors, 2 * n);
            set(Metric::OtherDescriptors, n);
            recorder.sample(sample).unwrap();
        }
        let report = build(&recorder, Some((StopReason::Interrupt, None)));
        let expected = [
            "Processes kept growing, 60/min",
            "Other kept growing, 60/min",
        ];
        assert_eq!(report.findings().collect::<Vec<_>>(), expected);
        assert!(summary(&report).ends_with(&format!("\n\n  {}\n  {}\n", expected[0], expected[1])));
    }

    #[test]
    fn a_change_of_what_memory_means_is_not_growth() {
        let mut recorder = with(
            Metric::Memory,
            &(0..40).map(Reading::Value).collect::<Vec<_>>(),
        );
        recorder.pss_from_ms = Some(25_000);
        assert_eq!(build(&recorder, None).findings().count(), 0);
        recorder.pss_from_ms = Some(15_000);
        assert_eq!(build(&recorder, None).findings().count(), 1);
    }

    #[test]
    fn a_reached_limit_is_a_finding() {
        let with_limit = |open, limit| {
            let mut recorder = recorder();
            let mut sample = sample(1, 0);
            sample.readings.values[Metric::Descriptors as usize] = Reading::Value(open);
            sample.readings.values[Metric::DescriptorLimit as usize] = Reading::Value(limit);
            recorder.sample(sample).unwrap();
            build(&recorder, None).findings().collect::<Vec<_>>()
        };
        let full = ["Descriptors reached the soft limit"];
        assert_eq!(with_limit(1024, 1024), full);
        assert_eq!(with_limit(9, 5), full);
        assert!(with_limit(1023, 1024).is_empty());
        assert!(with_limit(3, 0).is_empty());

        let mut recorder = recorder();
        for n in 0..11 {
            add_container(&mut recorder, 0, 1, Vec::new(), 0);
            let limits = recorder.limits.as_mut().unwrap();
            limits.cpu_limited_ms = Some(n);
        }
        let mut report = build(&recorder, None);
        report.container = Some(container(docker::Container::default(), &recorder));
        for (limited_ms, expected) in [
            (None, None),
            (Some(99), None),
            (Some(3_400), Some("CPU limit reached 34% of the time")),
            (Some(10_100), Some("CPU limit reached 100% of the time")),
        ] {
            report.container.as_mut().unwrap().limits.cpu_limited_ms = limited_ms;
            let found: Vec<_> = report.findings().collect();
            assert_eq!(found, Vec::from_iter(expected), "{limited_ms:?}");
        }
    }

    #[test]
    fn a_program_without_children_has_no_list() {
        let mut recorder = recorder();
        for ticks in [0, 50, 60] {
            add_group(&mut recorder, ticks, 0, vec![part(42, 7, ticks, 1 << 20)]);
        }
        let text = summary(&build(&recorder, None));
        assert!(!text.contains("Mean per process") && !text.contains("Others"));
        assert!(text.contains("  soft limit 0\n"), "{text}");
    }

    #[test]
    fn a_hundred_processes_are_saved_and_the_rest_is_added_up() {
        let mut recorder = recorder();
        for step in 0..2 {
            let child = |i: u32| part(100 + i, 8, step * u64::from(i), u64::from(i) * 10);
            let children = (1..120).map(child);
            let chosen = part(42, 7, 0, 1000);
            let parts = std::iter::once(chosen).chain(children).collect();
            add_group(&mut recorder, step * 7140, 0, parts);
        }
        let processes = build(&recorder, None).processes.unwrap();
        let pids: Vec<_> = processes.listed.iter().map(|process| process.pid).collect();
        assert_eq!((pids.len(), pids[0]), (100, 42));
        assert!(pids[1..].iter().rev().copied().eq(121..220));
        // Those that used 1 to 20 percent.
        assert_eq!(processes.others["cpu_percent"], Some(Figure(210.0)));
        assert_eq!(processes.others["memory_bytes"], Some(Figure(2100.0)));
    }

    fn recorder_with_one_sample() -> Recorder {
        with(Metric::Memory, &[Reading::Value(1 << 20)])
    }

    #[test]
    fn a_chart_keeps_the_highest_value_of_a_step() {
        let mut slots = vec![Some(1.0); 600];
        slots[299] = Some(80.0);
        slots[450] = None;
        let chart = draw(&slots, 60);
        assert_eq!(chart.chars().count(), 60);
        assert_eq!(chart.chars().filter(|c| *c == '█').count(), 1);
        assert_eq!(chart.chars().nth(29), Some('█'));
        assert!(!chart.contains('·'));
        assert_eq!(draw(&slots, 600).chars().nth(450), Some('·'));
        assert_eq!(draw(&[Some(50.0), Some(100.0), Some(0.0)], 60), "▅█▁");
        assert_eq!(draw(&[Some(0.0), None], 60), "▁·");
    }

    #[test]
    fn every_width_keeps_the_figures() {
        let mut recorder = recorder();
        for seq in 1..=300 {
            let mut sample = sample(seq, (seq - 1) * 1000);
            for metric in METRICS {
                let step = match metric {
                    Metric::Threads | Metric::Descriptors => seq * 3_000,
                    _ if crate::timeline::KINDS.contains(&metric) => seq * 3_000,
                    Metric::DescriptorLimit => 1024,
                    Metric::Processes => 9,
                    Metric::Gpu => seq,
                    _ => seq * seq * 77_777,
                };
                sample.readings.values[metric as usize] = Reading::Value(step);
            }
            let child = |pid: u32| part(4_000_000 + pid, 8, seq * 100, seq * 77_777);
            sample.group.parts = (0..9).map(child).collect();
            recorder.sample(sample).unwrap();
        }
        let mut facts = facts();
        facts.settings.label = Some("長い名前 ".repeat(30));
        let mut report = build(&recorder, None);
        report.settings.label = facts.settings.label.clone();
        let mut charts = Vec::new();
        for columns in [40, 80, 200] {
            let view = View { columns, ..view() };
            let lines = report.summary(&view);
            assert!(
                lines.iter().all(|line| line.width() <= columns),
                "{columns}: {}",
                print(&lines)
            );
            let text = print(&lines);
            for (label, metric, show) in ROWS {
                let total = report.total(metric).unwrap();
                for figure in [
                    total.mean,
                    total.max.map(|at| at.value),
                    total.last.map(|at| at.value),
                ] {
                    let figure = show(figure.unwrap().0);
                    assert!(
                        row(&text, label.trim()).contains(&figure),
                        "{columns}: {figure}\n{text}"
                    );
                }
            }
            charts.push(
                row(&text, "CPU")
                    .matches(['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'])
                    .count(),
            );
            let lines = panel(&recorder, &facts, 299_000, columns);
            assert!(
                lines.iter().all(|line| line.width() <= columns),
                "{columns}"
            );
        }
        assert!(
            charts[0] == 0 && charts[1] >= 8 && charts[1] < charts[2],
            "{charts:?}"
        );
        for columns in 0..40 {
            assert!(!panel(&recorder, &facts, 0, columns).is_empty());
        }

        let limit = report.totals.get_mut("descriptor_soft_limit").unwrap();
        limit.last.as_mut().unwrap().value = Figure(1_073_741_816.0);
        let processes = report.totals.get_mut("processes").unwrap();
        processes.max.as_mut().unwrap().value = Figure(1.0);
        let text = summary(&report);
        assert!(text.contains("\n    soft limit 1,073,741,816\n"), "{text}");
        assert!(row(&text, "CPU").contains('█'), "{text}");
    }

    #[test]
    fn color_changes_nothing_but_color() {
        let line = Line(vec![
            (Style::Alert, "a\x1b[2Jb".into()),
            (Style::Plain, "c".into()),
        ]);
        assert_eq!(line.text(false), r"a\u{1b}[2Jbc");
        assert_eq!(line.text(true), "\x1b[31ma\\u{1b}[2Jb\x1b[0mc");
    }

    #[test]
    fn a_recording_without_events_has_no_notes() {
        let report = build(
            &with(Metric::Memory, &[Reading::Value(1), Reading::Value(2)]),
            Some((StopReason::Interrupt, None)),
        );
        assert!(notes(&report, &view()).is_empty());
        assert!(
            summary(&report)
                .lines()
                .last()
                .unwrap()
                .starts_with("  GPU memory")
        );
    }

    #[test]
    fn failed_readings_are_one_note() {
        let (value, end) = (Reading::Value(100), Some((StopReason::Interrupt, None)));
        let once = with(Metric::Memory, &[value.clone(), FAILED, value.clone()]);
        assert_eq!(notes(&build(&once, end), &view()), ["1 gap, 1 s in total"]);

        let mut recorder = recorder();
        for seq in 1..=5 {
            let mut sample = sample(seq, (seq - 1) * 1000);
            for metric in [
                Metric::ReadBytes,
                Metric::WriteBytes,
                Metric::CancelledWriteBytes,
            ] {
                if seq % 2 == 0 {
                    sample.readings.values[metric as usize] = FAILED;
                }
            }
            recorder.sample(sample).unwrap();
        }
        assert_eq!(
            notes(&build(&recorder, end), &view()),
            ["2 gaps, 2 s in total"]
        );

        let never = build(&with(Metric::Memory, &[FAILED, FAILED]), end);
        assert!(notes(&never, &view()).is_empty());
    }

    #[test]
    fn the_resolution_follows_from_the_tick_rate() {
        assert_eq!(cpu_resolution(250, 1000).0, 0.4);
        assert_eq!(cpu_resolution(100, 1000).0, 1.0);
        assert_eq!(cpu_resolution(100, 100).0, 10.0);
    }

    #[test]
    fn f7_states_its_time_resolution() {
        let mut recorder = recorder();
        for i in 0..28_800 {
            recorder.sample(sample(i + 1, i * 1000)).unwrap();
        }
        let report = build(&recorder, Some((StopReason::Interrupt, None)));
        let resolution = &report.resolution;
        assert_eq!((resolution.slot_ms, resolution.interval_ms), (64_000, 1000));
        assert_eq!(resolution.recent_from_ms, (28_800 - 600) * 1000);
        assert_eq!((report.timeline.len(), report.recent.len()), (450, 600));
    }

    #[test]
    fn host_kills_are_never_connected_to_the_exit() {
        let recorder = with(
            Metric::HostOomKills,
            &[Reading::Value(1), Reading::Value(2)],
        );
        let stop = Some((StopReason::TargetExited, Some(Exit::Signal(9))));
        let notes = notes(&build(&recorder, stop), &view());
        assert_eq!(notes, ["Killed by SIGKILL", "Host: 1 out-of-memory kill"]);
    }

    #[test]
    fn every_ending_has_its_own_words() {
        use crate::linux::NoExit;
        let recorder = with(Metric::Memory, &[Reading::Value(1)]);
        let ended = |reason, exit| notes(&build(&recorder, Some((reason, exit))), &view());
        let exited = |exit| ended(StopReason::TargetExited, Some(exit));
        assert_eq!(exited(Exit::Signal(11)), ["Killed by SIGSEGV"]);
        assert_eq!(exited(Exit::Signal(64)), ["Killed by signal 64"]);
        assert_eq!(exited(Exit::Code(1)), ["Exited with code 1"]);
        assert_eq!(exited(Exit::Code(0)), ["Exited with code 0"]);
        for why in [
            NoExit::Unsupported,
            NoExit::Timeout,
            NoExit::Denied,
            NoExit::Failed,
        ] {
            assert_eq!(exited(Exit::Missing(why)), ["Exited, cause unknown"]);
        }
        for (reason, note) in [
            (StopReason::AccessLost, "Lost access to the process"),
            (StopReason::IdentityLost, "Lost track of the process"),
            (StopReason::AnalyzerError, "Stopped by an internal error"),
        ] {
            assert_eq!(ended(reason, None), [note]);
        }
        for reason in [
            StopReason::Duration,
            StopReason::Interrupt,
            StopReason::Terminate,
            StopReason::Hangup,
        ] {
            assert!(ended(reason, None).is_empty());
        }
    }

    #[test]
    fn every_other_case_has_its_note() {
        let mut recorder = with(
            Metric::Memory,
            &[Reading::Value(10 << 20), Reading::Value(20 << 20)],
        );
        let leave_out = |recorder: &mut Recorder, left_out| {
            let mut sample = sample(recorder.taken + 1, recorder.taken * 1000);
            sample.readings.values[Metric::Memory as usize] = Reading::Value(1);
            sample.group.left_out = left_out;
            recorder.sample(sample).unwrap();
        };
        leave_out(&mut recorder, 1);
        let end = Some((StopReason::Interrupt, None));
        assert_eq!(
            notes(&build(&recorder, end), &view()),
            ["1 process requires root, not included"]
        );
        leave_out(&mut recorder, 3);
        leave_out(&mut recorder, 0);
        let mut report = build(&recorder, end);
        report.samples.skipped = 2;
        report.samples.dropped = 1;
        report.asleep_ms = 35 * 60_000;
        report.programs[0].kernel_peak.rose = Some(true);
        report.programs[0].kernel_peak.latest_bytes = Reading::Value(411 << 20);
        assert_eq!(
            notes(&report, &view()),
            [
                "2 samples skipped",
                "1 sample dropped",
                "Slept for 35 min",
                "Memory reached 411 MiB between samples",
                "3 processes require root, not included",
            ]
        );
        report.analyzer.collector = Some(report.analyzer.total.clone());
        let last = notes(&report, &view()).pop().unwrap();
        assert_eq!(last, "3 processes not readable, not included");
        report.analyzer.collector = None;
        report.programs[0].kernel_peak.rose = Some(false);
        assert!(!summary(&report).contains("Memory reached"));
        report.programs[0].kernel_peak.rose = Some(true);
        report.programs[0].kernel_peak.latest_bytes = Reading::Value(20 << 20);
        assert!(!summary(&report).contains("Memory reached"));

        let unsaved = View {
            saved: false,
            ..view()
        };
        assert_eq!(notes(&report, &unsaved)[0], "Not saved");
        report.state = State::Incomplete;
        assert_eq!(notes(&report, &view())[0], "Incomplete");
    }

    #[test]
    fn a_report_without_its_writer_is_interrupted() {
        let report = build(&with(Metric::Memory, &[Reading::Value(1)]), None);
        assert_eq!(report.state_text(true), "recording");
        assert_eq!(report.state_text(false), "interrupted");
        assert_eq!(
            notes(&report, &view()),
            ["Interrupted, last saved 08:00:00"]
        );
        let live = View {
            running: true,
            ..view()
        };
        assert_eq!(
            notes(&report, &live),
            ["Still recording, last saved 08:00:00"]
        );
    }

    #[test]
    fn a_program_change_shows_two_sets_of_memory_figures() {
        let mut recorder = recorder();
        for (seq, inode, rss) in [(1, 1, 312), (2, 1, 300), (3, 2, 2), (4, 2, 4)] {
            let mut sample = sample(seq, (seq - 1) * 1000);
            sample.readings.exe = exe(inode);
            sample.readings.values[Metric::Memory as usize] = Reading::Value(rss << 20);
            sample.readings.values[Metric::PeakRss as usize] = Reading::Value(rss << 20);
            recorder.sample(sample).unwrap();
        }
        let mut report = build(&recorder, Some((StopReason::Interrupt, None)));
        assert_eq!(report.programs.len(), 2);
        let highest = |i: usize| report.programs[i].memory_bytes.max.unwrap().value.0;
        assert_eq!(
            [highest(0), highest(1)],
            [f64::from(312 << 20), f64::from(4 << 20)]
        );
        assert_eq!(notes(&report, &view()), ["Program changed at 0:00:02"]);
        report.discarded.insert("program_change".into(), 4);
        assert_eq!(
            notes(&report, &view()),
            ["Program changed 5 times, last at 0:00:02"]
        );
    }

    #[test]
    fn hostile_text_is_printed_harmlessly() {
        let hostile = "a\x1b[2J\nFAKE  row)\u{202e}\u{2066}\u{9b}b";
        let safe = r"a\u{1b}[2J\nFAKE  row)\u{202e}\u{2066}\u{9b}b";
        assert_eq!(escape(hostile), safe);

        let mut recorder = with(Metric::Memory, &[FAILED]);
        let name = Some(hostile.into());
        let named = Part {
            name,
            ..part(43, 8, 0, 1)
        };
        add_group(&mut recorder, 0, 0, vec![part(42, 7, 0, 1), named]);
        let mut report = build(&recorder, None);
        report.settings.label = Some(hostile.into());
        report.target.name = Reading::Value(hostile.into());
        let view = View {
            columns: 100,
            ..view()
        };
        let lines = report.summary(&view);
        let printed: Vec<_> = lines.iter().map(|line| line.text(false)).collect();
        assert!(printed.iter().all(|line| !line.contains(is_deceptive)));
        assert!(printed[0].starts_with(safe));
        assert!(
            printed
                .iter()
                .any(|line| line.contains(r"a\u{1b}[2J\nFAKE  … 43"))
        );

        let json = report.to_json();
        assert!(!json.trim_end().contains(is_deceptive));
        let same: Report = Report::parse(json.as_bytes()).unwrap();
        assert_eq!(same.settings.label.as_deref(), Some(hostile));
        let raw = "{\r\t\"label\":\"\u{202e}\u{9b}\"}";
        assert_eq!(escape_json(raw), "{  \"label\":\"\\u202e\\u009b\"}");
    }

    #[test]
    fn system_calls_are_listed_by_their_time() {
        let mut report = family();
        report.system_calls = Some(crate::trace::tests::system_calls());
        report.duration_ms = 5000;
        let text = summary(&report);
        let list = "
  System calls                calls     failed       time
  clock_nanosleep               100          0     106 ms
  openat                      1,003      1,002     2.4 ms  ENOENT 1,000, EACCES…
  read                        1,001          0     620 µs
  number 999                      1          0          0
  2,105 calls · 421 per second\n";
        assert!(text.contains(list), "{text}");
        assert!(!text.contains("Tracing"));

        let calls = report.system_calls.as_mut().unwrap();
        for number in 0..8 {
            calls.calls.push(crate::trace::Call {
                name: format!("rare{number}"),
                calls: 2,
                time_ns: 1_000,
                errors: BTreeMap::from([("EINTR".into(), 1)]),
            });
        }
        (calls.without_time, calls.has_32_bit_program) = (1060, true);
        calls.problem = Some("cannot read".into());
        let text = summary(&report);
        let others = "\n  Others                          4          2       2 µs  EINTR 2\n";
        assert!(text.contains(others), "{text}");
        let basis = "\n  2,121 calls · 50% without a time · names of 32-bit programs are wrong\n";
        assert!(text.contains(basis), "{text}");
        assert!(text.contains("\n  Tracing stopped early\n"), "{text}");
        let json = report.to_json();
        assert_eq!(Report::parse(json.as_bytes()).unwrap().to_json(), json);
        for width in [40, 57, 66, 67, 80, 200] {
            let list = report.call_list(width);
            for line in &list[..list.len() - 1] {
                assert!(line.width() <= width, "{width}: {}", line.text(false));
            }
        }
    }

    #[test]
    fn figures_are_readable() {
        assert_eq!(
            [0.0, 9.0, 1500.0, 2.4e6, 9.3e9, 9e10, 5.4e12].map(time),
            [
                "0", "<1 µs", "1.5 µs", "2.4 ms", "9.3 s", "1.5 min", "1.5 h"
            ]
        );
        let sizes = [
            0.0,
            0.2,
            512.0,
            1000.0,
            1536.0,
            212.0 * 1048576.0,
            1.9 * 1073741824.0,
        ]
        .map(bytes);
        assert_eq!(
            sizes,
            [
                "0", "<1 B", "512 B", "1.0 KiB", "1.5 KiB", "212 MiB", "1.9 GiB"
            ]
        );
        assert_eq!([0.0, 1536.0].map(rate), ["0", "1.5 KiB/s"]);
        let shares = [0.0, 0.024, 0.4, 1.0, 5.25, 41.4, 187.0].map(percent);
        assert_eq!(shares, ["0%", "<0.1%", "0.4%", "1%", "5.2%", "41%", "187%"]);
        assert_eq!(
            [0.0, 9.96, 999.0, 1019.0, 1234567.0].map(count),
            ["0", "10", "999", "1,019", "1,234,567"]
        );
        assert_eq!(
            [0, 400, 1000, 30_020, 61_000, 10_032_000].map(length),
            [
                "0 s",
                "0.4 s",
                "1 s",
                "30 s",
                "1 min 1 s",
                "2 h 47 min 12 s"
            ]
        );
        assert_eq!(
            [0, 760_999, 36_000_000].map(clock),
            ["0:00:00", "0:12:40", "10:00:00"]
        );
    }
}
