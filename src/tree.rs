use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use rustix::time::ClockId;

use crate::gpu::Device;
use crate::linux::{ControlGroup, Gone, Kin, Liveness, Look, OpenError, Seen, Target};
use crate::record::read_clock;
use crate::timeline::{Group, KINDS, Metric, Part, Reading, Readings, Reason, sum};

/// What a parent takes over from a child when it collects it.
const WORK: [Metric; 4] = [
    Metric::Cpu,
    Metric::ReadBytes,
    Metric::WriteBytes,
    Metric::CancelledWriteBytes,
];
/// More would not fit into one message to the report writer.
pub const MOST: usize = 2000;
/// Keeps a search of the whole system below about 1% of one CPU.
const REST_AFTER_SEARCH: u64 = 100;

#[derive(Clone, Copy, Debug, Default)]
struct Work {
    kin: Kin,
    /// In the order of `WORK`, with everything it has taken over itself.
    amounts: [u64; WORK.len()],
}

struct Member {
    target: Target,
    /// As of the last sample. None if it is not part of the totals.
    counted: Option<Work>,
    /// CPU time from before it was part of them.
    cpu_before: u64,
    /// Whether no total has its work. A parent that collects it must then not
    /// seem to have done that work itself.
    is_outside: bool,
    was_exiting: bool,
}

impl From<Target> for Member {
    fn from(target: Target) -> Member {
        Member {
            target,
            counted: None,
            cpu_before: 0,
            is_outside: false,
            was_exiting: false,
        }
    }
}

enum Now {
    Running(Box<Seen>),
    /// It uses nothing any more, but its parent has not collected it yet.
    Ended(Kin, u64),
    LeftOut(Kin),
    Gone,
}

pub struct Found {
    pub readings: Readings,
    pub look: Option<Look>,
    /// How much CPU time weighing took, if it was due.
    pub weighed_us: Option<u64>,
    pub group: Group,
}

/// The chosen process and its descendants, and everything else in its container.
pub struct Tree {
    container: Option<ControlGroup>,
    /// The chosen one first, and every parent before its children.
    members: Vec<Member>,
    /// Children that cannot be opened, and whether that is because they require
    /// root. The others had ended before the recording began.
    outside: BTreeMap<u32, bool>,
    has_lists: bool,
    next_search_ms: u64,
    /// When the recording began, as the kernel counts the start of a process.
    begun_ticks: Option<u64>,
    offsets: [i64; WORK.len()],
    totals: [Option<u64>; WORK.len()],
    has_had_children: bool,
}

fn thread_cpu_us() -> u64 {
    read_clock(ClockId::ThreadCPUTime).div_ceil(1000)
}

/// As the kernel counts the start of a process.
pub fn now_ticks() -> u64 {
    let ns = u128::from(read_clock(ClockId::Boottime));
    (ns * u128::from(rustix::param::clock_ticks_per_second()) / 1_000_000_000) as u64
}

fn get(seen: &Seen, metric: Metric) -> Reading<u64> {
    seen.readings.values[metric as usize].clone()
}

fn work(seen: &Seen, metric: Metric) -> Reading<u64> {
    match metric {
        Metric::Cpu => sum([get(seen, Metric::Cpu), get(seen, Metric::ChildrenCpu)]),
        metric => get(seen, metric),
    }
}

/// Memory and swap, with what it shares divided among those that share it.
/// Files can be charged to another container.
fn weigh(target: &Target, seen: &Seen, without_files: bool) -> [Reading<u64>; 2] {
    let memory = get(seen, Metric::Memory);
    if memory.value().is_none() {
        return [memory.clone(), memory];
    }
    let weight = target.weigh(without_files);
    match weight[0].value() {
        None if target.is_ending() => [Reading::Value(0), Reading::Value(0)],
        _ => weight,
    }
}

fn merge(looks: Vec<Look>) -> Option<Look> {
    let cpu_us = looks.iter().map(|look| look.cpu_us).sum();
    let devices = looks.iter().filter_map(|look| look.graphics.value());
    let best = devices.max().copied();
    let missing = looks.iter().find_map(|look| look.graphics.reason());
    let graphics = match (best, missing) {
        // The driver then answers for every process.
        (Some(Device::Nvidia), _) | (Some(_), None) => Reading::Value(best?),
        (_, missing) => Reading::missing(missing?),
    };
    Some(Look { graphics, cpu_us })
}

impl Tree {
    pub fn new(chosen: Target, container: Option<ControlGroup>) -> Tree {
        Tree {
            container,
            has_lists: chosen.has_lists_of_children(),
            members: vec![chosen.into()],
            outside: BTreeMap::new(),
            next_search_ms: 0,
            begun_ticks: None,
            offsets: [0; WORK.len()],
            totals: [None; WORK.len()],
            has_had_children: false,
        }
    }

    pub fn chosen(&self) -> &Target {
        &self.members[0].target
    }

    /// The PID and start time of each that is still running.
    pub fn running(&self) -> impl Iterator<Item = (u32, u64)> {
        let members = self.members.iter().map(|member| &member.target);
        let running = members.filter(|target| target.liveness() == Liveness::Alive);
        running.map(|target| (target.pid, target.start_ticks))
    }

    pub fn container(&self) -> Option<&ControlGroup> {
        self.container.as_ref()
    }

    #[cfg(test)]
    pub fn chosen_mut(&mut self) -> &mut Target {
        &mut self.members[0].target
    }

    pub fn sample(
        &mut self,
        t_ms: u64,
        ticks_per_second: u64,
        look: bool,
        is_weighing_due: bool,
    ) -> Result<Found, Gone> {
        let container = self.container.as_ref();
        let whole = container.map(|group| (group.figures(ticks_per_second), group.limits()));
        let before = std::mem::take(&mut self.outside);
        let now_ticks = now_ticks();
        let is_complete = self.find(t_ms, &before);
        let is_one_gone = before.keys().any(|pid| !self.outside.contains_key(pid));
        let mut now = self.read(look)?;
        self.settle(&mut now, look)?;
        let (amounts, breaks_rates) = self.account(&now, now_ticks, is_one_gone);

        let left_out = now.iter().filter(|now| matches!(now, Now::LeftOut(_)));
        let hidden = self
            .outside
            .values()
            .filter(|requires_root| **requires_root);
        let left_out = (left_out.count() + hidden.count()) as u64;
        let members = self.members.iter().zip(&now);
        let running: Vec<(&Member, &Seen)> = members
            .filter_map(|(member, now)| match now {
                Now::Running(seen) => Some((member, &**seen)),
                _ => None,
            })
            .collect();
        self.has_had_children |= running.len() > 1;

        let start_us = thread_cpu_us();
        let not_due = || Reading::missing(Reason::NotDue);
        let chosen = running[0].1;
        let is_divided = self.has_had_children || whole.is_some();
        let weights: Vec<[Reading<u64>; 2]> = match (is_divided, is_weighing_due) {
            (false, _) => vec![[Metric::Memory, Metric::Swap].map(|metric| get(chosen, metric))],
            (true, true) => {
                let one =
                    |(one, seen): &(&Member, &Seen)| weigh(&one.target, seen, whole.is_some());
                running.iter().map(one).collect()
            }
            (true, false) => vec![[not_due(), not_due()]],
        };
        let has_weighed = is_divided && is_weighing_due;
        let weighed_us = has_weighed.then(|| thread_cpu_us() - start_us);
        let [memory, swap] = [0, 1].map(|i| sum(weights.iter().map(|weight| weight[i].clone())));

        let mut weights = weights.iter();
        let parts = running.iter().map(|(member, seen)| Part {
            pid: member.target.pid,
            start_ticks: member.target.start_ticks,
            name: seen.readings.name.value().cloned(),
            cpu_ticks: get(seen, Metric::Cpu)
                .value()
                .map_or(0, |cpu| cpu.saturating_sub(member.cpu_before)),
            memory: weights.next().and_then(|weight| weight[0].value().copied()),
            gpu: None,
        });
        let group = Group {
            parts: parts.collect(),
            left_out,
            is_incomplete: !is_complete,
            breaks_rates,
            is_pss: self.has_had_children && whole.is_none(),
            limits: whole.as_ref().map(|(_, limits)| limits.clone()),
        };

        let mut readings = chosen.readings.clone();
        let mut set = |metric: Metric, reading: Reading<u64>| {
            readings.values[metric as usize] = match reading.reason() {
                Some(Reason::NotDue) => reading,
                _ if is_complete => reading,
                _ => Reading::missing(Reason::Failed),
            };
        };
        set(
            Metric::Processes,
            Reading::Value(running.len().try_into().unwrap_or(u64::MAX)),
        );
        set(Metric::Memory, memory);
        set(Metric::Swap, swap);
        for (metric, amount) in WORK.into_iter().zip(amounts) {
            set(metric, amount);
        }
        let sums = [Metric::Threads, Metric::Descriptors].into_iter();
        for metric in sums.chain(KINDS) {
            set(
                metric,
                sum(running.iter().map(|(_, seen)| get(seen, metric))),
            );
        }
        let whole = whole.into_iter().flat_map(|(figures, _)| figures);
        for (metric, reading) in whole.chain(self.chosen().host()) {
            readings.values[metric as usize] = reading;
        }

        let looks = now.iter_mut().filter_map(|now| match now {
            Now::Running(seen) => seen.look.take(),
            _ => None,
        });
        let look = merge(looks.collect());
        let mut now = now.iter();
        self.members
            .retain(|_| !matches!(now.next(), Some(Now::Gone)));
        Ok(Found {
            readings,
            look,
            weighed_us,
            group,
        })
    }

    /// Adds new descendants. Returns false if there are some that could not be
    /// opened.
    fn find(&mut self, t_ms: u64, before: &BTreeMap<u32, bool>) -> bool {
        let own = std::process::id();
        let start_us = thread_cpu_us();
        let is_search_due = !self.has_lists && t_ms >= self.next_search_ms;
        let mut by_parent = match is_search_due.then(|| self.chosen().all_by_parent()) {
            None => BTreeMap::new(),
            Some(Ok(found)) => found,
            Some(Err(_)) => return false,
        };
        if is_search_due {
            self.next_search_ms = t_ms + (thread_cpu_us() - start_us) * REST_AFTER_SEARCH / 1000;
        }

        // A PID that was given away belongs to a new process.
        let mut is_running = Vec::new();
        let mut known = BTreeSet::from([own]);
        for member in &self.members {
            let target = &member.target;
            let is_alive = target.liveness() == Liveness::Alive;
            if is_alive || target.remains().is_some() {
                known.insert(target.pid);
            }
            is_running.push(is_alive);
        }

        let mut is_complete = true;
        let mut container = self.container.as_ref();
        let mut next = 0;
        loop {
            let children = match self.members.get(next) {
                Some(_) if !is_running[next] => Vec::new(),
                Some(member) if self.has_lists => match member.target.children() {
                    Ok(children) => children,
                    Err(_) => {
                        is_complete &= member.target.liveness() != Liveness::Alive;
                        Vec::new()
                    }
                },
                Some(member) => by_parent.remove(&member.target.pid).unwrap_or_default(),
                // Docker starts some processes of a container from outside.
                None => match container.take().map(ControlGroup::pids) {
                    None => break,
                    Some(Ok(pids)) => self.outsiders(pids, &known),
                    Some(Err(_)) => {
                        is_complete &= self.chosen().liveness() != Liveness::Alive;
                        Vec::new()
                    }
                },
            };
            next += usize::from(next < self.members.len());
            let mut found = Vec::new();
            for pid in children {
                if known.contains(&pid) || self.outside.contains_key(&pid) {
                    continue;
                }
                if self.members.len() + found.len() >= MOST {
                    is_complete = false;
                    break;
                }
                match self.chosen().open_other(pid) {
                    Ok(child) => {
                        known.insert(pid);
                        found.push(child);
                    }
                    Err(OpenError::Refused) => {
                        self.outside.insert(pid, true);
                    }
                    Err(OpenError::Exited)
                        if self.begun_ticks.is_none() || before.contains_key(&pid) =>
                    {
                        self.outside.insert(pid, false);
                    }
                    Err(OpenError::Inconclusive | OpenError::System(..)) => is_complete = false,
                    Err(OpenError::Absent | OpenError::Exited | OpenError::Thread { .. }) => {}
                }
            }
            for child in found {
                self.members.push(child.into());
                is_running.push(true);
            }
        }
        is_complete
    }

    /// Those whose parent is no member. The others are found through it, so that
    /// every parent still comes before its children.
    fn outsiders(&self, pids: Vec<u32>, known: &BTreeSet<u32>) -> Vec<u32> {
        let all: BTreeSet<u32> = pids.iter().copied().collect();
        let mut new = pids;
        new.retain(|pid| {
            !known.contains(pid)
                && self
                    .chosen()
                    .parent_of(*pid)
                    .is_some_and(|parent| !all.contains(&parent) && !known.contains(&parent))
        });
        new
    }

    /// Children before their parents. If a child is gone when it is read, then
    /// its parent has already taken over its work when it is read in turn.
    fn read(&self, look: bool) -> Result<Vec<Now>, Gone> {
        let mut now = Vec::new();
        for i in (0..self.members.len()).rev() {
            now.push(self.read_one(i, look)?);
        }
        now.reverse();
        Ok(now)
    }

    fn read_one(&self, i: usize, look: bool) -> Result<Now, Gone> {
        let member = &self.members[i];
        let seen = member.target.sample(look);
        if i == 0 {
            return Ok(Now::Running(Box::new(seen?)));
        }
        let remains = |left: fn(Kin, u64) -> Now| match member.target.remains() {
            Some((kin, cpu)) => left(kin, cpu),
            None => Now::Gone,
        };
        Ok(match seen {
            // Its memory goes before the rest of it does. If this lasts, only
            // its main thread has ended.
            Ok(seen) if seen.is_exiting && !member.was_exiting => remains(Now::Ended),
            Ok(seen) => Now::Running(Box::new(seen)),
            Err(Gone::Refused) => remains(|kin, _| Now::LeftOut(kin)),
            Err(Gone::Exited | Gone::Unknown) => remains(Now::Ended),
        })
    }

    /// A child can also be collected after it was read but before its parent
    /// was. Its work would then count twice.
    fn settle(&self, now: &mut [Now], look: bool) -> Result<(), Gone> {
        loop {
            let mut parents = BTreeSet::new();
            for (member, now) in self.members.iter().zip(now.iter_mut()).skip(1) {
                let parent = match now {
                    Now::Running(seen) => seen.kin.parent,
                    Now::Ended(kin, _) | Now::LeftOut(kin) => kin.parent,
                    Now::Gone => continue,
                };
                let target = &member.target;
                if target.liveness() != Liveness::Alive && target.remains().is_none() {
                    *now = Now::Gone;
                    parents.insert(parent);
                }
            }
            if parents.is_empty() {
                return Ok(());
            }
            for i in (0..now.len()).rev() {
                let is_parent = parents.contains(&self.members[i].target.pid);
                if is_parent && !matches!(now[i], Now::Gone) {
                    now[i] = self.read_one(i, look)?;
                }
            }
        }
    }

    /// Adds up the work of all processes. Also returns whether something moved
    /// into their counters that does not belong to them.
    fn account(
        &mut self,
        now: &[Now],
        now_ticks: u64,
        is_one_gone: bool,
    ) -> ([Reading<u64>; WORK.len()], bool) {
        let is_first = self.begun_ticks.is_none();
        let begun_ticks = *self.begun_ticks.get_or_insert(now_ticks);
        let mut offsets = self.offsets;
        let mut add = |amounts: [u64; WORK.len()], sign: i64| {
            for (offset, amount) in offsets.iter_mut().zip(amounts) {
                *offset += sign * amount.cast_signed();
            }
        };

        for (work, heir) in self.inheritances(now) {
            match heir {
                Some(i) => {
                    // The I/O of a process that has ended cannot be read again.
                    if matches!(now[i], Now::Ended(..))
                        && let Some(heir) = &mut self.members[i].counted
                    {
                        for (amount, more) in heir.amounts.iter_mut().zip(work.amounts) {
                            *amount += more;
                        }
                    }
                }
                // Nobody took it over, and it would be missing from now on.
                None => add(work.amounts, 1),
            }
        }

        let mut breaks_rates = is_one_gone;
        let mut missing = [None; WORK.len()];
        let mut sums = [0_u64; WORK.len()];
        for (member, now) in self.members.iter_mut().zip(now) {
            let before = member.counted.take();
            let known = before.map_or([0; WORK.len()], |work| work.amounts);
            member.was_exiting = match now {
                Now::Running(seen) => seen.is_exiting,
                _ => true,
            };
            // One from the same tick would have been found by the first sample.
            let is_older = member.target.start_ticks < begun_ticks;
            let work = match now {
                Now::Running(seen) => {
                    let readings = WORK.map(|metric| work(seen, metric));
                    for (missing, reading) in missing.iter_mut().zip(&readings) {
                        *missing = missing.or(reading.reason());
                    }
                    let amounts =
                        std::array::from_fn(|i| *readings[i].value().unwrap_or(&known[i]));
                    if before.is_none() && (member.is_outside || is_older) {
                        member.cpu_before = get(seen, Metric::Cpu).value().copied().unwrap_or(0);
                        if !is_first {
                            add(amounts, -1);
                        }
                    }
                    member.is_outside = false;
                    Work {
                        kin: seen.kin,
                        amounts,
                    }
                }
                Now::Ended(kin, cpu) if before.is_some() => {
                    let mut amounts = known;
                    amounts[0] = amounts[0].max(*cpu);
                    Work { kin: *kin, amounts }
                }
                Now::LeftOut(_) => {
                    add(known, 1);
                    member.is_outside = true;
                    continue;
                }
                Now::Gone => {
                    breaks_rates |= member.is_outside;
                    continue;
                }
                Now::Ended(..) => {
                    member.is_outside |= is_older;
                    continue;
                }
            };
            for (sum, amount) in sums.iter_mut().zip(work.amounts) {
                *sum += amount;
            }
            member.counted = Some(work);
        }
        self.offsets = offsets;

        let totals = std::array::from_fn(|i| {
            if let Some(reason) = missing[i] {
                return Reading::missing(reason);
            }
            let mut total = sums[i].saturating_add_signed(self.offsets[i]);
            if let Some(before) = self.totals[i]
                && (breaks_rates || total < before)
            {
                self.offsets[i] += before.cast_signed() - total.cast_signed();
                total = before;
            }
            self.totals[i] = Some(total);
            Reading::Value(total)
        });
        (totals, breaks_rates)
    }

    /// The work of everything that is gone since the last sample, and who has
    /// taken it over.
    fn inheritances(&self, now: &[Now]) -> Vec<(Work, Option<usize>)> {
        let mut gone = BTreeMap::new();
        let mut heirs = BTreeMap::new();
        for (i, (member, now)) in self.members.iter().zip(now).enumerate() {
            let Some(before) = member.counted else {
                continue;
            };
            let kin = match now {
                Now::Running(seen) => seen.kin,
                Now::Ended(kin, _) => *kin,
                Now::LeftOut(_) => continue,
                Now::Gone => {
                    gone.insert(member.target.pid, before);
                    continue;
                }
            };
            let faults = kin.collected_faults;
            let faults = faults.saturating_sub(before.kin.collected_faults);
            heirs.insert(member.target.pid, (i, faults));
        }

        let faults = |work: &Work| work.kin.faults + work.kin.collected_faults;
        let mut all: Vec<Work> = gone.values().copied().collect();
        all.sort_by_key(|work| Reverse(faults(work)));
        let inheritances = all.into_iter().map(|work| {
            let mut parent = work.kin.parent;
            while let Some(gone) = gone.get(&parent) {
                parent = gone.kin.parent;
            }
            let heir = heirs.get_mut(&parent).and_then(|(i, left)| {
                *left = left.checked_sub(faults(&work))?;
                Some(*i)
            });
            (work, heir)
        });
        inheritances.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::{Fake, STAT};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    const MIB: u64 = 1 << 20;

    impl Tree {
        fn at(&mut self, t_ms: u64) -> Found {
            self.sample(t_ms, 100, true, true).unwrap()
        }
    }

    /// Made-up processes, each with its own folder. All but the first are
    /// children of the first.
    struct Family {
        tree: Tree,
        fakes: Vec<Fake>,
        t_ms: u64,
    }

    #[derive(Clone, Copy)]
    struct Is {
        start_ticks: u64,
        cpu: u64,
        collected_cpu: u64,
        faults: u64,
        collected_faults: u64,
        written: u64,
    }

    const OLD: u64 = 1;
    /// Long after the test has started.
    const NEW: u64 = 1 << 50;

    fn is(start_ticks: u64, cpu: u64, written: u64) -> Is {
        Is {
            start_ticks,
            cpu,
            collected_cpu: 0,
            faults: 100,
            collected_faults: 0,
            written,
        }
    }

    impl Is {
        fn collected(self, cpu: u64, faults: u64) -> Is {
            Is {
                collected_cpu: cpu,
                collected_faults: faults,
                ..self
            }
        }
    }

    impl Family {
        fn new(name: &str, chosen: Is) -> Family {
            let (fake, mut target) = Fake::new(&format!("family-{name}"));
            target.start_ticks = chosen.start_ticks;
            let family = Family {
                tree: Tree::new(target, None),
                fakes: vec![fake],
                t_ms: 0,
            };
            family.set(0, chosen);
            family
        }

        fn add(&mut self, child: Is) -> usize {
            let i = self.fakes.len();
            let name = self.fakes[0].path.file_name().unwrap().to_owned();
            let (fake, mut target) = Fake::new(&format!("{}-{i}", name.display()));
            target.pid = 42 + i as u32;
            target.start_ticks = child.start_ticks;
            self.fakes.push(fake);
            self.set(i, child);
            self.tree.members.push(target.into());
            i
        }

        fn set(&self, i: usize, is: Is) {
            let old = " 0 -1 4194304 0 0 0 0 100 50 30 20 20 0 3 0 5000 ";
            assert!(STAT.contains(old));
            let parent = if i == 0 { 1 } else { 42 };
            let new = format!(
                " 0 -1 4194304 {} {} 0 0 {} 0 {} 0 20 0 3 0 {} ",
                is.faults, is.collected_faults, is.cpu, is.collected_cpu, is.start_ticks
            );
            let stat = STAT.replace(old, &new);
            let stat = stat.replace("(demo) S 1 ", &format!("(demo) S {parent} "));
            self.fakes[i].write("42/stat", &stat);
            let io = format!(
                "read_bytes: 0\nwrite_bytes: {}\ncancelled_write_bytes: 0\n",
                is.written
            );
            self.fakes[i].write("42/io", &io);
            self.fakes[i].write("42/smaps_rollup", "Pss:  40 kB\nSwapPss: 2 kB\n");
        }

        fn end(&mut self, i: usize) {
            self.fakes[i].exit();
        }

        fn collect(&mut self, i: usize) {
            self.end(i);
            std::fs::remove_file(self.fakes[i].path.join("42/stat")).unwrap();
        }

        fn sample(&mut self) -> Found {
            self.t_ms += 1000;
            self.tree.at(self.t_ms)
        }
    }

    impl Found {
        fn get(&self, metric: Metric) -> u64 {
            *self.readings.values[metric as usize].value().unwrap()
        }

        fn why(&self, metric: Metric) -> Option<Reason> {
            self.readings.values[metric as usize].reason()
        }

        /// Processes, CPU and written bytes.
        fn work(&self) -> (u64, u64, u64) {
            let of = |metric| self.get(metric);
            (
                of(Metric::Processes),
                of(Metric::Cpu),
                of(Metric::WriteBytes),
            )
        }

        fn pids(&self) -> Vec<u32> {
            self.group.parts.iter().map(|part| part.pid).collect()
        }
    }

    #[test]
    fn collected_work_counts_once() {
        let mut family = Family::new("collected", is(OLD, 1000, 500));
        assert_eq!(family.sample().work(), (1, 1000, 500));
        let child = family.add(is(NEW, 30, 7));
        assert_eq!(family.sample().work(), (2, 1030, 507));
        // It did a little more before it ended.
        family.collect(child);
        family.set(0, is(OLD, 1000, 512).collected(40, 130));
        let found = family.sample();
        assert_eq!(found.work(), (1, 1040, 512));
        assert!(!found.group.breaks_rates);
        assert_eq!(family.sample().work(), (1, 1040, 512));
    }

    #[test]
    fn work_that_nobody_collects_stays_in_the_totals() {
        let mut family = Family::new("ignored", is(OLD, 1000, 500));
        family.sample();
        let child = family.add(is(NEW, 30, 7));
        family.sample();
        family.collect(child);
        family.set(0, is(OLD, 1005, 501));
        assert_eq!(family.sample().work(), (1, 1035, 508));
        family.set(0, is(OLD, 1006, 502));
        assert_eq!(family.sample().work(), (1, 1036, 509));
    }

    #[test]
    fn a_child_that_waits_to_be_collected_keeps_its_work() {
        let mut family = Family::new("waiting", is(OLD, 1000, 500));
        family.sample();
        let child = family.add(is(NEW, 30, 7));
        family.sample();
        family.set(child, is(NEW, 33, 0));
        family.end(child);
        for _ in 0..2 {
            let found = family.sample();
            assert_eq!(found.work(), (1, 1033, 507));
            assert_eq!(found.get(Metric::Threads), 3);
        }
        family.collect(child);
        family.set(0, is(OLD, 1000, 507).collected(33, 100));
        assert_eq!(family.sample().work(), (1, 1033, 507));
    }

    #[test]
    fn work_from_before_the_recording_does_not_count() {
        let mut family = Family::new("older", is(OLD, 1000, 500));
        family.sample();
        let child = family.add(is(OLD, 300, 70));
        let found = family.sample();
        assert_eq!(found.work(), (2, 1000, 500));
        assert_eq!(found.group.parts[1].cpu_ticks, 0);
        family.set(child, is(OLD, 310, 71));
        let found = family.sample();
        assert_eq!(found.work(), (2, 1010, 501));
        assert_eq!(found.group.parts[1].cpu_ticks, 10);
        family.collect(child);
        family.set(0, is(OLD, 1000, 571).collected(310, 100));
        assert_eq!(family.sample().work(), (1, 1010, 501));
    }

    #[test]
    fn a_child_that_starts_right_after_the_first_look_is_new() {
        let ticks = || read_clock(ClockId::Boottime) / 10_000_000;
        let (mut family, begun) = loop {
            let mut family = Family::new("same-tick", is(OLD, 1000, 500));
            let before = ticks();
            family.sample();
            if ticks() == before {
                break (family, before);
            }
        };
        family.add(is(begun, 30, 7));
        assert_eq!(family.sample().work(), (2, 1030, 507));
    }

    #[test]
    fn a_child_that_refuses_is_left_out_completely() {
        let mut family = Family::new("refuses", is(OLD, 1000, 500));
        let child = family.add(is(OLD, 300, 70));
        family.fakes[child].deny("io");
        let found = family.sample();
        assert_eq!(found.work(), (1, 1000, 500));
        assert_eq!((found.group.left_out, found.pids()), (1, vec![42]));
        assert_eq!(found.get(Metric::Descriptors), 3);

        // Its parent takes over work that no total has had.
        family.collect(child);
        family.set(0, is(OLD, 1000, 570).collected(300, 100));
        let found = family.sample();
        assert!(found.group.breaks_rates);
        assert_eq!((found.work(), found.group.left_out), ((1, 1000, 500), 0));
        family.set(0, is(OLD, 1002, 571).collected(300, 100));
        let found = family.sample();
        assert!(!found.group.breaks_rates);
        assert_eq!(found.work(), (1, 1002, 501));
    }

    #[test]
    fn a_child_can_become_readable_and_refuse_again() {
        let mut family = Family::new("changes", is(OLD, 1000, 500));
        family.sample();
        let child = family.add(is(NEW, 30, 7));
        family.fakes[child].deny("io");
        assert_eq!(family.sample().work(), (1, 1000, 500));
        family.fakes[child].allow("io");
        assert_eq!(family.sample().work(), (2, 1000, 500));
        family.set(child, is(NEW, 35, 9));
        assert_eq!(family.sample().work(), (2, 1005, 502));
        family.fakes[child].deny("io");
        assert_eq!(family.sample().work(), (1, 1005, 502));
    }

    #[test]
    fn one_unreadable_process_makes_the_total_missing() {
        let mut family = Family::new("unreadable", is(OLD, 1000, 500));
        let child = family.add(is(OLD, 300, 70));
        assert_eq!(family.sample().get(Metric::Memory), 80 * 1024);
        family.fakes[child].write("42/io", "read_bytes: 0\nwrite_bytes: x\n");
        family.fakes[child].write("42/smaps_rollup", "Pss: x\n");
        let found = family.sample();
        assert_eq!(found.why(Metric::WriteBytes), Some(Reason::Failed));
        assert_eq!(found.why(Metric::Memory), Some(Reason::Failed));
        assert_eq!(found.why(Metric::Cpu), None);
        assert_eq!(found.get(Metric::Processes), 2);
        assert_eq!(found.group.parts[1].memory, None);

        family.end(child);
        let found = family.sample();
        assert_eq!(found.work(), (1, 1300, 570));
        assert_eq!(found.get(Metric::Memory), 40 * 1024);
    }

    #[test]
    fn a_child_whose_main_thread_has_ended_is_missing_from_the_second_sample() {
        let mut family = Family::new("main-thread", is(OLD, 1000, 500));
        let child = family.add(is(OLD, 300, 70));
        family.sample();
        family.fakes[child].write("42/status", "Name:\tdemo\nTgid:\t42\n");
        assert_eq!(family.sample().work(), (1, 1300, 570));
        let found = family.sample();
        assert_eq!(found.get(Metric::Processes), 2);
        assert_eq!(found.get(Metric::Cpu), 1300);
        for metric in [Metric::Memory, Metric::Files, Metric::WriteBytes] {
            assert_eq!(found.why(metric), Some(Reason::MainThreadExited));
        }
    }

    #[test]
    fn memory_is_divided_from_the_first_child_on() {
        let mut family = Family::new("divided", is(OLD, 0, 0));
        let found = family.sample();
        assert_eq!(found.get(Metric::Memory), 200 * 1024);
        assert!(!found.group.is_pss && found.weighed_us.is_none());
        let child = family.add(is(NEW, 0, 0));
        let found = family.sample();
        assert_eq!(found.get(Metric::Memory), 80 * 1024);
        assert_eq!(found.get(Metric::Swap), 4 * 1024);
        assert!(found.group.is_pss && found.weighed_us.is_some());
        let found = family.tree.sample(3000, 100, false, false).unwrap();
        for metric in [Metric::Memory, Metric::Swap, Metric::Files] {
            assert_eq!(found.why(metric), Some(Reason::NotDue));
        }
        assert!(found.weighed_us.is_none() && found.look.is_none());
        family.collect(child);
        assert_eq!(family.sample().get(Metric::Memory), 40 * 1024);
    }

    #[test]
    fn one_card_is_enough_and_one_missing_look_is_not_none() {
        let look = |graphics| Look {
            graphics,
            cpu_us: 2,
        };
        let failed = || look(Reading::missing(Reason::Failed));
        let device = |device| look(Reading::Value(device));
        let merged = |looks| merge(looks).unwrap().graphics;
        assert!(merge(Vec::new()).is_none());
        assert_eq!(merge(vec![failed(), failed()]).unwrap().cpu_us, 4);
        assert_eq!(
            merged(vec![device(Device::None), device(Device::Other)]),
            Reading::Value(Device::Other)
        );
        assert_eq!(
            merged(vec![failed(), device(Device::Nvidia)]),
            Reading::Value(Device::Nvidia)
        );
        for other in [Device::None, Device::Other] {
            let merged = merged(vec![device(other), failed()]);
            assert_eq!(merged.reason(), Some(Reason::Failed));
        }
    }

    /// Real processes. The first line says which.
    struct Program(Child, Vec<u32>);

    impl Program {
        fn python(script: &str) -> Program {
            let mut child = Command::new("python3")
                .args(["-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            let output = child.stdout.as_mut().unwrap();
            BufReader::new(output).read_line(&mut line).unwrap();
            let pids = line.split_whitespace().map(|pid| pid.parse().unwrap());
            Program(child, pids.collect())
        }

        fn tree(&self) -> Tree {
            Tree::new(Target::open(self.0.id()).unwrap(), None)
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            // Everything in it ends with its input.
            drop(self.0.stdin.take());
            self.0.wait().unwrap();
        }
    }

    #[test]
    fn every_descendant_is_found() {
        let program = Program::python(
            "import os, sys, threading
ready, told = os.pipe()
def child(then):
    pid = os.fork()
    if pid == 0:
        then()
        sys.stdin.read()
        os._exit(0)
    os.write(told, b'%d ' % pid)
stay = threading.Event()
child(lambda: child(lambda: None))
thread = threading.Thread(target=lambda: (child(lambda: None), stay.wait()))
thread.start()
said = b''
while said.count(b' ') < 3:
    said += os.read(ready, 100)
print(said.decode(), flush=True)
sys.stdin.read()
stay.set()",
        );
        let mut expected = program.1.clone();
        expected.push(program.0.id());
        expected.sort_unstable();
        for has_lists in [true, false] {
            let mut tree = program.tree();
            assert!(tree.has_lists);
            tree.has_lists = has_lists;
            let mut found = tree.at(0);
            // A child may still be leaving the code that started it.
            for t_ms in 1..100 {
                if found.pids().len() == expected.len() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
                found = tree.at(t_ms * 1000);
            }
            assert_eq!(found.pids()[0], program.0.id());
            let mut pids = found.pids();
            pids.sort_unstable();
            assert_eq!(pids, expected, "{has_lists}");
            assert_eq!(found.get(Metric::Processes), 4);
            assert_eq!(found.get(Metric::Threads), 5);
            assert_eq!(found.group.left_out, 0);
        }
    }

    #[test]
    fn processes_from_outside_are_found_through_the_container() {
        let family = "import os, sys
ready, told = os.pipe()
if os.fork() == 0:
    grandchild = os.fork()
    if grandchild:
        os.write(told, b'%d %d' % (os.getpid(), grandchild))
    sys.stdin.read()
    os._exit(0)
print(os.read(ready, 100).decode(), flush=True)
sys.stdin.read()";
        // The second one takes the place of Docker, and only started some.
        let (chosen, docker) = (Program::python(family), Program::python(family));
        let (folder, _target) = Fake::new("container-of-two");
        let mut expected = vec![chosen.0.id()];
        expected.extend(chosen.1.iter().chain(&docker.1));
        // Children first, because the kernel promises no order.
        let pids = expected.iter().rev();
        let list: String = pids.map(|pid| format!("{pid}\n")).collect();
        folder.write("cgroup.procs", &list);
        folder.write("cpu.stat", "usage_usec 5000000\n");
        folder.write("memory.current", "9000\n");
        folder.write("memory.stat", "inactive_file 1000\n");
        for has_lists in [true, false] {
            let container = ControlGroup::open("", folder.path.to_str().unwrap());
            let mut tree = Tree::new(Target::open(chosen.0.id()).unwrap(), container);
            tree.has_lists = has_lists;
            let found = tree.at(0);
            assert_eq!(found.pids(), expected, "{has_lists}");
            assert_eq!(found.get(Metric::Processes), 5);
            assert_eq!(found.get(Metric::Cpu), 500);
            assert_eq!(found.get(Metric::Memory), 8000);
            assert!(!found.group.is_pss);
            let limits = found.group.limits.unwrap();
            assert_eq!(limits.oom_kills.reason(), Some(Reason::Unsupported));
            assert!(found.group.parts.iter().all(|part| part.memory > Some(0)));
        }
    }

    #[test]
    fn shared_memory_counts_once() {
        let program = Program::python(
            "import os, sys
data = bytearray(100 << 20)
for page in range(0, len(data), 4096):
    data[page] = 1
pids = []
for _ in range(8):
    pid = os.fork()
    if pid == 0:
        sys.stdin.read()
        os._exit(0)
    pids.append(pid)
print(*pids, flush=True)
sys.stdin.read()
for pid in pids:
    os.waitpid(pid, 0)",
        );
        let mut tree = program.tree();
        let found = tree.at(0);
        assert_eq!(found.get(Metric::Processes), 9);
        let memory = found.get(Metric::Memory) / MIB;
        assert!((100..200).contains(&memory), "{memory}");
        let parts = found.group.parts.iter().map(|part| part.memory.unwrap());
        assert_eq!(parts.sum::<u64>(), found.get(Metric::Memory));
    }

    #[test]
    fn the_tool_never_counts_itself() {
        // The test runner started this process.
        let parent = rustix::process::getppid().unwrap().as_raw_pid();
        let mut tree = Tree::new(Target::open(parent as u32).unwrap(), None);
        let own = std::process::id();
        for has_lists in [true, false] {
            tree.has_lists = has_lists;
            assert!(!tree.at(0).pids().contains(&own));
        }
        let of_own = |member: &Member| {
            member
                .target
                .remains()
                .is_some_and(|(kin, _)| kin.parent == own)
        };
        assert!(!tree.members.iter().any(of_own));
    }
}
