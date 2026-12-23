use super::*;

const WIDTH: usize = 2 + 7 * COLUMN;

/// How the memory of a report was counted. Different ways give different
/// figures for the same program.
fn memory_is(report: &Report) -> &'static str {
    let processes = report.processes.as_ref();
    match processes.and_then(|found| found.pss_from_ms) {
        _ if report.container.is_some() => "container",
        Some(_) => "pss",
        None => "rss",
    }
}

fn change(before: Option<f64>, after: Option<f64>, show: fn(f64) -> String) -> String {
    let (Some(before), Some(after)) = (before, after) else {
        return "n/a".into();
    };
    if show(before) == show(after) {
        return String::new();
    }
    if before == 0.0 {
        return "from 0".into();
    }
    let ratio = after / before;
    if ratio >= 10.0 {
        return format!("×{}", count(ratio));
    }
    let mut percents = (ratio - 1.0).abs() * 100.0;
    if after > 0.0 && ratio < 1.0 {
        percents = percents.min(99.0);
    }
    match (percent(percents), ratio < 1.0) {
        (tiny, _) if tiny.starts_with('<') => tiny,
        (text, true) => format!("−{text}"),
        (text, false) => format!("+{text}"),
    }
}

pub fn compare(before: &Report, after: &Report, tz: &TimeZone) -> Vec<String> {
    let differ_in = |what: fn(&Report) -> String| what(before) != what(after);
    let mut notes = Vec::new();
    let has_other_interval = differ_in(interval);
    if has_other_interval {
        let intervals = [before, after].map(interval).join(" and ");
        notes.push(format!("Different intervals: {intervals}"));
    }
    let has_other_memory = differ_in(|report| memory_is(report).into());
    if has_other_memory {
        notes.push("Memory was counted differently".into());
    }
    let has_other_scope = differ_in(|report| report.processes.is_some().to_string());
    if has_other_scope {
        notes.push("Child processes are only in one report".into());
    }

    let both = [before, after];
    let mut lines: Vec<String> = both
        .iter()
        .flat_map(|report| report.heading(tz, WIDTH))
        .map(|line| line.text(false))
        .collect();
    let row = |label: &str, cells: [String; 6]| {
        let cells = cells.map(|cell| format!("{cell:>COLUMN$}")).concat();
        format!("  {label:<COLUMN$}{cells}").trim_end().to_string()
    };
    lines.push(String::new());
    lines.push(row("", ["", "mean", "", "", "max", ""].map(String::from)));
    let heads = ["before", "after", "change", "before", "after", "change"];
    lines.push(row("", heads.map(String::from)));
    for (label, metric, show) in ROWS {
        let totals = both.map(|report| report.total(metric));
        let is_memory = matches!(metric, Metric::Memory | Metric::Swap);
        let is_other = has_other_scope || has_other_memory && is_memory;
        let cells = |figures: [Option<Figure>; 2], is_other: bool| {
            let [before, after] = figures.map(|figure| figure.map(|figure| figure.0));
            let change = match is_other {
                true => "n/a".into(),
                false => change(before, after, show),
            };
            let shown = |figure: Option<f64>| figure.map_or("n/a".into(), show);
            [shown(before), shown(after), change]
        };
        let means = totals.map(|total| total?.mean);
        let maxima = totals.map(|total| Some(total?.max?.value));
        let [a, b, c] = cells(means, is_other);
        let [d, e, f] = cells(maxima, is_other || has_other_interval);
        lines.push(row(label, [a, b, c, d, e, f]));
    }
    if !notes.is_empty() {
        lines.push(String::new());
    }
    lines.extend(notes.iter().map(|note| format!("  {note}")));
    lines
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::timeline::tests::{add_container, part, recorder, sample};

    fn report(set: &[(Metric, [u64; 2])]) -> Report {
        let mut recorder = recorder();
        for i in 0..2 {
            let mut sample = sample(i + 1, i * 1000);
            for (metric, values) in set {
                sample.readings.values[*metric as usize] = Reading::Value(values[i as usize]);
            }
            recorder.sample(sample).unwrap();
        }
        build(&recorder, Some((StopReason::Duration, None)))
    }

    fn table(before: &Report, after: &Report) -> String {
        compare(before, after, &TimeZone::UTC).join("\n") + "\n"
    }

    #[test]
    fn every_kind_of_change_is_exactly_this() {
        let mut before = report(&[
            (Metric::Cpu, [0, 40]),
            (Metric::Memory, [100 << 20, 300 << 20]),
            (Metric::Swap, [0, 0]),
            (Metric::Threads, [4, 4]),
            (Metric::Descriptors, [1000, 1000]),
            (Metric::Files, [10, 10]),
            (Metric::Sockets, [990, 990]),
            (Metric::Pipes, [100, 100]),
            (Metric::OtherDescriptors, [1, 1]),
            (Metric::WriteBytes, [0, 1 << 20]),
            (Metric::Gpu, [0, 0]),
            (Metric::GpuMemory, [0, 0]),
        ]);
        let after = report(&[
            (Metric::Cpu, [0, 30]),
            (Metric::Memory, [100 << 20, 500 << 20]),
            (Metric::Swap, [1 << 20, 1 << 20]),
            (Metric::Threads, [4, 4]),
            (Metric::Descriptors, [9900, 9900]),
            (Metric::Files, [123, 123]),
            (Metric::Sockets, [1, 1]),
            (Metric::Pipes, [0, 0]),
            (Metric::OtherDescriptors, [1, 1]),
            (Metric::WriteBytes, [0, 1 << 20]),
            (Metric::Gpu, [0, 0]),
            (Metric::GpuMemory, [0, 0]),
        ]);
        before.settings.label = Some("a label".into());
        before.totals.remove("gpu_percent").unwrap();
        let expected = "\
a label  target 42                                      15 Jan 2027 08:00 · 1 s
target 42                                               15 Jan 2027 08:00 · 1 s

                               mean                              max
                  before      after     change     before      after     change
  Processes            1          1                     1          1
  CPU                40%        30%       −25%        40%        30%       −25%
  Memory         200 MiB    300 MiB       +50%    300 MiB    500 MiB       +67%
  Swap                 0    1.0 MiB     from 0          0    1.0 MiB     from 0
  Threads              4          4                     4          4
  Descriptors      1,000      9,900      +890%      1,000      9,900      +890%
    Files             10        123        ×12         10        123        ×12
    Sockets          990          1       −99%        990          1       −99%
    Pipes            100          0      −100%        100          0      −100%
    Other              1          1                     1          1
  Read                 0          0                     0          0
  Write        1.0 MiB/s  1.0 MiB/s             1.0 MiB/s  1.0 MiB/s
  GPU                n/a         0%        n/a        n/a         0%        n/a
  GPU memory           0          0                     0          0
";
        assert_eq!(table(&before, &after), expected);
    }

    #[test]
    fn small_changes_stay_visible() {
        let change = |before: f64, after: f64| change(Some(before), Some(after), count);
        assert_eq!(change(1000.0, 1021.0), "+2.1%");
        assert_eq!(change(100_000.0, 100_001.0), "<0.1%");
        assert_eq!(change(100_001.0, 100_000.0), "<0.1%");
        assert_eq!(change(1000.0, 999.6), "");
    }

    fn changes(text: &str, label: &str) -> [String; 2] {
        let is_it = |line: &&str| line.trim_start().starts_with(label);
        let line = text.lines().find(is_it).unwrap();
        [3, 6].map(|column| {
            let cell = line.chars().skip(2 + column * COLUMN).take(COLUMN);
            cell.collect::<String>().trim().into()
        })
    }

    #[test]
    fn what_cannot_be_compared_has_a_note_and_no_change() {
        let set = |cpu, threads| [(Metric::Cpu, [0, cpu]), (Metric::Threads, [threads; 2])];
        let (before, after) = (report(&set(40, 2)), report(&set(20, 1)));

        let mut other = after.clone();
        other.settings.interval_ms = 100;
        let text = table(&before, &other);
        assert!(text.ends_with("\n\n  Different intervals: 1 s and 100 ms\n"));
        assert_eq!(changes(&text, "CPU"), ["−50%", "n/a"]);

        let mut recorder = recorder();
        add_container(&mut recorder, 0, 1, vec![part(42, 7, 0, 1)], 0);
        let mut contained = build(&recorder, None);
        contained.container = Some(Container {
            is: docker::Container::default(),
            limits: recorder.limits.clone().unwrap(),
        });
        let mut weighed = after.clone();
        weighed.processes.as_mut().unwrap().pss_from_ms = Some(0);
        weighed
            .totals
            .insert("memory_bytes".into(), after.totals["threads"].clone());
        for other in [&weighed, &contained] {
            let text = table(&before, other);
            assert!(text.contains("\n\n  Memory was counted differently\n"));
            assert_eq!(changes(&text, "Memory"), ["n/a", "n/a"]);
            assert!(!table(other, other).contains("counted"));
        }
        assert_eq!(changes(&table(&before, &weighed), "Threads"), ["−50%"; 2]);
        assert!(table(&weighed, &contained).contains("counted"));

        let mut other = after.clone();
        other.processes = None;
        let text = table(&before, &other);
        assert!(text.ends_with("\n\n  Child processes are only in one report\n"));
        assert_eq!(changes(&text, "CPU"), ["n/a"; 2]);
        assert_eq!(changes(&text, "Threads"), ["n/a"; 2]);
    }
}
