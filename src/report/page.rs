use super::*;
use crate::profile::DEEPEST;

const STYLE: &str = include_str!("page.css");
const MOST_STEPS: usize = 200;
/// In percent of all stacks, about a pixel and the gap beside it.
const NARROWEST_FRAME: f64 = 0.2;
/// Narrower ones have no room for a name.
const NARROWEST_NAME: f64 = 3.0;
const FRAME_HEIGHT: usize = 19;
const MOST_ON_PAGE: usize = 30;

fn safe(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in escape(text).chars() {
        match c {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '"' => safe.push_str("&quot;"),
            '\'' => safe.push_str("&#39;"),
            c => safe.push(c),
        }
    }
    safe
}

fn chart(slots: &[Option<f64>], slot_ms: u64, show: fn(f64) -> String) -> String {
    let steps = steps(slots, MOST_STEPS);
    let top = highest(slots).filter(|top| *top > 0.0).unwrap_or(1.0);
    let point = |x: f64, value: f64| format!("{x} {:.1}", 42.0 - 38.0 * value / top);

    let (mut line, mut area) = (String::new(), String::new());
    let mut start = 0;
    for run in steps.chunk_by(|(_, one), (_, next)| one.is_some() == next.is_some()) {
        let end = start + run.len();
        let known: Vec<f64> = run.iter().filter_map(|(_, value)| *value).collect();
        if let (Some(first), Some(last)) = (known.first(), known.last()) {
            let mut points = vec![point(start as f64, *first)];
            let middles = known.iter().enumerate();
            points.extend(middles.map(|(i, value)| point((start + i) as f64 + 0.5, *value)));
            points.push(point(end as f64, *last));
            let path = format!("M{}", points.join("L"));
            area += &format!("{path}L{end} 42L{start} 42Z");
            line += &path;
        }
        start = end;
    }

    let mut marks = String::new();
    for (i, (slot, value)) in steps.iter().enumerate() {
        let time = clock((*slot as u64).saturating_mul(slot_ms));
        let value = value.map_or("not measured".into(), show);
        marks += &format!(
            "<rect x=\"{i}\" width=\"1\" height=\"44\"><title>{time}  {value}</title></rect>"
        );
    }
    format!(
        "<svg viewBox=\"0 0 {} 44\" preserveAspectRatio=\"none\" aria-hidden=\"true\">\
         <path class=\"area\" d=\"{area}\"/><path class=\"line\" d=\"{line}\"/>{marks}</svg>",
        steps.len()
    )
}

/// Every function stands below its caller, as wide as its share.
fn flames(profile: &Profile) -> String {
    let (totals, called) = (profile.totals(), profile.called_by());
    let share = |count: u64| count as f64 * 100.0 / profile.stacks.max(1) as f64;
    let mut frames = String::new();
    let mut height = 0;
    let mut open = vec![(None, 0.0, 0)];
    while let Some((caller, mut left, depth)) = open.pop() {
        let mut next = called.get(&caller).cloned().unwrap_or_default();
        next.sort_by_key(|frame| std::cmp::Reverse(totals[*frame]));
        for frame in next {
            let width = share(totals[frame]);
            let function = profile.functions.get(profile.frames[frame].1 as usize);
            let (Some(function), true) = (function, width >= NARROWEST_FRAME) else {
                continue;
            };
            let class = match function.is_in_kernel() {
                true => " class=\"kernel\"",
                false => "",
            };
            let name = match width >= NARROWEST_NAME {
                true => safe(function.name.as_deref().unwrap_or("unknown")),
                false => String::new(),
            };
            frames += &format!(
                "<div{class} style=\"left:{left:.2}%;width:{width:.2}%;top:{}px\" \
                 title=\"{}  {}\">{name}</div>\n",
                depth * FRAME_HEIGHT,
                safe(&function.title()),
                percent(width)
            );
            height = height.max(depth + 1);
            if depth + 1 < DEEPEST {
                open.push((Some(frame), left, depth + 1));
            }
            left += width;
        }
    }
    match height {
        0 => String::new(),
        _ => format!(
            "<small>Callers on top · kernel in gray</small>\n<div class=\"flames\" style=\"height:{}px\">\n{frames}</div>\n",
            height * FRAME_HEIGHT
        ),
    }
}

fn cells(tag: &str, cells: &[impl AsRef<str>]) -> String {
    let cell = |cell: &_| format!("<{tag}>{}</{tag}>", safe(AsRef::as_ref(cell)));
    cells.iter().map(cell).collect()
}

impl Report {
    pub fn page(&self, running: bool) -> String {
        self.page_in(TimeZone::system(), running)
    }

    pub fn page_in(&self, tz: TimeZone, running: bool) -> String {
        let view = &View {
            tz,
            running,
            saved: true,
            columns: WIDEST,
        };
        let target = format!("{} {}", self.target_name(), self.target.pid);
        let titles = self.titles().into_iter().flatten().chain([target.as_str()]);
        let mut titles: Vec<String> = titles.map(safe).collect();
        let title = titles.remove(0);
        let started = self.started_utc.local(&view.tz, "%-d %b %Y %H:%M UTC%:z");
        titles.push(started);
        titles.push(length(self.duration_ms));
        let below = titles.join(" · ");

        let mut time = String::new();
        let mut rows = String::new();
        let slot_ms = self.slot_ms();
        for (row, (_, _, show)) in self.rows().iter().zip(ROWS) {
            let mut side = String::new();
            if !row.slots.is_empty() {
                side += &chart(&row.slots, slot_ms, show);
                let last = (row.slots.len() as u64 - 1).saturating_mul(slot_ms);
                time = [0, last / 2, last]
                    .map(|ms| format!("<span>{}</span>", clock(ms)))
                    .concat();
            }
            if let Some(text) = &row.beside {
                side += &format!("<small>{text}</small>");
            }
            let class = match row.label.starts_with(' ') {
                true => " class=\"in\"",
                false => "",
            };
            rows += &format!(
                "<tr><td{class}>{}</td>{}<td class=\"chart\">{side}</td></tr>\n",
                row.label.trim_start(),
                cells("td", &row.figures)
            );
        }

        let mut list = String::new();
        if let Some((shown, others)) = self.shares(usize::MAX) {
            let heads = cells("th", &LIST_HEADS);
            list += &format!("<h2>{LIST}</h2>\n<table class=\"list\">\n");
            list += &format!("<tr><th></th>{heads}</tr>\n");
            for (process, figures) in shown {
                let name = process.name.as_deref().unwrap_or("unknown");
                let name = cells("td", &[format!("{name} {}", process.pid)]);
                list += &format!("<tr>{name}{}</tr>\n", cells("td", &figures));
            }
            if let Some(others) = others {
                list += &format!("<tr><td>Others</td>{}</tr>\n", cells("td", &others));
            }
            list += "</table>\n";
        }

        if let (Some(profile), Some((shown, others)), Some(basis)) =
            (&self.profile, self.functions(MOST_ON_PAGE), self.basis())
        {
            let heads = cells("th", &FUNCTION_HEADS);
            list += &format!("<h2>{FUNCTIONS}</h2>\n{}", flames(profile));
            list += &format!("<table class=\"list\">\n<tr><th></th>{heads}</tr>\n");
            for (name, figures) in shown {
                let name = cells("td", &[name]);
                list += &format!("<tr>{name}{}</tr>\n", cells("td", &figures));
            }
            if let Some(others) = others {
                list += &format!("<tr><td>Others</td><td>{others}</td><td></td></tr>\n");
            }
            list += &format!("</table>\n<small>{basis}</small>\n");
        }

        if let (Some(rows), Some(basis)) = (self.call_rows(usize::MAX), self.call_basis()) {
            let heads = cells("th", &CALL_HEADS);
            list += &format!("<h2>{CALLS}</h2>\n<table class=\"list calls\">\n");
            list += &format!("<tr><th></th>{heads}<th>errors</th></tr>\n");
            for (name, figures, errors) in rows {
                let (name, errors) = (cells("td", &[name]), cells("td", &[errors]));
                list += &format!("<tr>{name}{}{errors}</tr>\n", cells("td", &figures));
            }
            list += &format!("</table>\n<small>{basis}</small>\n");
        }

        let mut notes = String::new();
        for (style, note) in self.notes(view) {
            let class = match style {
                Style::Alert => " class=\"alert\"",
                _ => "",
            };
            notes += &format!("<li{class}>{}</li>\n", safe(&note));
        }
        if !notes.is_empty() {
            notes = format!("<ul>\n{notes}</ul>\n");
        }

        let heads = cells("th", &["", "mean", "max", "last"]);
        let version = safe(&self.app_version);
        let interval = interval(self);
        format!(
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta http-equiv=\"Content-Security-Policy\" \
             content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
             <meta name=\"viewport\" content=\"width=device-width\">\n\
             <title>{title}</title>\n<style>\n{STYLE}</style>\n</head>\n<body>\n\
             <header><h1>{title}</h1><p>{below}</p></header>\n\
             <table class=\"rows\">\n\
             <tr>{heads}<th class=\"chart\"><div class=\"time\">{time}</div></th></tr>\n\
             {rows}</table>\n{list}{notes}\
             <footer>Process Analyzer {version} · one sample every {interval}</footer>\n\
             </body>\n</html>\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::profile::{Frame, Function};
    use crate::timeline::Part;
    use crate::timeline::tests::{FAILED, add_container, add_group, part, recorder};
    use crate::trace::{Call, SystemCalls};
    use serde_json::json;

    fn page(report: &Report) -> String {
        report.page_in(TimeZone::UTC, false)
    }

    #[test]
    fn the_page_has_what_the_summary_has() {
        let mut report = family();
        report.samples.skipped = 2;
        report.state = State::Incomplete;
        let (page, text) = (page(&report), summary(&report));
        for row in report.rows() {
            let label = row.label.trim();
            let [mean, max, last] = &row.figures[..] else {
                panic!("{label}");
            };
            let cells = format!(">{label}</td><td>{mean}</td><td>{max}</td><td>{last}</td>");
            assert!(page.contains(&cells), "{label}");
            let line = format!(
                "{:<COLUMN$}{mean:>COLUMN$}{max:>COLUMN$}{last:>COLUMN$}",
                row.label
            );
            assert!(text.contains(&line), "{label}");
        }
        let notes = "<li class=\"alert\">Incomplete</li>\n<li>2 samples skipped</li>\n";
        assert!(page.contains(notes));
        assert!(page.contains("<p>15 Jan 2027 08:00 UTC+00:00 · 2 s</p>"));
        // The summary adds the smaller ones to the others.
        assert!(!text.contains("process 43 43") && page.contains("<td>process 43 43</td>"));
        assert!(text.contains("  Others                        12% "));
        assert!(page.contains("<td>Others</td><td>9%</td>"));
    }

    #[test]
    fn missing_data_interrupts_the_line() {
        let mib = |n: u64| Reading::Value(n << 20);
        let readings = [mib(1), mib(2), FAILED, mib(4), mib(3)];
        let page = page(&build(&with(Metric::Memory, &readings), None));
        assert_eq!(page.matches("<svg").count(), 1);
        let line = "class=\"line\" d=\"M0 32.5L0.5 32.5L1.5 23.0L2 23.0\
                    M3 4.0L3.5 4.0L4.5 13.5L5 13.5\"";
        assert!(page.contains(line), "{page}");
        for title in [
            "0:00:01  2.0 MiB",
            "0:00:02  not measured",
            "0:00:04  3.0 MiB",
        ] {
            assert!(page.contains(&format!("<title>{title}</title>")), "{title}");
        }
        let axis = "<span>0:00:00</span><span>0:00:02</span><span>0:00:04</span>";
        assert!(page.contains(axis));
    }

    #[test]
    fn a_long_chart_keeps_its_peaks() {
        let mut slots = vec![Some(1.0); SLOTS];
        slots[401] = Some(50.0);
        let chart = chart(&slots, 1000, count);
        assert_eq!(chart.matches("<rect").count(), MOST_STEPS);
        assert!(chart.contains("<title>0:06:39  50</title>"));
    }

    fn with_names(text: &str) -> Report {
        let mut recorder = recorder();
        let child = Part {
            name: Some(text.into()),
            ..part(43, 8, 0, 1)
        };
        add_group(&mut recorder, 0, 0, vec![part(42, 7, 0, 1), child]);
        let mut report = build(&recorder, None);
        report.settings.label = Some(text.into());
        report.target.name = Reading::Value(text.into());
        report.app_version = text.into();
        report.profile = profiled().profile;
        for function in &mut report.profile.as_mut().unwrap().functions {
            *function = Function {
                name: Some(text.into()),
                file: Some(text.into()),
            };
        }
        report.system_calls = Some(SystemCalls {
            calls: vec![Call {
                name: text.into(),
                errors: [(text.into(), 1)].into(),
                ..Call::default()
            }],
            ..SystemCalls::default()
        });
        report
    }

    #[test]
    fn every_function_stands_below_its_caller() {
        let page = page(&profiled());
        let frame = |class, left, width, top, title: &str, name| {
            format!(
                "<div{class} style=\"left:{left}%;width:{width}%;top:{top}px\" \
                 title=\"{title}\">{name}</div>\n"
            )
        };
        let kernel = " class=\"kernel\"";
        let frames = [
            frame("", "0.00", "90.00", 0, "_start (demo)  90%", "_start"),
            frame("", "90.00", "10.00", 0, "main (demo)  10%", "main"),
            frame(kernel, "90.00", "10.00", 19, "copy [kernel]  10%", "copy"),
            frame("", "0.00", "90.00", 19, "main (demo)  90%", "main"),
            frame("", "0.00", "90.00", 38, "burn (demo)  90%", "burn"),
        ];
        let flames = format!("style=\"height:57px\">\n{}</div>\n", frames.concat());
        assert!(page.contains(&flames), "{page}");
        assert!(page.contains("<td>burn (demo)</td><td>90%</td><td>90%</td>"));
        assert!(page.contains("<small>10 stacks at 99 per second"));
    }

    #[test]
    fn an_opened_profile_can_contain_anything() {
        let mut report = profiled();
        let profile = report.profile.as_mut().unwrap();
        for frame in &mut profile.frames {
            *frame = Frame(Some(7), 9, u64::MAX);
        }
        page(&report);
        let profile = report.profile.as_mut().unwrap();
        (profile.stacks, profile.frames) = (0, Vec::new());
        assert!(!page(&report).contains("class=\"flames\""));
    }

    #[test]
    fn names_never_become_code() {
        let hostile = "</title></style>\"'><script src=//x>alert(1)</script>\
                       <img src=x onerror=alert(1)>&lt;\u{202e}\u{1b}\n";
        let harmless = page(&with_names("name"));
        let page = page(&with_names(hostile));
        for mark in ['<', '>', '"', '\''] {
            let count = |page: &str| page.matches(mark).count();
            assert_eq!(count(&page), count(&harmless), "{mark}");
        }
        // The title, the heading, the target, the child and the version, three in
        // each of five frames, two for each of two functions, and a system call
        // with its error.
        assert_eq!(
            page.matches("&lt;/title&gt;").count(),
            5 + 5 * 3 + 2 * 2 + 2
        );
        assert!(page.contains(r"&amp;lt;\u{202e}\u{1b}\n"));
        assert!(!page.contains(|c| c != '\n' && is_deceptive(c)));
    }

    #[test]
    fn the_page_needs_nothing_else() {
        let page = page(&family());
        let policy = "content=\"default-src 'none'; style-src 'unsafe-inline'\"";
        assert!(page.contains(policy));
        for part in ["<script", "<link", "<img", "://", "url(", "@import", "src="] {
            assert!(!page.contains(part), "{part}");
        }
    }

    #[test]
    fn what_stays_private_is_not_in_the_page() {
        const MARKER: &str = "PRIVATE";
        let mut recorder = recorder();
        add_container(&mut recorder, 0, 1, vec![part(42, 7, 0, 1)], 0);
        let mut json = serde_json::to_value(build(&recorder, None)).unwrap();
        let exe = json!({"path": MARKER, "device": 1, "inode": 2});
        for (path, value) in [
            ("/id", json!(MARKER)),
            ("/analyzer/boot_id", json!(MARKER)),
            ("/target/boot_id", json!(MARKER)),
            ("/target/control_group", json!(MARKER)),
            ("/target/exe", exe.clone()),
            ("/system/kernel", json!(MARKER)),
            ("/programs/0/name", json!(MARKER)),
            ("/programs/0/exe", exe),
            (
                "/stop",
                json!({"reason": "analyzer_error", "exit": null, "detail": MARKER}),
            ),
            (
                "/gpu",
                json!({
                    "used": true, "driver": MARKER, "problem": MARKER,
                    "cards": [{"name": MARKER, "memory_bytes": 1}]
                }),
            ),
        ] {
            *json.pointer_mut(path).expect(path) = value;
        }
        json["container"] = json!({
            "id": MARKER, "name": "shop", "image": MARKER,
            "cpu_limit_percent": 200, "memory_limit_bytes": null, "oom_kills": 0
        });
        let text = json.to_string();
        assert_eq!(text.matches(MARKER).count(), 14);
        let page = page(&Report::parse(text.as_bytes()).unwrap());
        assert!(!page.contains(MARKER));
        assert!(page.contains("<h1>shop</h1>"));
        assert!(page.contains("<small>limit 200%</small>"));
        assert!(page.contains("GPU not readable") && page.contains("internal error"));
    }
}
