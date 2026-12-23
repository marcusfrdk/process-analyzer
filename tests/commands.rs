mod common;

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use common::*;
use rustix::process::Signal;

#[test]
fn invalid_usage_exits_with_2_and_saves_nothing() {
    let home = Home::new("usage");
    let target = Target::idle();
    let pid = target.id().to_string();
    for args in [
        &["--interval", "99ms"][..],
        &["--interval", "61s"],
        &["--interval", "0s"],
        &["--interval", "1"],
        &["--duration", "0s"],
        &["--duration", "999ms"],
        &["--interval", "10s", "--duration", "9s"],
        &["--unknown"],
        &["extra"],
    ] {
        let mut all = vec![pid.as_str()];
        all.extend(args);
        let ended = ended(home.run(&all)).expect(2);
        assert!(
            ended.out.is_empty() && ended.err.starts_with("error: "),
            "{ended:?}"
        );
    }
    for args in [
        &[][..],
        &["report"],
        &["report", "list", "--json"],
        &["report", "list", "--html"],
        &["compare"],
        &["help"],
        &["0"],
    ] {
        ended(home.run(args)).expect(2);
    }
    assert!(!home.0.join(".local").exists());
}

#[test]
fn both_limits_of_the_interval_work() {
    let target = Target::idle();
    let home = Home::new("fastest");
    let fastest = home.run(&[
        &target.id().to_string(),
        "--interval",
        "100ms",
        "--duration",
        "100ms",
    ]);
    ended(fastest).expect(0);
    // A busy computer may skip the second sample.
    let samples = &home.report()["samples"];
    let count = |name: &str| samples[name].as_u64().unwrap();
    assert!(count("taken") + count("skipped") >= 2, "{samples}");

    let home = Home::new("slowest");
    home.start(target.id(), &["--interval", "60s"])
        .stop()
        .expect(0);
    assert_eq!(home.report()["settings"]["interval_ms"], 60_000);
}

#[test]
fn every_option_reaches_the_report() {
    let home = Home::new("options");
    let target = Target::idle();
    let output = home.0.join("mine");
    let ended = ended(home.run(&[
        &target.id().to_string(),
        "--duration",
        "300ms",
        "--interval",
        "100ms",
        "--label",
        "a name",
        "--quiet",
        "--output",
        output.to_str().unwrap(),
    ]))
    .expect(0);
    let report = read_json(&output);
    assert_eq!(
        report["settings"],
        serde_json::json!({"interval_ms": 100, "duration_ms": 300, "label": "a name"})
    );
    assert_eq!(report["stop"]["reason"], "duration");
    assert!(ended.out.starts_with("a name "));
    assert!(home.files().is_empty());
}

#[test]
fn help_and_version_go_to_standard_output() {
    let home = Home::new("help");
    let help = ended(home.run(&["--help"])).expect(0);
    assert!(help.err.is_empty());
    for text in [
        "~/.local/share/process-analyzer/reports/",
        "They are private.",
        "Summaries are not sanitized",
        "--output",
    ] {
        assert!(help.out.contains(text), "{text}");
    }
    assert!(help.out.lines().count() <= 24, "{}", help.out);
    assert!(help.out.lines().all(|line| line.chars().count() <= 80));
    let version = ended(home.run(&["--version"])).expect(0);
    assert_eq!(
        version.out,
        format!("process-analyzer {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(version.err.is_empty());
}

#[test]
fn streams_and_messages() {
    let home = Home::new("streams");
    let target = Target::idle();
    let pid = target.id().to_string();
    let recorded = ended(home.run(&[&pid, "--duration", "200ms", "--interval", "100ms"])).expect(0);

    let path = home.report_path().unwrap();
    let path = path.to_str().unwrap();
    let id = home.report()["id"].as_str().unwrap().to_string();
    assert_eq!(recorded.err, format!("Saved {path}\n"));

    assert!(path.ends_with(&format!("/.local/share/process-analyzer/reports/{id}.json")));
    assert!(!home.0.join("elsewhere").exists());
    assert_eq!(
        start_ticks(target.id()),
        home.report()["target"]["start_ticks"]
    );
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    assert!(!stat.contains(") Z ") && !stat.contains(") T "), "{stat}");

    assert!(
        recorded.out.starts_with(&format!("sh {pid}  ")),
        "{recorded:?}"
    );
    assert!(!recorded.out.contains('/') || !recorded.out.contains(path));
    assert!(!recorded.out.contains('\x1b'));
    let opened = ended(home.run(&["report", "last"])).expect(0);
    assert_eq!((opened.out, opened.err), (recorded.out, String::new()));

    let mut elsewhere = home.command();
    let elsewhere = elsewhere
        .args(["report", &id])
        .env("TZ", "Asia/Tokyo")
        .output()
        .unwrap();
    let elsewhere = ended(elsewhere).expect(0).out;
    let here = ended(home.run(&["report", &id])).out;
    let split = |text: &str| {
        let (header, rest) = text.split_once('\n').unwrap();
        (header.to_string(), rest.to_string())
    };
    let ((there, elsewhere), (here, facts)) = (split(&elsewhere), split(&here));
    assert_ne!(there, here);
    assert_eq!(elsewhere, facts);

    let json = ended(home.run(&["report", "last", "--json"])).expect(0);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json.out).unwrap(),
        home.report()
    );
    let missing = ended(home.run(&["report", "2000"])).expect(1);
    assert!(missing.out.is_empty() && missing.err.starts_with("No saved report"));
}

#[test]
fn quiet_prints_one_line_and_the_summary() {
    let home = Home::new("quiet");
    let target = Target::idle();
    let pid = target.id().to_string();
    let ended = ended(home.run(&[
        &pid,
        "--quiet",
        "--duration",
        "200ms",
        "--interval",
        "100ms",
    ]))
    .expect(0);
    let path = home.report_path().unwrap();
    assert_eq!(ended.err, format!("Saved {}\n", path.display()));
    let rows = [
        "Processes",
        "CPU",
        "Memory",
        "Swap",
        "Threads",
        "Descriptors",
        "Files",
        "Sockets",
        "Pipes",
        "Other",
        "Read",
        "Write",
        "GPU ",
        "GPU memory",
    ];
    let table = ended.out.lines().skip(3);
    let labels: Vec<_> = table.take_while(|line| !line.is_empty()).collect();
    assert_eq!(labels.len(), rows.len(), "{}", ended.out);
    for (line, row) in labels.iter().zip(rows) {
        assert!(line.trim_start().starts_with(row), "{line}");
    }
}

#[test]
fn quiet_still_reports_a_failed_save() {
    let home = Home::new("quiet-failure");
    let target = Target::idle();
    let recording = home.start(target.id(), &["--quiet"]);
    let before = home.report();
    fs::set_permissions(home.reports(), fs::Permissions::from_mode(0o500)).unwrap();
    let ended = recording.stop().expect(1);
    let path = home.report_path().unwrap();
    assert_eq!(ended.err.lines().count(), 1);
    assert!(
        ended.err.starts_with("The report could not be saved: "),
        "{ended:?}"
    );
    assert!(ended.err.contains("remains: ") && ended.err.contains(path.to_str().unwrap()));
    assert!(ended.out.contains("\n\n  Not saved\n"), "{}", ended.out);
    assert_eq!(home.report(), before);
}

#[test]
fn a_target_that_cannot_be_observed_exits_with_3() {
    let home = Home::new("unobservable");
    let mut target = Target::idle();
    target.kill();
    let stat = format!("/proc/{}/stat", target.id());
    wait_for("the target ends", || {
        fs::read_to_string(&stat)
            .unwrap()
            .contains(") Z ")
            .then_some(())
    });
    let pid = target.id().to_string();
    let exited = ended(home.run(&[&pid])).expect(3);
    assert_eq!(exited.err, format!("{pid} has already exited.\n"));
    target.collect();
    let absent = ended(home.run(&[&pid])).expect(3);
    assert_eq!(absent.err, format!("There is no process {pid}.\n"));

    // PID 1 belongs to root, and PID 2 is a kernel thread.
    for pid in ["1", "2"] {
        let name = fs::read_to_string(format!("/proc/{pid}/comm"));
        if pid == "2" && !name.is_ok_and(|name| name == "kthreadd\n") {
            continue; // There are no kernel threads in a container.
        }
        if user().is_some() {
            continue; // With sudo, nothing is refused.
        }
        let refused = ended(home.run(&[pid, "--duration", "1s"])).expect(3);
        let line = format!("{pid} requires root. Use sudo.\n");
        assert_eq!((refused.err, refused.out), (line, String::new()));
    }

    let (tell, told) = std::sync::mpsc::channel();
    let (finish, finished) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        tell.send(rustix::thread::gettid().as_raw_pid()).unwrap();
        let _ = finished.recv();
    });
    let id = told.recv().unwrap();
    let thread = ended(home.run(&[&id.to_string()])).expect(3);
    let owner = std::process::id();
    assert_eq!(thread.err, format!("{id} is a thread. Use {owner}.\n"));
    drop(finish);
    worker.join().unwrap();
    assert!(!home.0.join(".local").exists());
}

#[test]
fn an_unwritable_folder_stops_the_tool_before_the_first_sample() {
    let home = Home::new("unwritable");
    let target = Target::idle();
    fs::create_dir_all(home.reports()).unwrap();
    fs::set_permissions(home.reports(), fs::Permissions::from_mode(0o500)).unwrap();
    let ended = ended(home.run(&[&target.id().to_string(), "--duration", "1s"])).expect(1);
    assert!(
        ended.err.contains("Permission denied") && ended.err.contains("--output FILE"),
        "{ended:?}"
    );
    assert_eq!(ended.err.lines().count(), 1, "{ended:?}");
    assert!(ended.out.is_empty() && home.files().is_empty());
}

#[test]
fn output_never_replaces_a_file() {
    let home = Home::new("output");
    let target = Target::idle();
    let path = home.0.join("mine.json");
    fs::write(&path, "precious").unwrap();
    let pid = target.id().to_string();
    let refused = ended(home.run(&[&pid, "--output", path.to_str().unwrap()])).expect(1);
    assert!(refused.err.contains("already exists") && refused.err.contains("choose another name"));
    assert_eq!(fs::read_to_string(&path).unwrap(), "precious");

    fs::remove_file(&path).unwrap();
    let hold = Hold::new(&home);
    let args = ["--output", path.to_str().unwrap()];
    let recording = home.start_unchecked(target.id(), &args, hold.at(FIRST_SAMPLE));
    let held = hold.reached();
    fs::write(&path, "precious").unwrap();
    drop(held);
    let ended = recording.end().expect(1);
    assert!(
        ended.err.contains("in the meantime") && ended.out.is_empty(),
        "{ended:?}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
    let left: Vec<_> = fs::read_dir(&home.0)
        .unwrap()
        .map(|file| file.unwrap().file_name())
        .collect();
    assert_eq!(left.len(), 2, "{left:?}");
}

#[test]
fn folders_and_files_are_private_despite_the_umask() {
    let home = Home::new("modes");
    let target = Target::idle();
    let mut command = Command::new("sh");
    home.prepare(&mut command);
    let hold = Hold::new(&home);
    hold.at(FINAL_SAVE)(&mut command);
    let script = format!(
        "umask 000; exec {} {} --duration 100ms --interval 100ms",
        home.program().display(),
        target.id()
    );
    let mut child = command
        .args(["-c", &script])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mode = |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let held = hold.reached();
    assert_eq!(mode(&home.report_path().unwrap()), 0o600);
    drop(held);
    assert!(child.wait().unwrap().success());
    assert_eq!(mode(&home.report_path().unwrap()), 0o600);
    let mut folder = home.reports();
    while folder != home.0 {
        assert_eq!(mode(&folder), 0o700, "{folder:?}");
        folder.pop();
    }
}

#[test]
fn reports_are_found_by_name_and_by_path() {
    let home = Home::new("lookup");
    let target = Target::idle();
    let empty = ended(home.run(&["report", "list"])).expect(0);
    assert_eq!(empty.out, "There are no saved reports yet.\n");
    ended(home.run(&["report", "last"])).expect(1);

    let pid = target.id().to_string();
    let args = [
        &pid,
        "--duration",
        "100ms",
        "--interval",
        "100ms",
        "--label",
        "first",
    ];
    ended(home.run(&args)).expect(0);
    let id = home.report()["id"].as_str().unwrap().to_string();
    let text = fs::read_to_string(home.report_path().unwrap()).unwrap();

    let copy = |new_id: &str, started: &str| {
        let mut report: serde_json::Value = serde_json::from_str(&text).unwrap();
        report["id"] = new_id.into();
        report["started_utc"] = started.into();
        report["settings"]["label"] = new_id.into();
        report["duration_ms"] = 100.into();
        fs::write(
            home.reports().join(format!("{new_id}.json")),
            report.to_string(),
        )
        .unwrap();
    };
    let same = "2037-01-01T00:00:00.000Z";
    copy("20370101T000000Z-7", same);
    copy("20370101T000000Z-7-2", same);
    copy("20370101T000000Z-7-10", same);
    copy("20360101T000000Z-7", "2036-01-01T00:00:00.000Z");
    fs::write(home.reports().join("copy.json"), &text).unwrap();
    fs::write(home.reports().join("notes.json"), "{}").unwrap();
    fs::write(home.reports().join("notes.txt"), "").unwrap();

    let list = ended(home.run(&["report", "list"])).expect(0);
    assert!(list.err.is_empty(), "{list:?}");
    let ids: Vec<_> = list
        .out
        .lines()
        .skip(1)
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "20370101T000000Z-7-10",
            "20370101T000000Z-7-2",
            "20370101T000000Z-7",
            "20360101T000000Z-7",
            &id
        ]
    );
    let line = list.out.lines().last().unwrap();
    for part in [format!("sh ({pid})"), "first".into(), "complete".into()] {
        assert!(line.contains(&part), "{part}: {line}");
    }
    let copied = list.out.lines().nth(1).unwrap();
    assert!(copied.contains(" 0.1 s "), "{copied}");

    let opens = |wanted: &str, id: &str| {
        let run = |args: &[&str]| {
            let mut command = home.command();
            let command = command.current_dir(home.reports()).args(args);
            ended(command.output().unwrap()).expect(0).out
        };
        let json = run(&["report", wanted, "--json"]);
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json["id"], id, "{wanted}");
        let label = json["settings"]["label"].as_str().unwrap();
        assert!(run(&["report", wanted]).starts_with(&format!("{label}  sh ")));
    };
    opens("last", "20370101T000000Z-7-10");
    opens("2036", "20360101T000000Z-7");
    opens("20370101T000000Z-7", "20370101T000000Z-7");
    opens("copy.json", &id);
    fs::write(home.reports().join("last"), &text).unwrap();
    opens("./last", &id);
    opens(home.reports().join("last").to_str().unwrap(), &id);

    let ambiguous = ended(home.run(&["report", "2037"])).expect(1);
    assert!(ambiguous.err.contains("ambiguous") && ambiguous.err.contains("20370101T000000Z-7-10"));
    ended(home.run(&["report", "no.json"])).expect(1);
    ended(home.run(&["report", "./notes.json"])).expect(1);

    let newer = text.replace("\"schema_version\":2", "\"schema_version\":3");
    fs::write(home.reports().join("20380101T000000Z-7.json"), newer).unwrap();
    let refused = ended(home.run(&["report", "2038"])).expect(1);
    assert!(
        refused.err.contains("version 3") && refused.err.contains("version 2"),
        "{refused:?}"
    );
    let list = ended(home.run(&["report", "list"])).expect(0);
    assert!(
        list.err.contains("version 2") && !list.out.contains("2038"),
        "{list:?}"
    );
}

fn record(home: &Home, pid: u32, label: &str) -> String {
    let before = home.files();
    let pid = pid.to_string();
    let args = [&pid, "--duration", "100ms", "--interval", "100ms"];
    ended(home.run(&[&args[..], &["--label", label]].concat())).expect(0);
    let mut new = home.files();
    new.retain(|name| !before.contains(name));
    new[0].trim_end_matches(".json").to_string()
}

/// What `pa` with these arguments writes to a terminal.
fn on_screen(home: &Home, args: &[&str]) -> (String, Ended) {
    let (mut window, path) = terminal();
    let mut command = home.command();
    command.args(args).stdout(open_terminal(&path));
    command.env_remove("NO_COLOR").stderr(Stdio::piped());
    let ended = Recording::new(&mut command).end();
    rustix::io::ioctl_fionbio(&window, true).unwrap();
    let mut shown = Vec::new();
    let _ = window.read_to_end(&mut shown);
    (String::from_utf8(shown).unwrap(), ended)
}

#[test]
fn two_reports_are_compared() {
    let home = Home::new("compare");
    let target = Target::idle();
    let before = record(&home, target.id(), "before");
    let after = record(&home, target.id(), "after");

    let with_latest = ended(home.run(&["compare", &before])).expect(0);
    assert!(with_latest.err.is_empty(), "{with_latest:?}");
    let lines: Vec<_> = with_latest.out.lines().collect();
    assert!(lines[0].starts_with("before  sh ") && lines[1].starts_with("after  sh "));
    assert!(lines[4].ends_with(" before      after     change"));
    assert!(lines[5].starts_with("  Processes            1          1 "));
    assert_eq!(lines.len(), 19, "{lines:#?}");

    let path = home.reports().join(format!("{after}.json"));
    let with_path = ended(home.run(&["compare", &before, path.to_str().unwrap()])).expect(0);
    assert_eq!(with_path.out, with_latest.out);
    let turned = ended(home.run(&["compare", &after, &before])).expect(0);
    assert!(turned.out.starts_with("after  sh "));

    let (shown, ended_there) = on_screen(&home, &["compare", &before]);
    ended_there.expect(0);
    assert_eq!(shown.replace("\r\n", "\n"), with_latest.out);

    for same in [&["compare", "last"][..], &["compare", &before, &before]] {
        let refused = ended(home.run(same)).expect(2);
        assert_eq!(refused.err, "Both are the same report.\n");
        assert!(refused.out.is_empty());
    }
    ended(home.run(&["compare", "1999"])).expect(1);
}

#[test]
fn a_page_goes_to_a_file_and_never_to_the_screen() {
    let home = Home::new("page");
    let target = Target::idle();
    record(&home, target.id(), "a <b>label</b>");
    let page = ended(home.run(&["report", "last", "--html"])).expect(0);
    assert!(page.err.is_empty() && page.out.starts_with("<!DOCTYPE html>\n"));
    assert!(page.out.contains("<h1>a &lt;b&gt;label&lt;/b&gt;</h1>"));
    assert!(page.out.ends_with("</html>\n"));

    let (shown, refused) = on_screen(&home, &["report", "last", "--html"]);
    assert_eq!(refused.err, "Add > report.html to save the page.\n");
    refused.expect(2);
    assert!(shown.is_empty());

    for form in ["--html", "--json"] {
        let mut command = home.command();
        command.args(["report", "last", form]);
        command.stdout(File::create("/dev/full").unwrap());
        let full = ended(command.output().unwrap()).expect(1);
        assert!(
            full.err.starts_with("Cannot write the output: "),
            "{full:?}"
        );
    }
}

#[test]
fn two_recordings_in_one_second_get_two_ids() {
    let home = Home::new("same-second");
    let target = Target::idle();
    // The second can change between the two, so try again if it did.
    for _ in 0..10 {
        let start = || {
            home.start_unchecked(
                target.id(),
                &["--duration", "100ms", "--interval", "100ms"],
                |_| {},
            )
        };
        let (first, second) = (start(), start());
        first.end().expect(0);
        second.end().expect(0);
        let files = home.files();
        assert_eq!(files.len(), 2, "{files:?}");
        for name in &files {
            let report = read_json(&home.reports().join(name));
            assert_eq!(name, &format!("{}.json", report["id"].as_str().unwrap()));
        }
        if files[0][..16] == files[1][..16] {
            let plain = format!("{}-{}", &files[0][..16], target.id());
            assert_eq!(files, [format!("{plain}-2.json"), format!("{plain}.json")]);
            return;
        }
        fs::remove_dir_all(home.reports()).unwrap();
    }
    panic!("two recordings never started in the same second");
}

#[test]
fn hostile_text_never_reaches_the_terminal() {
    let home = Home::new("hostile");
    let mut target = Target::shell(
        "echo ready; read x; printf 'a\\033[2J)\\n\\377b' > /proc/$$/comm; echo; read x",
    );
    target.go_on();
    let comm = format!("/proc/{}/comm", target.id());
    wait_for("the new name", || {
        fs::read(&comm).unwrap().contains(&0xff).then_some(())
    });
    let pid = target.id().to_string();
    let label = "x\x1b]0;t\x07\n\u{202e}y";
    let safe = |ended: &Ended| {
        for text in [&ended.out, &ended.err] {
            let bad = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
            assert!(!text.contains(bad), "{text:?}");
        }
    };
    let args = [
        &pid,
        "--duration",
        "100ms",
        "--interval",
        "100ms",
        "--label",
        label,
    ];
    let recorded = ended(home.run(&args)).expect(0);
    safe(&recorded);
    assert!(
        recorded
            .out
            .contains(&format!(r"a\u{{1b}}[2J)\n\xffb {pid}")),
        "{}",
        recorded.out
    );
    let report = home.report();
    assert_eq!(report["target"]["name"], "a\u{1b}[2J)\n\\xffb");
    assert_eq!(report["settings"]["label"], label);
    for args in [
        &["report", "last"][..],
        &["report", "list"],
        &["report", "last", "--json"],
    ] {
        safe(&ended(home.run(args)).expect(0));
    }

    let path = home.0.join("no\x1b[2J\n\u{202e}/file");
    let path = path.to_str().unwrap();
    for (args, code) in [
        (&[&pid, "--output", path][..], 1),
        (&["report", path], 1),
        (&["report", "\x1b[2J"], 1),
        (&["\x1b[2J\nfake"], 2),
        (&[&pid, "--interval", "\u{202e}1s"], 2),
        (&["--\x1b[2J"], 2),
    ] {
        let refused = ended(home.run(args)).expect(code);
        safe(&refused);
        let lines = refused.err.lines().count();
        assert!(lines == 1 || (code == 2 && lines > 1), "{refused:?}");
    }
    let bytes = std::ffi::OsStr::from_bytes(b"\xff\xfe");
    safe(&ended(home.command().arg(bytes).output().unwrap()).expect(2));
    safe(&ended(home.command().arg("report").arg(bytes).output().unwrap()).expect(1));
}

#[test]
fn a_reader_that_goes_away_changes_nothing() {
    let home = Home::new("closed-pipe");
    let target = Target::idle();
    let mut command = Command::new("sh");
    home.prepare(&mut command);
    let script = format!(
        "({} {} --duration 500ms --interval 100ms 3>&-; echo $? >&3) 3>status 2>&1 | true",
        home.program().display(),
        target.id()
    );
    command
        .current_dir(&home.0)
        .args(["-c", &script])
        .status()
        .unwrap();
    let status = wait_for("the exit status", || {
        let status = fs::read_to_string(home.0.join("status")).ok();
        status.filter(|status| status.ends_with('\n'))
    });
    assert_eq!(status, "0\n");
    assert_eq!(home.report()["state"], "complete");
}

#[test]
fn each_signal_has_its_reason() {
    for (signal, reason) in [
        (Signal::INT, "interrupt"),
        (Signal::TERM, "terminate"),
        (Signal::HUP, "hangup"),
    ] {
        let home = Home::new(reason);
        let target = Target::idle();
        let recording = home.start(target.id(), &["--interval", "100ms"]);
        assert_eq!(home.report()["state"], "recording");
        recording.signal(signal);
        recording.end().expect(0);
        let report = home.report();
        assert_eq!(
            report["stop"],
            serde_json::json!({"reason": reason, "exit": null})
        );
        assert_eq!(report["state"], "complete");
        assert!(!home.files().iter().any(|name| name.ends_with(".tmp")));
    }
}
