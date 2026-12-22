//! What a recording contains and how it ends, with real processes.

mod common;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use rustix::process::{Pid, Resource, Rlimit, Signal};
use serde_json::{Value, json};

const FAST: [&str; 2] = ["--interval", "100ms"];

/// Waits until a recording has taken a few more samples.
fn some_samples() {
    std::thread::sleep(Duration::from_millis(450));
}

fn events<'a>(report: &'a Value, kind: &str) -> Vec<&'a Value> {
    let events = report["events"].as_array().unwrap().iter();
    events.filter(|event| event["kind"] == kind).collect()
}

fn total(report: &Value, metric: &str, figure: &str) -> f64 {
    let figure = &report["totals"][metric][figure];
    figure.get("value").unwrap_or(figure).as_f64().unwrap()
}

#[test]
fn an_own_process_has_every_metric() {
    let home = Home::new("own");
    let target = Target::idle();
    let recording = home.start(target.id(), &FAST);
    let threads = fs::read_to_string(format!("/proc/{}/status", recording.id())).unwrap();
    assert!(threads.contains("Threads:\t1\n"), "{threads}");
    some_samples();
    recording.stop().expect(0);

    let report = home.report();
    for (metric, coverage) in report["coverage"]["metrics"].as_object().unwrap() {
        assert_eq!(
            coverage,
            &json!({"state": "available", "missing": {}}),
            "{metric}"
        );
    }
    // The three values that identify the target.
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    assert_eq!(report["target"]["pid"], target.id());
    assert_eq!(report["target"]["start_ticks"], start_ticks(target.id()));
    assert_eq!(report["target"]["boot_id"], boot_id.trim());
    // The target is unharmed.
    let state = fs::read_to_string(format!("/proc/{}/stat", target.id())).unwrap();
    assert!(state.contains(") S "), "{state}");
}

#[test]
fn a_busy_process_shows_more_cpu_than_an_idle_one() {
    let mean = |name: &str, script: &str| {
        let home = Home::new(name);
        let target = Target::shell(script);
        let pid = target.id().to_string();
        ended(home.run(&[&pid, "--duration", "1s", "--interval", "200ms"])).expect(0);
        total(&home.report(), "cpu_percent", "mean")
    };
    let busy = mean("busy", "echo ready; while :; do :; done");
    let idle = mean("idle", "echo ready; read x");
    assert!(busy > idle + 20.0, "busy {busy}, idle {idle}");
}

#[test]
fn collected_children_count_only_where_they_should() {
    let home = Home::new("collected");
    let file = home.0.join("data");
    // The child does the work: it writes 20 MiB to storage and uses the CPU.
    let mut target = Target::shell(&format!(
        "echo ready; read x; sh -c 'dd if=/dev/zero of={} bs=1M count=20 conv=fsync 2>/dev/null; \
         i=0; while [ $i -lt 400000 ]; do i=$((i+1)); done'; echo; read x",
        file.display()
    ));
    let recording = home.start(target.id(), &FAST);
    target.go_on();
    let mut byte = [0];
    target
        .0
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut byte)
        .unwrap();
    some_samples();
    let ended = recording.stop().expect(0);

    let report = home.report();
    let child_ticks = report["children"]["collected_cpu"]["change"]
        .as_u64()
        .unwrap();
    let own_ticks = report["totals"]["cpu_percent"]["change"].as_u64().unwrap();
    assert!(
        child_ticks > 10 && own_ticks * 4 < child_ticks,
        "own {own_ticks}, child {child_ticks}"
    );
    let written = report["totals"]["write_bytes_per_s"]["change"]
        .as_u64()
        .unwrap();
    assert!(written >= 20 << 20, "{written}");
    // The summary shows the I/O, and not the CPU of the child.
    let row = |label: &str| {
        let mut lines = ended.out.lines().map(str::trim_start);
        lines.find(|line| line.starts_with(label)).unwrap()
    };
    assert!(row("Write").contains(" MiB/s"), "{}", ended.out);
    assert!(!ended.out.contains("child"), "{}", ended.out);
}

#[test]
fn running_children_are_listed_apart() {
    let home = Home::new("children");
    let target = Target::shell("sleep 60 & echo $!; wait");
    let recording = home.start(target.id(), &FAST);
    let ended = recording.stop().expect(0);
    let children = &home.report()["children"];
    assert_eq!(children["running"]["last"]["value"], 1);
    assert!(children["last_check_ms"].is_u64() && children["last_check_utc"].is_string());
    let child = children["names"][0]["pid"].as_u64().unwrap();
    let note = "\n  1 running child, not included\n";
    assert!(ended.out.ends_with(note), "{}", ended.out);
    let child = Pid::from_raw(child as i32).unwrap();
    rustix::process::kill_process(child, Signal::KILL).unwrap();
}

#[test]
fn more_descriptors_than_the_soft_limit() {
    let home = Home::new("descriptors");
    let open: String = (3..10).map(|fd| format!(" {fd}</dev/null")).collect();
    let target = Target::shell(&format!("exec{open}; ulimit -Sn 5; echo ready; read x"));
    let recording = home.start(target.id(), &FAST);
    let ended = recording.stop().expect(0);
    let listed = fs::read_dir(format!("/proc/{}/fd", target.id()))
        .unwrap()
        .count() as u64;
    let report = home.report();
    assert!(listed >= 10);
    assert_eq!(recent(&report, "descriptors")[0], listed);
    assert_eq!(recent(&report, "descriptor_soft_limit")[0], 5);
    let row = ended
        .out
        .lines()
        .find(|line| line.contains("Descriptors"))
        .unwrap();
    let words: Vec<_> = row.split_whitespace().collect();
    let count = listed.to_string();
    let expected = ["Descriptors", &count, &count, &count, "soft", "limit", "5"];
    assert_eq!(words, expected);
}

#[test]
fn an_exited_target_ends_the_recording_without_zeros() {
    let home = Home::new("uncollected");
    let mut target = Target::idle();
    let recording = home.start(target.id(), &FAST);
    some_samples();
    let before = home.report();
    // Nobody collects it, so its files stay readable and show zeros.
    target.kill();
    let ended = recording.end().expect(0);
    let stat = fs::read_to_string(format!("/proc/{}/stat", target.id())).unwrap();
    assert!(stat.contains(") Z "));

    let report = home.report();
    assert_eq!(report["stop"]["reason"], "target_exited");
    assert_eq!(report["state"], "complete");
    let rss = recent(&report, "rss_bytes");
    assert!(
        rss.len() >= 3 && rss.iter().all(|rss| rss.as_u64().unwrap() > 0),
        "{rss:?}"
    );
    assert_eq!(report["samples"]["taken"], rss.len());
    assert_eq!(report["recent"][0], before["recent"][0]);
    let note = ended.out.lines().last().unwrap();
    assert!(
        ["  Killed by SIGKILL", "  Exited, cause unknown"].contains(&note),
        "{}",
        ended.out
    );
}

#[test]
fn one_accepted_sample_is_enough_for_a_report() {
    let home = Home::new("one-sample");
    let mut target = Target::idle();
    let recording = home.start(target.id(), &["--interval", "60s"]);
    target.kill();
    let ended = recording.end().expect(0);
    let report = home.report();
    assert_eq!(report["samples"]["taken"], 1);
    assert_eq!(report["stop"]["reason"], "target_exited");
    assert_eq!(report["state"], "complete");
    // One sample has no rate, which is not the same as zero.
    let row = ended.out.lines().find(|line| line.contains("CPU")).unwrap();
    let words: Vec<_> = row.split_whitespace().collect();
    assert_eq!(words, ["CPU", "n/a", "n/a", "n/a"]);
}

#[test]
fn a_deleted_history_is_not_said_to_remain() {
    let home = Home::new("deleted-history");
    let target = Target::idle();
    let recording = home.start(target.id(), &FAST);
    fs::remove_dir_all(home.reports()).unwrap();
    let ended = recording.stop().expect(1);
    assert!(
        ended.err.contains("No earlier version remains at /"),
        "{ended:?}"
    );
    assert!(ended.out.ends_with("\n  Not saved\n"), "{}", ended.out);
}

#[test]
fn a_target_that_exits_before_the_first_sample_leaves_nothing() {
    let home = Home::new("too-early");
    let mut target = Target::idle();
    let hold = Hold::new(&home);
    let recording = home.start_unchecked(target.id(), &[], hold.at(FIRST_SAMPLE));
    let held = hold.reached();
    // The place is reserved, but there is no report that anyone could see.
    assert_eq!(home.files().len(), 1);
    let list = ended(home.run(&["report", "list"])).expect(0);
    assert_eq!(list.out, "There are no saved reports yet.\n");
    target.kill();
    // Being killed takes a moment, and until then a sample is still valid.
    target.collect();
    drop(held);
    let ended = recording.end().expect(3);
    assert!(
        ended.err.contains("exited before the first sample"),
        "{ended:?}"
    );
    assert!(home.files().is_empty());
}

#[test]
fn a_stop_request_before_the_first_sample_leaves_nothing() {
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        let home = Home::new(&format!("early-stop-{}", signal.as_raw()));
        let target = Target::idle();
        let hold = Hold::new(&home);
        let recording = home.start_unchecked(target.id(), &[], hold.at(FIRST_SAMPLE));
        let held = hold.reached();
        // The place is reserved, but nothing that looks like a report exists.
        assert_eq!(home.files().len(), 1);
        let list = common::ended(home.run(&["report", "list"])).expect(0);
        assert_eq!(list.out, "There are no saved reports yet.\n");
        recording.signal(signal);
        drop(held);
        let ended = recording.end().expect(1);
        assert!(
            ended.err.contains("before the recording began") && ended.out.is_empty(),
            "{ended:?}"
        );
        assert!(home.files().is_empty());
    }
}

#[test]
fn an_ended_main_thread_keeps_the_recording_going() {
    let home = Home::new("main-thread");
    let mut target = Target::python(
        "import ctypes, sys, threading\n\
         def work():\n\
         \x20   sys.stdin.read(1)\n\
         \x20   while True: pass\n\
         threading.Thread(target=work).start()\n\
         print('ready', flush=True)\n\
         ctypes.CDLL(None).pthread_exit(None)",
    );
    let stat = format!("/proc/{}/stat", target.id());
    wait_for("the main thread ends", || {
        fs::read_to_string(&stat)
            .unwrap()
            .contains(") Z ")
            .then_some(())
    });
    let recording = home.start(target.id(), &FAST);
    target.go_on();
    std::thread::sleep(Duration::from_millis(900));
    let ended = recording.stop().expect(0);

    let report = home.report();
    assert_eq!(report["stop"]["reason"], "interrupt");
    assert!(total(&report, "cpu_percent", "mean") > 20.0);
    assert!(
        recent(&report, "threads")
            .iter()
            .all(|threads| threads == 2)
    );
    for metric in [
        "rss_bytes",
        "swap_bytes",
        "kernel_peak_rss_bytes",
        "descriptors",
        "read_bytes",
    ] {
        let readings = recent(&report, metric);
        assert!(
            readings
                .iter()
                .all(|reading| *reading == json!({"missing": "main_thread_exited"})),
            "{metric}"
        );
    }
    assert_eq!(
        report["target"]["exe"],
        json!({"missing": "main_thread_exited"})
    );
    let row = ended.out.lines().find(|line| line.contains("Memory"));
    let words: Vec<_> = row.unwrap().split_whitespace().collect();
    assert_eq!(words, ["Memory", "n/a", "n/a", "n/a"]);
}

#[test]
fn programs_and_names_that_change() {
    let home = Home::new("programs");
    let mut target =
        Target::shell("echo ready; read x; printf renamed > /proc/$$/comm; read x; exec sleep 60");
    let recording = home.start(target.id(), &FAST);
    some_samples();
    target.go_on();
    some_samples();
    target.go_on();
    some_samples();
    let ended = recording.stop().expect(0);

    let report = home.report();
    let names = events(&report, "name_change");
    assert_eq!(names.len(), 1, "{names:?}");
    assert_eq!(
        (&names[0]["from"], &names[0]["to"]),
        (&json!("sh"), &json!("renamed"))
    );
    assert_eq!(names[0]["origin"], "same_executable");
    let programs = events(&report, "program_change");
    assert_eq!(programs.len(), 1, "{programs:?}");
    assert!(programs[0]["to"].as_str().unwrap().starts_with("sleep ("));
    assert_eq!(report["programs"].as_array().unwrap().len(), 2);
    assert_eq!(report["target"]["name"], "sleep");
    let flagged = report["timeline"].as_array().unwrap().iter();
    assert_eq!(
        flagged
            .filter(|slot| slot["mixed_programs"] == true)
            .count(),
        1
    );
    let note = "\n  Program changed at 0:00:0";
    assert!(ended.out.contains(note), "{}", ended.out);
}

#[test]
fn replacing_a_program_on_disk_is_no_program_change() {
    let home = Home::new("upgrade");
    let program = home.0.join("program");
    let real = fs::canonicalize("/bin/cat").unwrap();
    copy_program(&real, &program);
    let mut child = Command::new(&program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
    let target = Target(child);
    let recording = home.start(target.id(), &FAST);
    some_samples();
    let update = home.0.join("update");
    copy_program(&real, &update);
    fs::rename(&update, &program).unwrap();
    some_samples();
    recording.stop().expect(0);
    let report = home.report();
    assert_eq!(report["events"], json!([]));
    assert!(
        report["target"]["exe"]["path"]
            .as_str()
            .unwrap()
            .ends_with("/program (deleted)")
    );
}

#[test]
fn nohup_keeps_the_recording_going() {
    let home = Home::new("nohup");
    let target = Target::idle();
    let mut command = Command::new("nohup");
    home.prepare(&mut command);
    command.arg(PROGRAM).arg(target.id().to_string()).args(FAST);
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    home.await_report();
    signal(&child, Signal::HUP);
    some_samples();
    assert!(
        child.try_wait().unwrap().is_none(),
        "SIGHUP ended the recording"
    );
    signal(&child, Signal::INT);
    assert!(child.wait().unwrap().success());
    assert_eq!(home.report()["stop"]["reason"], "interrupt");
}

#[test]
fn the_first_ctrl_c_does_not_disturb_the_final_save() {
    let home = Home::new("late-ctrl-c");
    let target = Target::idle();
    let hold = Hold::new(&home);
    let args = ["--duration", "200ms", "--interval", "100ms"];
    let recording = home.start_unchecked(target.id(), &args, hold.at(FINAL_SAVE));
    let held = hold.reached();
    recording.signal(Signal::INT);
    std::thread::sleep(Duration::from_millis(100));
    drop(held);
    recording.end().expect(0);
    let report = home.report();
    assert_eq!(
        (&report["stop"]["reason"], &report["state"]),
        (&json!("duration"), &json!("complete"))
    );
}

#[test]
fn the_second_ctrl_c_ends_everything_at_once() {
    let home = Home::new("forced");
    let target = Target::idle();
    let hold = Hold::new(&home);
    let recording = home.start_unchecked(target.id(), &FAST, hold.at(FINAL_SAVE));
    home.await_report();
    let path = home.report_path().unwrap();
    let checkpoint = fs::read(&path).unwrap();
    recording.signal(Signal::INT);
    let held = hold.reached();
    // Shutdown has begun: the tool is about to save.
    let pid = recording.id();
    recording.signal(Signal::INT);
    let ended = recording.end().expect(1);
    drop(held);
    assert!(ended.out.is_empty() && ended.err.is_empty(), "{ended:?}");
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(fs::read(&path).unwrap(), checkpoint);
    let opened = common::ended(home.run(&["report", "last"])).expect(0);
    assert!(
        opened.out.contains("\n  Interrupted, last saved "),
        "{}",
        opened.out
    );
}

#[test]
fn a_killed_analyzer_leaves_an_interrupted_report() {
    let home = Home::new("killed");
    let target = Target::idle();
    let recording = home.start(target.id(), &FAST);
    let state = || {
        let list = ended(home.run(&["report", "list"])).expect(0).out;
        list.lines()
            .nth(1)
            .unwrap()
            .split_whitespace()
            .last()
            .unwrap()
            .to_string()
    };
    assert_eq!(state(), "recording");
    let live = ended(home.run(&["report", "last"])).expect(0);
    assert!(live.out.contains("\n  Still recording, last saved "));
    recording.signal(Signal::KILL);
    recording.end();
    assert_eq!(state(), "interrupted");
    let gone = ended(home.run(&["report", "last"])).expect(0);
    assert!(gone.out.contains("\n  Interrupted, last saved "));

    // A running process with the same PID, but another start time or boot, is
    // not the analyzer either.
    let path = home.report_path().unwrap();
    let mut report = read_json(&path);
    report["analyzer"]["pid"] = target.id().into();
    for (start, boot_id, expected) in [
        (
            start_ticks(target.id()),
            report["analyzer"]["boot_id"].clone(),
            "recording",
        ),
        (
            start_ticks(target.id()) + 1,
            report["analyzer"]["boot_id"].clone(),
            "interrupted",
        ),
        (
            start_ticks(target.id()),
            json!("another boot"),
            "interrupted",
        ),
    ] {
        report["analyzer"]["start_ticks"] = start.into();
        report["analyzer"]["boot_id"] = boot_id;
        fs::write(&path, report.to_string()).unwrap();
        assert_eq!(state(), expected);
    }
}

#[test]
fn a_replaced_report_is_left_alone() {
    let home = Home::new("replaced");
    let target = Target::idle();
    let recording = home.start(target.id(), &FAST);
    let path = home.report_path().unwrap();
    let other = home.0.join("other");
    fs::write(&other, "precious").unwrap();
    fs::rename(&other, &path).unwrap();
    let ended = recording.stop().expect(1);
    assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
    assert!(ended.out.ends_with("\n  Not saved\n"), "{}", ended.out);
    assert!(ended.err.contains("was left alone"));
    assert_eq!(ended.err.lines().count(), 1, "{ended:?}");
    let kept = ended
        .err
        .lines()
        .last()
        .unwrap()
        .rsplit(' ')
        .next()
        .unwrap();
    let opened = common::ended(home.run(&["report", kept])).expect(0);
    assert_eq!(opened.out.lines().next(), ended.out.lines().next());
}

#[test]
fn private_details_of_the_target_are_never_stored() {
    let home = Home::new("private");
    let marker = "SECRETMARKER";
    let file = home.0.join(format!("file-{marker}"));
    fs::write(&file, marker).unwrap();
    let script = format!("exec 9<'{}'; echo ready; read x", file.display());
    let mut command = Command::new("sh");
    command
        .args(["-c", &script, &format!("argument-{marker}")])
        .env("VARIABLE", marker);
    let target = Target::new(&mut command);
    let cmdline = fs::read(format!("/proc/{}/cmdline", target.id())).unwrap();
    assert!(String::from_utf8_lossy(&cmdline).contains(marker));
    let ended = ended(home.run(&[
        &target.id().to_string(),
        "--duration",
        "300ms",
        "--interval",
        "100ms",
    ]))
    .expect(0);
    let text = fs::read_to_string(home.report_path().unwrap()).unwrap();
    assert!(!text.contains(marker) && !ended.out.contains(marker) && !ended.err.contains(marker));
}

#[test]
fn an_analyzer_error_still_saves_the_recording() {
    let home = Home::new("analyzer-error");
    let target = Target::idle();
    let hold = Hold::new(&home);
    let messages = home.0.join("messages");
    let recording = home.start_unchecked(target.id(), &FAST, |command| {
        hold.at(FINAL_SAVE)(command);
        command.stderr(File::create(&messages).unwrap());
    });
    home.await_report();
    let pid = Pid::from_child(recording.child());
    let change = |current| {
        let limit = Rlimit {
            current: Some(current),
            maximum: Some(4096),
        };
        rustix::process::prlimit(Some(pid), Resource::Nofile, limit).unwrap();
    };
    // poll(2) refuses to wait for more descriptors than the limit allows, so
    // the tool can no longer wait for anything.
    change(1);
    let told = || fs::read_to_string(&messages).unwrap();
    wait_for("the error", || {
        told()
            .contains("Cannot wait for the next sample")
            .then_some(())
    });
    change(4096);
    drop(hold.reached());
    let ended = recording.end().expect(1);
    assert!(told().contains("\nSaved /"), "{}", told());
    assert!(ended.out.ends_with("\n  Stopped by an internal error\n"));
    let report = home.report();
    assert_eq!(report["stop"]["reason"], "analyzer_error");
    assert_eq!(report["state"], "complete");
}

// ------------------------------------------------------------ the terminal

/// A pseudo-terminal: the end that a terminal window holds, and the path of
/// the end that programs use.
fn terminal() -> (File, String) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let window = openpt(flags).unwrap();
    grantpt(&window).unwrap();
    unlockpt(&window).unwrap();
    let path = ptsname(&window, Vec::new()).unwrap().into_string().unwrap();
    (window.into(), path)
}

fn open_terminal(path: &str) -> File {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOCTTY.bits().cast_signed();
    File::options()
        .read(true)
        .write(true)
        .custom_flags(flags)
        .open(path)
        .unwrap()
}

/// What a terminal shows after a program has written this. It knows only the
/// codes that the panel uses, and fails on any other.
fn screen(written: &str, columns: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    let (mut row, mut column) = (0, 0);
    let mut rest = written.chars();
    while let Some(c) = rest.next() {
        match c {
            '\r' => column = 0,
            '\n' => row += 1,
            '\x1b' => {
                assert_eq!(rest.next(), Some('['));
                let mut code = String::new();
                while !code.ends_with(|c: char| c.is_ascii_alphabetic()) {
                    code.push(rest.next().unwrap());
                }
                let cut: String = lines[row].chars().take(column).collect();
                match code.split_at(code.len() - 1) {
                    (_, "m") => {}
                    (up, "A") => row -= up.parse::<usize>().unwrap(),
                    ("", "K") => lines[row] = cut,
                    ("", "J") => {
                        lines[row] = cut;
                        lines.truncate(row + 1);
                    }
                    _ => panic!("unexpected code {code:?}"),
                }
            }
            c => {
                assert!(column < columns, "a line is too long");
                let mut line: Vec<_> = lines[row].chars().collect();
                line.resize(line.len().max(column + 1), ' ');
                line[column] = c;
                lines[row] = line.into_iter().collect();
                column += 1;
            }
        }
        lines.resize(lines.len().max(row + 1), String::new());
    }
    lines
}

/// Records for half a second with a terminal of this size, and returns
/// everything that was written to it.
fn shown(name: &str, size: (u16, u16), args: &[&str], change: fn(&mut Command)) -> String {
    let home = Home::new(name);
    let target = Target::idle();
    let (mut window, path) = terminal();
    let size = rustix::termios::Winsize {
        ws_col: size.0,
        ws_row: size.1,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(&window, size).unwrap();
    let mut all = vec!["--duration", "500ms", "--interval", "100ms"];
    all.extend(args);
    let recording = home.start_unchecked(target.id(), &all, |command| {
        command.env_remove("NO_COLOR");
        command.stdout(open_terminal(&path));
        command.stderr(open_terminal(&path));
        change(command);
    });
    recording.end().expect(0);
    // Everything was written already, so one read returns all of it.
    let mut shown = vec![0; 1 << 16];
    let length = window.read(&mut shown).unwrap();
    String::from_utf8(shown[..length].to_vec()).unwrap()
}

const ROWS: [&str; 7] = [
    "CPU",
    "Memory",
    "Swap",
    "Threads",
    "Descriptors",
    "Read",
    "Write",
];

#[test]
fn the_panel_is_drawn_in_place_and_removed() {
    let written = shown("panel", (90, 30), &["--label", "my label"], |_| {});
    // Every draw ends by clearing what is left below it.
    let draws: Vec<_> = written.split_inclusive("\x1b[J").collect();
    assert!(draws.len() > 4, "{written:?}");
    let panel = screen(&draws[..3].concat(), 90);
    assert_eq!(panel.len(), 9, "{panel:#?}");
    assert!(panel[0].starts_with("my label  sh "), "{panel:#?}");
    assert!(panel[0].ends_with(" / 0:00:00"), "{panel:#?}");
    for (line, row) in panel[2..].iter().zip(ROWS) {
        assert!(line.trim_start().starts_with(row), "{panel:#?}");
    }
    // At the end only the summary and the save line are there.
    // A long path may wrap, so its line is looked at separately.
    let (before, path) = written.split_once("Saved /").unwrap();
    assert_eq!(path.matches('\n').count(), 1, "{path:?}");
    let end = screen(before, 90);
    assert_eq!(end.len(), 11, "{end:#?}");
    assert!(end[0].starts_with("my label  sh ") && end[0].ends_with("0.5 s"));
    for (line, row) in end[3..].iter().zip(ROWS) {
        assert!(line.trim_start().starts_with(row), "{end:#?}");
    }
    assert_eq!(end[10], "");
}

#[test]
fn a_low_terminal_shows_only_the_first_line() {
    let written = shown("low", (90, 3), &[], |_| {});
    let draws: Vec<_> = written.split_inclusive("\x1b[J").collect();
    let panel = screen(&draws[..3].concat(), 90);
    assert_eq!(panel.len(), 1, "{panel:#?}");
    assert!(panel[0].starts_with("sh ") && panel[0].contains("0:00:00 / 0:00:00"));
}

#[test]
fn a_quiet_recording_has_no_panel() {
    let written = shown("quiet-terminal", (90, 30), &["--quiet"], |_| {});
    // Neither a redraw nor a removal, only colors.
    assert!(!written.contains("\x1b[K") && !written.contains("\x1b[J"));
    let (summary, _) = written.split_once("Saved /").unwrap();
    assert_eq!(screen(summary, 90).len(), 11, "{summary:?}");
}

#[test]
fn color_can_be_turned_off() {
    let color = |written: &str| {
        let codes = written.split("\x1b[").skip(1);
        let ends = |code: &str| code.find(|c: char| c.is_ascii_alphabetic());
        let mut codes = codes.map(|code| &code[ends(code).unwrap()..][..1]);
        codes.any(|code| code == "m")
    };
    let normal = shown("color", (90, 30), &[], |_| {});
    let empty = shown("color-empty", (90, 30), &[], |command| {
        command.env("NO_COLOR", "");
    });
    let without = shown("color-off", (90, 30), &[], |command| {
        command.env("NO_COLOR", "1");
    });
    assert!(color(&normal) && color(&empty) && !color(&without));
}

#[test]
fn a_closed_terminal_saves_the_recording() {
    let home = Home::new("closed-terminal");
    let target = Target::idle();
    let (window, path) = terminal();
    // `setsid --ctty` makes it the controlling terminal, as in a real window.
    let mut command = Command::new("setsid");
    home.prepare(&mut command);
    command
        .args(["--ctty", PROGRAM, &target.id().to_string()])
        .args(FAST);
    command
        .stdin(open_terminal(&path))
        .stdout(open_terminal(&path))
        .stderr(open_terminal(&path));
    let mut child = command.spawn().unwrap();
    // Our own copies must not keep the terminal open.
    drop(command);
    home.await_report();
    some_samples();
    drop(window);
    let status = wait_for("the analyzer ends", || child.try_wait().unwrap());
    assert_eq!(status.code(), Some(0), "{status:?}");
    let report = home.report();
    assert_eq!(
        (&report["stop"]["reason"], &report["state"]),
        (&json!("hangup"), &json!("complete"))
    );
}

// ------------------------------------------------- the 30-second checkpoints

/// These need real checkpoints, so they take a little over 30 seconds each.
/// They run at the same time.
fn until_checkpoint(home: &Home, failed_saves: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        // A reader must never see anything but a complete report.
        let report = home.report();
        if report["samples"]["taken"].as_u64().unwrap() > 1 {
            assert_eq!(report["failed_saves"], failed_saves);
            return report;
        }
        assert!(Instant::now() < deadline, "no second checkpoint");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_checkpoint_follows_every_30_seconds() {
    let home = Home::new("checkpoints");
    let target = Target::idle();
    let recording = home.start(target.id(), &["--interval", "500ms"]);
    let first = home.report();
    assert_eq!(first["samples"]["taken"], 1);
    let second = until_checkpoint(&home, 0);
    let at = second["duration_ms"].as_u64().unwrap();
    assert!((30_000..31_000).contains(&at), "{at}");
    let written = |report: &Value| report["analyzer"]["report_bytes_written"].as_u64().unwrap();
    assert_eq!(written(&first), 0);
    assert!(written(&second) > 0);
    assert!(second["analyzer"]["cpu_ms"].as_f64().unwrap() > 0.0);
    assert!(second["analyzer"]["peak_memory_bytes"].as_u64().unwrap() > 0);
    assert_eq!(second["analyzer"]["final_save_included"], false);

    // Everything up to the last checkpoint survives a sudden death.
    recording.signal(Signal::KILL);
    recording.end();
    let opened = ended(home.run(&["report", "last"])).expect(0);
    assert!(opened.out.contains("\n  Interrupted, last saved "));
    assert_eq!(home.report(), second);
}

#[test]
fn a_failed_checkpoint_does_not_end_the_recording() {
    let home = Home::new("failed-checkpoint");
    let target = Target::idle();
    let recording = home.start(target.id(), &FAST);
    let first = home.report();
    let folder = home.reports();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    std::thread::sleep(Duration::from_secs(31));
    assert_eq!(home.report(), first, "the first checkpoint stays");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    let ended = recording.stop().expect(0);
    assert_eq!(
        ended.err.matches("A checkpoint failed").count(),
        1,
        "{ended:?}"
    );
    let report = home.report();
    assert_eq!(
        (&report["failed_saves"], &report["state"]),
        (&json!(1), &json!("complete"))
    );
    assert!(report["samples"]["taken"].as_u64().unwrap() > 200);
}
