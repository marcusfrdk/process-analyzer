mod common;

use std::fs;
use std::process::Command;
use std::time::Duration;

use common::*;
use rustix::process::{Pid, Signal};
use serde_json::Value;

const FAST: [&str; 2] = ["--interval", "100ms"];

fn some_samples() {
    std::thread::sleep(Duration::from_millis(450));
}

fn figure(report: &Value, metric: &str, which: &str) -> u64 {
    let figure = &report["totals"][metric][which];
    figure["value"]
        .as_u64()
        .unwrap_or_else(|| panic!("{metric} {which}: {figure}"))
}

/// CPU time in ticks and written bytes, with those of collected children.
fn work(pid: u32) -> [u64; 2] {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let rest = stat.rsplit(") ").next().unwrap().split(' ');
    let ticks = rest
        .skip(11)
        .take(4)
        .map(|part| part.parse::<u64>().unwrap());
    let io = fs::read_to_string(format!("/proc/{pid}/io")).unwrap();
    let written = io
        .lines()
        .find_map(|line| line.strip_prefix("write_bytes: "));
    [ticks.sum(), written.unwrap().parse().unwrap()]
}

fn listed(report: &Value) -> Vec<(u32, String)> {
    let listed = report["processes"]["listed"].as_array().unwrap().iter();
    let listed = listed.map(|process| {
        let name = process["name"].as_str().unwrap().to_string();
        (process["pid"].as_u64().unwrap() as u32, name)
    });
    listed.collect()
}

fn kill(pid: u32) {
    let pid = Pid::from_raw(pid as i32).unwrap();
    let _ = rustix::process::kill_process(pid, Signal::KILL);
}

#[test]
fn work_of_short_lived_children_is_complete() {
    let home = Home::new("short-lived");
    let disk = Home::on_disk("short-lived");
    let mut target = Target::python(&format!(
        "import os, time
print('ready', flush=True); input()
for number in range(30):
    if os.fork() == 0:
        file = os.open('{}', os.O_WRONLY | os.O_CREAT)
        os.write(file, bytes(1 << 20)); os.fsync(file)
        while time.process_time() < 0.03: pass
        os._exit(0)
    os.wait()
print('done', flush=True); input()",
        disk.0.join("data").display()
    ));
    let before = work(target.id());
    let recording = home.start(target.id(), &FAST);
    target.go_on();
    target.await_line();
    let after = work(target.id());
    some_samples();
    let ended = recording.stop().expect(0);

    let report = home.report();
    let change = |metric: &str| report["totals"][metric]["change"].as_u64().unwrap();
    assert!(after[0] - before[0] >= 60, "{before:?} {after:?}");
    assert_eq!(change("cpu_percent"), after[0] - before[0]);
    assert!(after[1] - before[1] >= 30 << 20);
    assert_eq!(change("write_bytes_per_s"), after[1] - before[1]);
    assert_eq!(figure(&report, "processes", "last"), 1);
    assert!(ended.out.contains("\n  Mean per process "), "{}", ended.out);
    assert!(ended.out.contains("\n  Others "), "{}", ended.out);
}

#[test]
fn an_ignored_child_makes_no_total_fall() {
    let home = Home::new("ignored");
    let disk = Home::on_disk("ignored");
    let mut target = Target::python(&format!(
        "import os, signal, time
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
ours, theirs = os.pipe()
child = os.fork()
if child == 0:
    file = os.open('{}', os.O_WRONLY | os.O_CREAT)
    os.write(file, bytes(5 << 20)); os.fsync(file)
    while time.process_time() < 0.3: pass
    os.write(theirs, b'x')
    input()
    os._exit(0)
os.read(ours, 1)
print('ready', flush=True)
try: os.waitpid(child, 0)
except ChildProcessError: pass
print('done', flush=True); time.sleep(60)",
        disk.0.join("data").display()
    ));
    let recording = home.start(target.id(), &FAST);
    some_samples();
    target.go_on();
    target.await_line();
    some_samples();
    recording.stop().expect(0);

    let report = home.report();
    assert_eq!(figure(&report, "processes", "first"), 2);
    assert_eq!(figure(&report, "processes", "last"), 1);
    for (metric, least) in [("cpu_ticks", 30), ("write_bytes", 5 << 20)] {
        let readings = recent(&report, metric);
        let readings: Vec<_> = readings
            .iter()
            .map(|value| value.as_u64().unwrap())
            .collect();
        assert!(readings.is_sorted() && readings[0] >= least, "{readings:?}");
    }
    let resets = report["events"].as_array().unwrap().iter();
    assert_eq!(
        resets
            .filter(|event| event["kind"] == "counter_reset")
            .count(),
        0
    );
}

#[test]
fn a_grandchild_stays_when_its_parent_ends() {
    let home = Home::new("grandchild");
    // Without job control, a shell takes the input away from what it starts in
    // the background, unless it is passed on like this.
    let mut target =
        Target::shell("exec 3<&0; sh -c 'sleep 60 & echo $!; read x' <&3 & wait; echo; read y");
    let grandchild = children(children(target.id())[0])[0];
    let recording = home.start(target.id(), &FAST);
    some_samples();
    target.go_on();
    target.await_line();
    some_samples();
    let ended = recording.stop().expect(0);
    let parent = status(grandchild, "PPid");
    kill(grandchild);

    let report = home.report();
    assert_ne!(parent, [target.id().to_string()]);
    let seen = recent(&report, "processes");
    assert_eq!(seen[0], 3);
    assert_eq!(*seen.last().unwrap(), 2, "{seen:?}");
    let last = &report["recent"].as_array().unwrap().last().unwrap()["t_ms"];
    let processes = report["processes"]["listed"].as_array().unwrap().iter();
    let mut processes = processes.filter(|process| process["pid"] == grandchild);
    assert_eq!(processes.next().unwrap()["last_ms"], *last, "{}", ended.out);
}

#[test]
fn the_recording_ends_with_the_chosen_process() {
    let home = Home::new("chosen");
    let mut target = Target::shell("sleep 60 & echo $!; read x");
    let child = children(target.id())[0];
    let started = start_ticks(child);
    let recording = home.start(target.id(), &FAST);
    some_samples();
    target.kill();
    recording.end().expect(0);
    assert!(is_running(child, started));
    kill(child);
    let report = home.report();
    assert_eq!(report["stop"]["reason"], "target_exited");
    assert_eq!(figure(&report, "processes", "last"), 2);
}

#[test]
fn a_child_that_requires_root_is_left_out() {
    let home = Home::new("left-out");
    let target = half_readable();
    let refusing = children(target.id())[0];
    let inside = children(refusing)[0];
    let recording = home.start(target.id(), &FAST);
    some_samples();
    let ended = recording.stop().expect(0);
    let note = "\n  1 process requires root, not included\n";
    assert!(ended.out.contains(note), "{}", ended.out);

    let report = home.report();
    let pids: Vec<_> = listed(&report).into_iter().map(|(pid, _)| pid).collect();
    assert_eq!(pids.len(), 2, "{pids:?}");
    assert!(
        pids.contains(&inside) && !pids.contains(&refusing),
        "{pids:?}"
    );
    assert_eq!(report["processes"]["left_out"], 1);
    assert_eq!(figure(&report, "processes", "max"), 2);
    let coverage = report["coverage"]["metrics"].as_object().unwrap();
    assert!(coverage.values().all(|found| found["state"] == "available"));
}

#[test]
fn counts_are_sums() {
    let home = Home::new("sums");
    let target = Target::python(
        "import os, socket, sys, threading
ready, told = os.pipe()
def open_some(files, sockets, threads):
    global kept
    kept = [open('/dev/null') for _ in range(files)]
    kept += [socket.socket(socket.AF_UNIX) for _ in range(sockets)]
    for _ in range(threads):
        threading.Thread(target=threading.Event().wait, daemon=True).start()
for numbers in [(5, 2, 1), (7, 3, 2)]:
    if os.fork() == 0:
        open_some(*numbers)
        os.write(told, b'x')
        sys.stdin.read()
        os._exit(0)
    os.read(ready, 1)
open_some(1, 1, 3)
print('ready', flush=True)
sys.stdin.read()",
    );
    let mut pids = children(target.id());
    pids.push(target.id());
    let mut expected = [0; 5];
    for pid in &pids {
        expected[0] += fs::read_dir(format!("/proc/{pid}/task")).unwrap().count() as u64;
        for entry in fs::read_dir(format!("/proc/{pid}/fd")).unwrap() {
            let link = fs::read_link(entry.unwrap().path()).unwrap();
            let link = link.to_str().unwrap();
            expected[1] += 1;
            expected[2] += u64::from(link.starts_with('/'));
            expected[3] += u64::from(link.starts_with("socket:"));
            expected[4] += u64::from(link.starts_with("pipe:"));
        }
    }
    assert_eq!((pids.len(), expected[0], expected[3]), (3, 9, 6));
    let recording = home.start(target.id(), &FAST);
    let ended = recording.stop().expect(0);
    let report = home.report();
    let metrics = ["threads", "descriptors", "files", "sockets", "pipes"];
    assert_eq!(
        metrics.map(|metric| figure(&report, metric, "first")),
        expected
    );
    assert!(!ended.out.contains("soft limit"), "{}", ended.out);
    assert!(
        ended
            .out
            .contains("\n  Processes            3          3          3\n")
    );

    let mut seen: Vec<_> = listed(&report).iter().map(|(pid, _)| *pid).collect();
    assert_eq!(seen[0], target.id());
    seen.sort_unstable();
    pids.sort_unstable();
    assert_eq!(seen, pids);
}

#[test]
fn a_shell_that_records_itself_is_alone() {
    for split in [false, true] {
        let home = Home::new(&format!("itself-{split}"));
        let mut command = Command::new("sh");
        let script = "\"$1\" $$ --interval 100ms --duration 400ms; exit $?";
        command.args(["-c", script, "sh"]).arg(home.program());
        home.prepare(&mut command);
        if split {
            rehearse(&mut command);
        }
        let ended = ended(command.output().unwrap()).expect(0);
        let report = home.report();
        assert_eq!(figure(&report, "processes", "max"), 1);
        assert_eq!(listed(&report).len(), 1);
        assert!(!ended.out.contains("Mean per process"), "{}", ended.out);
    }
}
