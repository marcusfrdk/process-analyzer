//! Tests that need root, and the user who called sudo. They are off by default:
//!
//!     CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo \
//!       cargo test --test commands --test elevated -- --include-ignored
//!
//! Without sudo, all but the `real_` ones also run in a private namespace:
//!
//!     CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="unshare --user --map-root-user --map-auto --pid --fork --mount --mount-proc env SUDO_UID=1000 SUDO_GID=1000" \
//!       cargo test --test commands --test elevated -- --include-ignored --skip real_

mod common;

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

use common::*;
use rustix::process::{Pid, Signal};
use serde_json::Value;

const FAST: [&str; 2] = ["--interval", "100ms"];
const SHORT: [&str; 4] = ["--interval", "100ms", "--duration", "300ms"];
const NOBODY: u32 = 65534;
const ABSENT: &str = "4000000";

fn ids() -> (u32, u32) {
    user().expect("root, as described above")
}

fn nobodys() -> Target {
    let mut command = Command::new("sh");
    command.args(["-c", "echo ready; read x"]).current_dir("/");
    Target::new(command.uid(NOBODY).gid(NOBODY))
}

/// The user may not be able to reach the build folder.
fn reachable_program(home: &Home) -> PathBuf {
    let program = home.0.join("pa");
    if !program.exists() {
        copy_program(PROGRAM.as_ref(), &program);
    }
    program
}

fn without_sudo(home: &Home, args: &[&str]) -> Ended {
    let (uid, gid) = ids();
    let mut command = Command::new(reachable_program(home));
    home.prepare(&mut command);
    command.uid(uid).gid(gid).current_dir("/").args(args);
    ended(command.output().unwrap())
}

fn writer(home: &Home) -> (u32, u64) {
    let analyzer = &home.report()["analyzer"];
    let pid = analyzer["pid"].as_u64().unwrap() as u32;
    (pid, analyzer["start_ticks"].as_u64().unwrap())
}

fn start(home: &Home, target: &Target) -> Recording {
    let recording = home.start_unchecked(target.id(), &FAST, |command| {
        command.process_group(0);
    });
    home.await_report();
    recording
}

fn some_samples() {
    std::thread::sleep(Duration::from_millis(450));
}

#[test]
#[ignore = "needs root"]
fn the_writer_is_the_user_and_the_collector_is_root() {
    let (uid, gid) = ids();
    let home = Home::new("users");
    for target in [nobodys(), Target::idle()] {
        let pid = target.id().to_string();
        let refused = without_sudo(&home, &[&pid]).expect(3);
        assert_eq!(refused.err, format!("{pid} requires root. Use sudo.\n"));

        let recording = start(&home, &target);
        assert_eq!(status(recording.id(), "Uid"), ["0"; 4]);
        let (writer, start_ticks) = writer(&home);
        assert_ne!(writer, recording.id());
        assert_eq!(status(writer, "Uid"), [uid.to_string().as_str(); 4]);
        assert_eq!(status(writer, "Gid"), [gid.to_string().as_str(); 4]);
        assert!(status(writer, "Groups").is_empty());
        for field in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(status(writer, field), ["0000000000000000"], "{field}");
        }
        assert_eq!(status(writer, "NoNewPrivs"), ["1"]);
        recording.stop().expect(0);
        assert!(!is_running(writer, start_ticks));

        let report = home.report();
        assert_eq!(report["state"], "complete");
        let analyzer = &report["analyzer"];
        assert!(analyzer["collector"]["cpu_ms"].is_number());
        assert!(analyzer["writer"]["cpu_ms"].is_number());
        let mut path = home.report_path().unwrap();
        while path != home.0 {
            let owner = fs::metadata(&path).unwrap();
            assert_eq!((owner.uid(), owner.gid()), (uid, gid), "{path:?}");
            path.pop();
        }
        fs::remove_dir_all(home.reports()).unwrap();
    }
}

#[test]
#[ignore = "needs root"]
fn a_child_that_requires_root_is_included() {
    let home = Home::new("child-of-root");
    let target = half_readable();
    let recording = start(&home, &target);
    some_samples();
    let ended = recording.stop().expect(0);
    let report = home.report();
    assert_eq!(report["totals"]["processes"]["max"]["value"], 3);
    assert_eq!(report["processes"]["left_out"], 0);
    assert!(!ended.out.contains("not included"), "{}", ended.out);
}

#[test]
#[ignore = "needs root"]
fn the_gpu_reader_is_the_user() {
    let (uid, _) = ids();
    let home = Home::new("gpu-user");
    let cards = Cards::new(&home);
    let target = cards.user();
    let recording = home.start_unchecked(target.id(), &FAST, |command| {
        cards.behave("", target.id())(command);
    });
    home.await_report();
    let (writer, _) = writer(&home);
    let (reader, reader_start) = gpu_reader(writer);
    check_gpu_reader(reader, &[recording.id(), writer], uid);
    assert!(status(reader, "Groups").is_empty());
    std::thread::sleep(Duration::from_millis(1300));
    let ended = recording.stop().expect(0);
    assert!(ended.out.contains("\n  GPU "), "{}", ended.out);
    assert!(!is_running(reader, reader_start));
}

#[test]
#[ignore = "needs root"]
fn the_collector_never_touches_report_files() {
    let home = Home::new("trace");
    let kept = Home::new("trace-kept");
    let trace = kept.0.join("trace");
    let target = nobodys();
    let mut command = Command::new("strace");
    home.prepare(&mut command);
    command
        .args(["-s", "4096", "-e", "trace=%file", "-o"])
        .arg(&trace)
        .arg(home.program())
        .arg(target.id().to_string())
        .args(SHORT);
    ended(command.output().expect("strace is installed")).expect(0);
    assert_eq!(home.report()["state"], "complete");

    let trace = fs::read_to_string(&trace).unwrap();
    let begin = trace.rfind(&format!("execve(\"{PROGRAM}\"")).unwrap();
    let calls: Vec<_> = trace[begin..].lines().skip(1).collect();
    let samples = calls
        .iter()
        .filter(|call| call.contains("\"io\", O_RDONLY"));
    assert!(samples.count() >= 2, "{trace}");
    let home = home.0.to_str().unwrap();
    for call in calls {
        if call.starts_with("+++") || call.starts_with("---") {
            continue;
        }
        let name = call.split('(').next().unwrap();
        let only_looks = match name {
            "open" | "openat" | "openat2" => {
                call.contains("O_RDONLY")
                    && !call.contains("O_CREAT")
                    && !call.contains("O_TMPFILE")
            }
            "access" | "faccessat" | "faccessat2" | "readlink" | "readlinkat" => true,
            "stat" | "lstat" | "newfstatat" | "statx" | "statfs" | "getcwd" => true,
            _ => false,
        };
        assert!(only_looks && !call.contains(home), "{call}");
    }
}

#[test]
#[ignore = "needs root"]
fn root_needs_an_ordinary_user() {
    let (uid, gid) = ids();
    let home = Home::new("no-user");
    let program = reachable_program(&home);
    let output = home.0.join("report.json");
    let output = output.to_str().unwrap();
    let check = |change: &dyn Fn(&mut Command), command: &dyn Fn() -> Command| {
        // The PID does not exist, which would give status 3 if it was opened.
        for args in [
            &[ABSENT][..],
            &[ABSENT, "--output", output],
            &["report", "list"],
            &["report", "last"],
        ] {
            let mut command = command();
            home.prepare(&mut command);
            change(&mut command);
            let refused = ended(command.args(args).output().unwrap()).expect(2);
            assert_eq!(
                refused.err,
                "Root must use sudo from an ordinary account.\n"
            );
            assert!(refused.out.is_empty());
        }
    };
    let plain = || Command::new(&program);
    let (uid, gid) = (uid.to_string(), gid.to_string());
    check(
        &|command| {
            command.env_remove("SUDO_UID").env_remove("SUDO_GID");
        },
        &plain,
    );
    for name in ["SUDO_UID", "SUDO_GID"] {
        check(
            &|command| {
                command.env_remove(name);
            },
            &plain,
        );
        for value in ["", "0", "-1", "x", "1000x", "4294967295", "4294967296"] {
            check(
                &|command| {
                    command.env(name, value);
                },
                &plain,
            );
        }
    }
    for option in ["--ruid", "--euid"] {
        check(&|_| {}, &|| {
            let mut command = Command::new("setpriv");
            command.args([option, &uid]).arg(&program);
            command
        });
    }

    for args in [["--help"], ["--version"]] {
        let mut command = plain();
        command.env_remove("SUDO_UID").env_remove("SUDO_GID");
        ended(command.args(args).output().unwrap()).expect(0);
    }
    let mut left: Vec<_> = fs::read_dir(&home.0).unwrap().collect();
    assert_eq!(left.pop().unwrap().unwrap().file_name(), "pa");
    assert!(left.is_empty(), "{left:?} {gid}");
}

#[test]
#[ignore = "needs root"]
fn a_writer_with_a_wrong_privilege_refuses() {
    let (uid, gid) = ids();
    let home = Home::new("privileges");
    let program = reachable_program(&home);
    let run = |privileges: &[String]| {
        let mut command = Command::new("setpriv");
        home.prepare(&mut command);
        command.args(privileges).current_dir("/");
        command.args(["bash", "-c", "exec -a pa-as-user \"$@\"", "bash"]);
        command.arg(&program).arg(ABSENT);
        ended(command.output().unwrap()).expect(1)
    };
    let user = |uid: u32, gid: u32, rest: &str| {
        [
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            rest.to_string(),
        ]
    };
    let group = format!("--groups={}", gid + 1);
    for (field, privileges) in [
        ("Uid", user(uid + 1, gid, "--clear-groups")),
        ("Uid", user(0, gid, "--clear-groups")),
        ("Gid", user(uid, gid + 1, "--clear-groups")),
        ("Gid", user(uid, 0, "--clear-groups")),
        ("Groups", user(uid, gid, &group)),
    ] {
        assert_eq!(
            run(&privileges).err,
            format!("Privileges were not given up completely: {field} is wrong.\n")
        );
    }
    // The right ones pass this check. Then there is no connection to use.
    assert_eq!(run(&user(uid, gid, "--clear-groups")).err, "");
    let mut inheritable = user(uid, gid, "--clear-groups").to_vec();
    inheritable.push("--inh-caps=+net_raw".into());
    assert_eq!(run(&inheritable).err, "");
    assert!(!home.0.join(".local").exists());
}

#[test]
#[ignore = "needs root"]
fn an_inherited_descriptor_is_refused() {
    let home = Home::new("descriptor");
    let target = nobodys();
    let mut command = Command::new("sh");
    home.prepare(&mut command);
    command.args(["-c", "exec 7</dev/null; exec \"$@\"", "sh"]);
    command.arg(home.program()).arg(target.id().to_string());
    let refused = ended(command.output().unwrap()).expect(1);
    assert_eq!(refused.err, "The report writer inherited descriptor 7.\n");
    assert!(!home.0.join(".local").exists());
}

#[test]
#[ignore = "needs root"]
fn an_account_without_a_home_needs_output() {
    let home = Home::new("no-account");
    home.program();
    fs::write(home.accounts(), "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    let target = nobodys();
    let pid = target.id().to_string();
    let refused = ended(home.run(&[&pid])).expect(1);
    assert!(
        refused.err.contains("is not in /etc/passwd") && refused.err.contains("--output FILE"),
        "{refused:?}"
    );
    assert_eq!(refused.err.lines().count(), 1);

    let output = home.0.join("report.json");
    let args = [
        &[pid.as_str(), "--output", output.to_str().unwrap()],
        &SHORT[..],
    ]
    .concat();
    ended(home.run(&args)).expect(0);
    assert_eq!(read_json(&output)["state"], "complete");
    assert!(!home.0.join(".local").exists());
}

#[test]
#[ignore = "needs root"]
fn reports_are_the_same_with_and_without_sudo() {
    let home = Home::new("same-history");
    let target = nobodys();
    let pid = target.id().to_string();
    let args = [&[pid.as_str()], &SHORT[..]].concat();
    ended(home.run(&args)).expect(0);
    for args in [
        &["report", "last"][..],
        &["report", "last", "--json"],
        &["report", "list"],
    ] {
        let with = ended(home.run(args)).expect(0);
        let without = without_sudo(&home, args).expect(0);
        assert!(!with.out.is_empty());
        assert_eq!((with.out, with.err), (without.out, without.err));
    }
    assert!(!home.0.join("elsewhere").exists());
}

/// Belongs to root, in a place that everyone can reach.
struct Precious(PathBuf);

impl Precious {
    fn new() -> Precious {
        let folder = std::env::temp_dir().join(format!("pa-precious-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("file"), "precious").unwrap();
        Precious(folder)
    }

    fn file(&self) -> PathBuf {
        self.0.join("file")
    }

    fn check(&self) {
        assert_eq!(fs::read_to_string(self.file()).unwrap(), "precious");
        assert_eq!(fs::metadata(self.file()).unwrap().uid(), 0);
        assert_eq!(fs::read_dir(&self.0).unwrap().count(), 1);
    }
}

impl Drop for Precious {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs root"]
fn a_planted_link_never_reaches_a_file_of_root() {
    let precious = Precious::new();
    let target = nobodys();
    let pid = target.id().to_string();
    let is_link = |path: &Path| fs::symlink_metadata(path).unwrap().is_symlink();

    let home = Home::new("link-output");
    let link = home.0.join("report.json");
    symlink(precious.file(), &link).unwrap();
    let args = [
        &[pid.as_str(), "--output", link.to_str().unwrap()],
        &SHORT[..],
    ]
    .concat();
    ended(home.run(&args)).expect(1);
    precious.check();
    assert!(is_link(&link));

    let home = Home::new("link-folder");
    symlink(&precious.0, home.0.join(".local")).unwrap();
    ended(home.run(&[&[pid.as_str()], &SHORT[..]].concat())).expect(1);
    precious.check();

    // The names of its next temporary files are known once it has started.
    let home = Home::new("link-temporary");
    let pipe = Home::new("link-temporary-pipe");
    let hold = Hold::new(&pipe);
    let recording = home.start_unchecked(target.id(), &SHORT, hold.at(FIRST_SAMPLE));
    let held = hold.reached();
    let collector = recording.id();
    let children = format!("/proc/{collector}/task/{collector}/children");
    let writer = fs::read_to_string(children).unwrap();
    let name = |number| format!(".process-analyzer-{}-{number}.tmp", writer.trim());
    let planted: Vec<_> = (0..20)
        .map(|number| home.reports().join(name(number)))
        .filter(|path| symlink(precious.file(), path).is_ok())
        .collect();
    assert_eq!(planted.len(), 19, "one is in use");
    drop(held);
    recording.end().expect(0);
    precious.check();
    assert!(planted.iter().all(|path| is_link(path)));
    assert_eq!(home.report()["state"], "complete");

    let home = Home::new("link-replaced");
    let recording = start(&home, &target);
    let path = home.report_path().unwrap();
    fs::remove_file(&path).unwrap();
    symlink(precious.file(), &path).unwrap();
    recording.stop().expect(1);
    precious.check();
    assert!(is_link(&path));
}

#[test]
#[ignore = "needs root"]
fn a_killed_collector_leaves_an_incomplete_report() {
    let home = Home::new("killed");
    let target = nobodys();
    let recording = start(&home, &target);
    some_samples();
    let (writer, start_ticks) = writer(&home);
    recording.signal(Signal::KILL);
    let ended = recording.end();
    assert!((ended.out + &ended.err).is_empty());
    wait_for("the writer ends", || {
        (!is_running(writer, start_ticks)).then_some(())
    });
    let report = home.report();
    assert_eq!(report["state"], "incomplete");
    assert_eq!(report["stop"]["reason"], "connection_lost");
    assert!(report["recent"].as_array().unwrap().len() >= 3);
}

#[test]
#[ignore = "needs root"]
fn a_second_ctrl_c_ends_both_at_once() {
    let home = Home::new("forced");
    let pipe = Home::new("forced-pipe");
    let hold = Hold::new(&pipe);
    let target = nobodys();
    let recording = home.start_unchecked(target.id(), &FAST, |command| {
        hold.at(FINAL_SAVE)(command);
        command.process_group(0);
    });
    home.await_report();
    let checkpoint = home.report();
    let (writer, start_ticks) = writer(&home);
    let group = Pid::from_child(recording.child());
    let ctrl_c = || rustix::process::kill_process_group(group, Signal::INT).unwrap();
    ctrl_c();
    let held = hold.reached();
    ctrl_c();
    recording.end().expect(1);
    assert!(!is_running(writer, start_ticks));
    drop(held);
    some_samples();
    assert_eq!(home.report(), checkpoint);
}

/// Real sudo in its own terminal. Called by root, it would name root as the
/// user, so `env` puts the ordinary user back.
fn in_a_terminal(home: &Home, target: &Target, hold: Option<&Hold>) -> (Child, File) {
    let (uid, gid) = ids();
    let (window, path) = terminal();
    let mut command = Command::new("setsid");
    home.prepare(&mut command);
    command.args(["--ctty", "sudo", "-n", "env"]);
    command.args([format!("SUDO_UID={uid}"), format!("SUDO_GID={gid}")]);
    if let Some(hold) = hold {
        let mut with_hold = Command::new("true");
        hold.at(FINAL_SAVE)(&mut with_hold);
        for (name, value) in with_hold.get_envs() {
            let mut setting = name.to_os_string();
            setting.push("=");
            setting.push(value.unwrap());
            command.arg(setting);
        }
    }
    command.arg(home.program()).arg(target.id().to_string());
    command
        .args(FAST)
        .stdin(open_terminal(&path))
        .stdout(open_terminal(&path))
        .stderr(open_terminal(&path));
    let child = command.spawn().unwrap();
    // Our own copies must not keep the terminal open.
    drop(command);
    home.await_report();
    some_samples();
    (child, window)
}

#[test]
#[ignore = "needs root"]
fn real_sudo_passes_ctrl_c_on() {
    let home = Home::new("sudo-interrupt");
    let target = nobodys();
    let (mut child, mut window) = in_a_terminal(&home, &target, None);
    window.write_all(b"\x03").unwrap();
    let status = wait_for("sudo ends", || child.try_wait().unwrap());
    assert_eq!(status.code(), Some(0), "{status:?}");
    let report = home.report();
    assert_eq!(report["state"], "complete");
    assert_eq!(report["stop"]["reason"], "interrupt");
}

#[test]
#[ignore = "needs root"]
fn real_sudo_passes_a_closed_terminal_on() {
    let home = Home::new("sudo-hangup");
    let target = nobodys();
    let (mut child, window) = in_a_terminal(&home, &target, None);
    let (writer, start_ticks) = writer(&home);
    drop(window);
    wait_for("sudo ends", || child.try_wait().unwrap());
    wait_for("the writer ends", || {
        (!is_running(writer, start_ticks)).then_some(())
    });
    assert_eq!(home.report()["state"], "complete");
}

#[test]
#[ignore = "needs root"]
fn real_sudo_passes_a_second_ctrl_c_on() {
    let home = Home::new("sudo-forced");
    let pipe = Home::new("sudo-forced-pipe");
    let hold = Hold::new(&pipe);
    let target = nobodys();
    let (mut child, mut window) = in_a_terminal(&home, &target, Some(&hold));
    let checkpoint = home.report();
    let (writer, start_ticks) = writer(&home);
    window.write_all(b"\x03").unwrap();
    let held = hold.reached();
    window.write_all(b"\x03").unwrap();
    let status = wait_for("sudo ends", || child.try_wait().unwrap());
    assert_eq!(status.code(), Some(1), "{status:?}");
    assert!(!is_running(writer, start_ticks));
    drop(held);
    some_samples();
    assert_eq!(home.report(), checkpoint);
}

/// Without frame pointers, so that finding the callers takes more than those.
fn hot(home: &Home) -> PathBuf {
    compiled(home, "hot")
}

fn compiled(home: &Home, name: &str) -> PathBuf {
    let program = home.0.join(name);
    let source = &format!("{}/tests/{name}.c", env!("CARGO_MANIFEST_DIR"));
    let mut compiler = Command::new("cc");
    compiler.args([
        "-O2",
        "-fomit-frame-pointer",
        "-Wall",
        "-Werror",
        source,
        "-o",
    ]);
    assert!(compiler.arg(&program).status().unwrap().success());
    program
}

fn profile(home: &Home, target: &Target) -> Value {
    let args = ["--profile", "--duration", "5s"];
    let ended = home.start_unchecked(target.id(), &args, |_| {}).end();
    let ended = ended.expect(0);
    assert!(ended.out.contains("\n  burn (hot) "), "{ended:#?}");
    let profile = home.report()["profile"].clone();
    assert_eq!(profile["problem"], Value::Null);
    assert!(profile["stacks"].as_u64().unwrap() >= 50, "{ended:#?}");
    profile
}

/// The part of all stacks that a function was in.
fn share(profile: &Value, name: &str) -> f64 {
    let functions = profile["functions"].as_array().unwrap();
    let frames = profile["frames"].as_array().unwrap();
    let is_in = |frame: &Value| {
        let mut frame = frame;
        loop {
            if functions[frame[1].as_u64().unwrap() as usize]["name"] == name {
                return true;
            }
            match frame[0].as_u64() {
                Some(caller) => frame = &frames[caller as usize],
                None => return false,
            }
        }
    };
    let inside = frames.iter().filter(|frame| is_in(frame));
    let inside: u64 = inside.map(|frame| frame[2].as_u64().unwrap()).sum();
    inside as f64 / profile["stacks"].as_f64().unwrap()
}

#[test]
#[ignore = "needs root and perf"]
fn real_perf_finds_the_hot_function() {
    let home = Home::new("hot");
    let target = Target::new(&mut Command::new(hot(&home)));
    let profile = profile(&home, &target);
    let (hot, warm) = (
        share(&profile, "hot_function"),
        share(&profile, "warm_function"),
    );
    assert!((0.55..0.92).contains(&hot), "{hot}");
    assert!((0.08..0.45).contains(&warm), "{warm}");
    assert!(share(&profile, "main") > 0.9);
    assert_eq!(profile["can_miss_callers"], false);
    let incomplete = profile["incomplete"].as_f64().unwrap();
    assert!(incomplete < 0.1 * profile["stacks"].as_f64().unwrap());
}

#[test]
#[ignore = "needs root and perf"]
fn real_perf_follows_a_later_child() {
    let home = Home::new("late");
    let script = "echo ready; sleep 1; exec 3<&0; \"$0\" <&3 & wait";
    let target = Target::new(Command::new("sh").args(["-c", script]).arg(hot(&home)));
    let profile = profile(&home, &target);
    for child in children(target.id()) {
        let child = Pid::from_raw(child as i32).unwrap();
        rustix::process::kill_process(child, Signal::KILL).unwrap();
    }
    assert!(share(&profile, "hot_function") > 0.5);
}

#[test]
#[ignore = "needs root and perf"]
fn real_perf_finds_programs_with_other_files() {
    let home = Home::new("other-files");
    let script = "mount -t tmpfs none /mnt && cp \"$0\" /mnt/hot && exec /mnt/hot";
    let mut unshare = Command::new("unshare");
    unshare
        .args(["--mount", "sh", "-c", script])
        .arg(hot(&home));
    let target = Target::new(&mut unshare);
    let profile = profile(&home, &target);
    assert!(share(&profile, "burn") > 0.5);
    assert_eq!(profile["can_miss_callers"], true);
}

fn long_enough_to_be_seen() {
    std::thread::sleep(Duration::from_secs(2));
}

fn call<'a>(report: &'a Value, name: &str) -> &'a Value {
    let calls = report["system_calls"]["calls"].as_array().unwrap();
    let mut calls = calls.iter();
    calls.find(|call| call["name"] == name).expect(name)
}

fn is_traced(collector: u32) -> bool {
    let name = format!("pa_{collector}");
    let kernel = Path::new("/sys/kernel/tracing");
    let events = fs::read_to_string(kernel.join("synthetic_events")).unwrap();
    kernel.join("instances").join(&name).exists() || events.contains(&name)
}

#[test]
#[ignore = "needs root and kernel tracing"]
fn real_trace_counts_every_call() {
    let home = Home::new("calls");
    let mut target = Target::new(&mut Command::new(compiled(&home, "calls")));
    let recording = home.start_unchecked(target.id(), &["--trace"], |_| {});
    home.await_report();
    long_enough_to_be_seen();
    target.go_on();
    target.await_line();
    long_enough_to_be_seen();
    let collector = recording.id();
    assert!(is_traced(collector));
    recording.signal(Signal::INT);
    let ended = recording.end().expect(0);
    assert!(!is_traced(collector));

    let report = home.report();
    let errors = serde_json::json!({"ENOENT": 2000});
    assert_eq!(call(&report, "openat")["calls"], 2000);
    assert_eq!(call(&report, "openat")["errors"], errors);
    let read = call(&report, "read");
    // With the two that wait for a line.
    assert_eq!(read["calls"], 2002);
    assert_eq!(read["errors"], serde_json::json!({}));
    assert_eq!(report["system_calls"]["without_time"], 0);
    assert_eq!(report["system_calls"]["problem"], Value::Null);
    let line = format!("\n  {:22}{:>11}{:>11}", "read", "2,002", "0");
    assert!(ended.out.contains(&line), "{}", ended.out);
}

#[test]
#[ignore = "needs root and kernel tracing"]
fn real_trace_times_a_call_that_never_returns() {
    let home = Home::new("waits");
    let target = Target::idle();
    let args = ["--trace", "--duration", "3s"];
    let recording = home.start_unchecked(target.id(), &args, |_| {});
    recording.end().expect(0);
    let report = home.report();
    let read = call(&report, "read");
    assert_eq!(read["calls"], 1);
    let seconds = read["time_ns"].as_f64().unwrap() / 1e9;
    let recorded = report["duration_ms"].as_f64().unwrap() / 1e3;
    assert!(
        (recorded - 1.0..recorded + 1.0).contains(&seconds),
        "{read}"
    );
}

#[test]
#[ignore = "needs root and kernel tracing"]
fn real_trace_leaves_nothing_in_the_kernel() {
    let home = Home::new("trace-killed");
    let target = Target::idle();
    let recording = home.start_unchecked(target.id(), &["--trace"], |_| {});
    home.await_report();
    long_enough_to_be_seen();
    let collector = recording.id();
    assert!(is_traced(collector));
    recording.signal(Signal::KILL);
    recording.end();
    wait_for("the kernel is as before", || {
        (!is_traced(collector)).then_some(())
    });
    let report = wait_for("the writer ends", || {
        let report = home.report();
        (report["state"] == "incomplete").then_some(report)
    });
    assert_eq!(call(&report, "read")["calls"], 1);
}
