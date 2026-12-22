//! Tests that need root rights over their own processes. They run as root
//! inside a private user namespace, never as real root, and are off by default:
//!
//!     CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="unshare --user --map-root-user --map-auto --pid --fork --mount --mount-proc" \
//!       cargo test --test namespace -- --ignored

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use common::*;
use rustix::process::Signal;
use serde_json::json;

/// An ordinary user inside the namespace.
const USER: u32 = 1000;

/// Starts a target as that user. One of root's would be protected.
fn users(command: &mut Command) -> Target {
    Target::new(command.uid(USER).gid(USER).current_dir("/"))
}

fn users_idle() -> Target {
    users(Command::new("sh").args(["-c", "echo ready; read x"]))
}

/// A home for that user, with a copy of the program. The user cannot reach the
/// build folder. The size limits the disk that holds the home.
struct Place {
    home: Home,
    program: PathBuf,
}

fn mount(args: &[&str]) {
    assert!(
        Command::new("mount").args(args).status().unwrap().success(),
        "mount {args:?}"
    );
}

impl Place {
    fn new(name: &str, size: &str) -> Place {
        assert!(
            rustix::process::getuid().is_root(),
            "run this in a namespace, as described above"
        );
        let map = fs::read_to_string("/proc/self/uid_map").unwrap();
        let real_root = map.split_whitespace().nth(1) == Some("0");
        assert!(!real_root, "never run this as real root");

        let path = std::env::temp_dir().join(format!("pa-namespace-{name}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let program = path.join("pa");
        copy_program(PROGRAM.as_ref(), &program);
        let home = path.join("home");
        fs::create_dir(&home).unwrap();
        mount(&[
            "-t",
            "tmpfs",
            "-o",
            &format!("size={size}"),
            "none",
            home.to_str().unwrap(),
        ]);
        chown(&home, Some(USER), Some(USER)).unwrap();
        Place {
            home: Home(home),
            program,
        }
    }

    fn as_user(&self) -> Command {
        let mut command = Command::new(&self.program);
        self.home.prepare(&mut command);
        command.uid(USER).gid(USER).current_dir("/");
        command
    }

    /// Runs the program as the user, in a system that hides processes.
    fn with_hidden_processes(&self, hidepid: u32, pid: u32) -> Ended {
        let script = format!(
            "mount -t proc -o hidepid={hidepid} proc /proc && \
             exec setpriv --reuid={USER} --regid={USER} --clear-groups {} {pid}",
            self.program.display()
        );
        let mut command = Command::new("unshare");
        self.home.prepare(&mut command);
        command.args(["--mount", "sh", "-c", &script]);
        ended(command.output().unwrap())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.home.0).status();
        let _ = fs::remove_dir_all(self.home.0.parent().unwrap());
    }
}

#[test]
#[ignore = "needs a private user namespace"]
fn root_is_refused() {
    let place = Place::new("root", "8m");
    let target = Target::idle();
    let pid = target.id().to_string();
    let run = |args: &[&str]| ended(place.home.run(args));
    for args in [
        &[&pid, "--duration", "1s"][..],
        &["report", "list"],
        &["report", "last"],
    ] {
        let refused = run(args).expect(2);
        assert!(
            refused.err == "Running as root or with sudo is not supported yet.\n"
                && refused.out.is_empty(),
            "{refused:?}"
        );
    }
    assert!(!place.home.0.join(".local").exists());
    run(&["--help"]).expect(0);
    run(&["--version"]).expect(0);
}

#[test]
#[ignore = "needs a private user namespace"]
fn hidden_processes_have_their_own_messages() {
    let place = Place::new("hidden", "8m");
    // Both belong to root, so the user may not see them.
    let target = Target::idle();
    let threads = Target::python(
        "import threading, time\n\
         t = threading.Thread(target=time.sleep, args=(60,)); t.start()\n\
         print(t.native_id, flush=True)",
    );
    let tasks = fs::read_dir(format!("/proc/{}/task", threads.id())).unwrap();
    let tasks = tasks.map(|task| {
        task.unwrap()
            .file_name()
            .into_string()
            .unwrap()
            .parse::<u32>()
            .unwrap()
    });
    let thread = tasks.max().unwrap();
    assert_ne!(thread, threads.id());

    for hidepid in [1, 2, 4] {
        let hidden = place.with_hidden_processes(hidepid, target.id()).expect(3);
        assert!(
            hidden.err.contains(" is protected. It needs sudo"),
            "hidepid={hidepid}: {hidden:?}"
        );
        let hidden = place.with_hidden_processes(hidepid, thread).expect(3);
        assert!(
            hidden.err.contains("is a thread") && hidden.err.contains("cannot be read"),
            "hidepid={hidepid}: {hidden:?}"
        );
        let absent = place.with_hidden_processes(hidepid, 4_000_000).expect(3);
        assert!(
            absent.err.contains("There is no process"),
            "hidepid={hidepid}: {absent:?}"
        );
    }
    assert!(!place.home.0.join(".local").exists());
}

#[test]
#[ignore = "needs a private user namespace"]
fn a_reused_pid_adds_nothing() {
    let place = Place::new("reuse", "8m");
    let mut target = users_idle();
    let pid = target.id();
    let original = start_ticks(pid);
    let mut command = place.as_user();
    command.args([&pid.to_string(), "--interval", "100ms"]);
    let mut analyzer = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    place.home.await_report();
    std::thread::sleep(std::time::Duration::from_millis(500));

    // While the analyzer is paused, another process takes the PID.
    signal(&analyzer, Signal::STOP);
    target.kill();
    target.collect();
    let other = wait_for("the PID is reused", || {
        fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
        // Readable too, so only its identity can keep it out.
        let script = "print(bytearray(50 << 20)[0], flush=True); input()";
        let other = users(Command::new("python3").args(["-c", script]));
        (other.id() == pid).then_some(other)
    });
    assert_ne!(start_ticks(pid), original);
    signal(&analyzer, Signal::CONT);
    assert!(analyzer.wait().unwrap().success());

    let report = place.home.report();
    assert_eq!(report["stop"]["reason"], "target_exited");
    assert_eq!(
        (&report["target"]["pid"], &report["target"]["start_ticks"]),
        (&json!(pid), &json!(original))
    );
    // The new process uses more than 50 MiB. The old one was a small shell.
    let rss = recent(&report, "rss_bytes");
    assert!(
        rss.len() >= 4 && rss.iter().all(|rss| rss.as_u64().unwrap() < 20 << 20),
        "{rss:?}"
    );
    // Another program or name, or a counter that went down, would come from
    // the new process.
    assert_eq!(report["events"], json!([]));
    drop(other);
}

#[test]
#[ignore = "needs a private user namespace"]
fn a_full_disk_keeps_the_previous_checkpoint() {
    let place = Place::new("full", "1m");
    let target = users_idle();
    let mut command = place.as_user();
    command.args([&target.id().to_string(), "--interval", "100ms"]);
    let analyzer = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    place.home.await_report();
    let path = place.home.report_path().unwrap();
    let checkpoint = fs::read(&path).unwrap();

    let filler = place.home.0.join("filler");
    fs::write(&filler, vec![0; 2 << 20]).unwrap_err();
    signal(&analyzer, Signal::INT);
    let ended = ended(analyzer.wait_with_output().unwrap()).expect(1);
    assert!(
        ended.err.contains("No space left on device") && ended.err.contains("remains: "),
        "{ended:?}"
    );
    assert!(ended.out.ends_with("\n  Not saved\n"), "{}", ended.out);
    assert_eq!(fs::read(&path).unwrap(), checkpoint);
    assert_eq!(
        place.home.files().len(),
        1,
        "the unfinished file is removed"
    );

    // Nothing can begin on a full disk either.
    fs::remove_file(&path).unwrap();
    fs::write(&filler, vec![0; 2 << 20]).unwrap_err();
    let refused = common::ended(
        place
            .as_user()
            .arg(target.id().to_string())
            .output()
            .unwrap(),
    )
    .expect(1);
    assert!(
        refused.err.contains("No space left on device") && refused.err.contains("--output FILE"),
        "{refused:?}"
    );
    assert!(place.home.files().is_empty());
}
