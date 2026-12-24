//! Those that start containers are off by default. They build their own image,
//! so nothing is downloaded, and remove it and the containers afterwards:
//!
//!     cargo test --test docker -- --include-ignored --skip real_
//!
//! The `real_` tests also need root, and perf or kernel tracing.
//!
//! With `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo`, the same tests
//! record containers that require root.

mod common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use rustix::process::Signal;
use serde_json::Value;

const SOCKET: &str = "PROCESS_ANALYZER_TEST_DOCKER";
const FAST: [&str; 2] = ["--interval", "100ms"];

/// Answers every question in the same way.
fn engine(home: &Home, respond: impl Fn(&mut dyn Write) + Send + 'static) -> PathBuf {
    let path = home.0.join("docker.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.extend(byte);
            }
            assert_eq!(request, b"GET /containers/shop/json HTTP/1.0\r\n\r\n");
            respond(&mut stream);
        }
    });
    path
}

fn answer(status: &str, id: &str, pid: u32) -> String {
    format!(
        "HTTP/1.0 {status}\r\n\r\n{{\"Id\":\"{id}\",\"Name\":\"/shop-db\",\
         \"State\":{{\"Pid\":{pid}}},\"Config\":{{\"Image\":\"postgres\"}}}}"
    )
}

fn refused(home: &Home, socket: &PathBuf, code: i32) -> String {
    let mut command = home.command();
    command.args(["docker", "shop"]).env(SOCKET, socket);
    let ended = ended(command.output().unwrap()).expect(code);
    assert_eq!((ended.out.as_str(), home.files().len()), ("", 0));
    ended.err
}

#[test]
fn every_problem_has_its_line() {
    let target = Target::idle();
    let mut gone = Target::idle();
    gone.kill();
    gone.collect();
    for (status, pid, expected) in [
        ("404 Not Found", 0, "No container is called shop."),
        ("400 Bad Request", 0, "Several containers start with shop."),
        ("500 Oh No", 0, "Docker's answer was not understood."),
        ("200 OK", 0, "shop-db is not running."),
        ("200 OK", gone.id(), "shop-db is not running."),
        (
            "200 OK",
            target.id(),
            "shop-db does not run directly on this computer.",
        ),
    ] {
        let home = Home::new("engine");
        let text = answer(status, &"ab".repeat(32), pid);
        let socket = engine(&home, move |stream| {
            stream.write_all(text.as_bytes()).unwrap();
        });
        assert_eq!(refused(&home, &socket, 3), format!("{expected}\n"));
    }

    let home = Home::new("no-engine");
    let socket = home.0.join("docker.sock");
    assert_eq!(refused(&home, &socket, 3), "Docker is not running.\n");
    drop(UnixListener::bind(&socket).unwrap());
    assert_eq!(refused(&home, &socket, 3), "Docker is not running.\n");
    let nameless = home.run(&["docker"]);
    let nameless = ended(nameless).expect(2);
    assert_eq!(nameless.err, "Which container? docker ps lists them.\n");
}

#[test]
fn an_engine_that_refuses_requires_root() {
    if user().is_some() {
        return;
    }
    let home = Home::new("engine-of-root");
    let socket = engine(&home, |_| {});
    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o0)).unwrap();
    let line = refused(&home, &socket, 3);
    assert_eq!(line, "Docker requires root. Use sudo.\n");
}

#[test]
fn an_engine_that_never_answers_is_given_up() {
    let home = Home::new("engine-silent");
    let socket = engine(&home, |stream| {
        let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n");
        std::thread::sleep(Duration::from_secs(60));
    });
    let start = Instant::now();
    assert_eq!(refused(&home, &socket, 3), "Docker does not answer.\n");
    assert!(start.elapsed() >= Duration::from_secs(4));
}

#[test]
fn an_endless_answer_is_refused() {
    let home = Home::new("engine-endless");
    let socket = engine(&home, |stream| {
        let part = [b' '; 4096];
        let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
        while stream.write_all(&part).is_ok() {}
    });
    let line = refused(&home, &socket, 3);
    assert_eq!(line, "Docker's answer was not understood.\n");
}

fn docker(args: &[&str]) -> String {
    let done = Command::new("docker").args(args).output().unwrap();
    let done = ended(done).expect(0);
    done.out.trim_end().into()
}

/// An image with one small program, and the containers made from it.
struct Image {
    name: String,
    containers: Vec<String>,
}

impl Image {
    fn new(home: &Home, name: &str) -> Image {
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/container.c");
        let folder = home.0.join("image");
        std::fs::create_dir(&folder).unwrap();
        let mut compiler = Command::new("cc");
        compiler.args(["-static", "-Wall", "-Werror", source, "-o"]);
        let program = folder.join("pa-test");
        assert!(compiler.arg(program).status().unwrap().success());

        let name = format!("pa-test-{name}-{}", std::process::id());
        let mut tar = Command::new("tar");
        tar.arg("-C").arg(&folder).args(["-c", "pa-test"]);
        let mut tar = tar.stdout(Stdio::piped()).spawn().unwrap();
        let mut import = Command::new("docker");
        import.args(["import", "-", &name]).stdout(Stdio::null());
        import.stdin(tar.stdout.take().unwrap());
        assert!(import.status().unwrap().success());
        assert!(tar.wait().unwrap().success());
        Image {
            name,
            containers: Vec::new(),
        }
    }

    /// Runs as whoever runs the test, so that the test can record it.
    fn start(&mut self, options: &[&str], args: &[&str]) -> String {
        let ids = (rustix::process::getuid(), rustix::process::getgid());
        let ids = format!("{}:{}", ids.0.as_raw(), ids.1.as_raw());
        self.start_as(&ids, options, args)
    }

    fn start_as(&mut self, ids: &str, options: &[&str], args: &[&str]) -> String {
        let name = format!("{}-{}", self.name, self.containers.len());
        self.containers.push(name.clone());
        let mut all = vec!["run", "--detach", "--network", "none", "--name", &name];
        all.extend(["--user", ids]);
        all.extend(options);
        all.extend([self.name.as_str(), "/pa-test"]);
        all.extend(args);
        docker(&all);
        name
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let remove = |args: &[&str], names: &[String]| {
            let mut command = Command::new("docker");
            let _ = command.args(args).args(names).output();
        };
        if !self.containers.is_empty() {
            remove(&["rm", "--force"], &self.containers);
        }
        remove(&["rmi", "--force"], std::slice::from_ref(&self.name));
    }
}

fn start(home: &Home, name: &str, args: &[&str], change: impl FnOnce(&mut Command)) -> Recording {
    let mut command = home.command();
    command.args(["docker", name]).args(args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    change(&mut command);
    let recording = Recording::new(&mut command);
    home.await_report();
    recording
}

fn total(report: &Value, metric: &str, which: &str) -> f64 {
    let figure = &report["totals"][metric][which];
    let value = figure["value"].as_f64().or(figure.as_f64());
    value.unwrap_or_else(|| panic!("{metric} {which}: {figure}"))
}

fn main_process(container: &str) -> u32 {
    let pid = docker(&["inspect", "--format", "{{.State.Pid}}", container]);
    pid.parse().unwrap()
}

/// Until the group has this many processes.
fn await_processes(container: &str, expected: usize) {
    wait_for("the processes of the container", || {
        let top = docker(&["top", container, "-eo", "pid"]);
        (top.lines().count() == expected + 1).then_some(())
    });
}

fn some_samples() {
    std::thread::sleep(Duration::from_millis(450));
}

#[test]
#[ignore = "needs Docker"]
fn a_container_is_found_by_its_name_and_its_id() {
    let home = Home::new("docker-names");
    let mut image = Image::new(&home, "names");
    let marker = "pa-secret-marker";
    let secret = format!("SECRET={marker}");
    let options = ["--env", &secret, "--label", &secret];
    let name = image.start(&options, &["wait", marker]);
    let id = docker(&["inspect", "--format", "{{.Id}}", &name]);
    let pid = main_process(&name);

    for given in [&name, &id, &id[..12]] {
        let short = ["--interval", "100ms", "--duration", "200ms", "--label", "x"];
        let args = [&["docker", given][..], &short].concat();
        let done = ended(home.run(&args)).expect(0);
        let title = format!("x  {name}  pa-test {pid}");
        assert!(done.out.starts_with(&title), "{}", done.out);
        assert!(!done.out.contains("  limit"), "{}", done.out);

        let path = home.report_path().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!(text.clone() + &done.out + &done.err).contains(marker));
        let container = &home.report()["container"];
        assert_eq!(container["id"], id.as_str());
        assert_eq!(container["name"], name.as_str());
        assert_eq!(container["image"], image.name.as_str());
        assert_eq!(container["memory_limit_bytes"], Value::Null);
        assert_eq!(container["oom_kills"], 0);
        let list = ended(home.run(&["report", "list"])).expect(0).out;
        assert!(list.contains(&format!("  {name}  x  ")), "{list}");
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "needs Docker"]
fn processes_from_outside_are_included() {
    let home = Home::new("docker-exec");
    let mut image = Image::new(&home, "exec");
    let name = image.start(&[], &["children", "2"]);
    await_processes(&name, 3);
    let recording = start(&home, &name, &FAST, |_| {});
    docker(&["exec", "--detach", &name, "/pa-test", "children", "1"]);
    await_processes(&name, 5);
    some_samples();
    recording.stop().expect(0);

    let report = home.report();
    assert_eq!(total(&report, "processes", "first"), 3.0);
    assert_eq!(total(&report, "threads", "first"), 3.0);
    for metric in ["processes", "threads"] {
        assert_eq!(total(&report, metric, "last"), 5.0, "{metric}");
    }
    let listed = report["processes"]["listed"].as_array().unwrap();
    assert_eq!(listed.len(), 5);
    assert_eq!(listed[0]["pid"], main_process(&name));
}

#[test]
#[ignore = "needs Docker"]
fn the_figures_are_those_of_docker() {
    let home = Home::new("docker-figures");
    let mut image = Image::new(&home, "figures");
    let options = ["--memory", "200m", "--cpus", "1.5"];
    let name = image.start(&options, &["hold", "60"]);
    let recording = start(&home, &name, &FAST, |_| {});
    // Nothing in the container collects it.
    docker(&["exec", &name, "/pa-test", "burn", "400"]);
    some_samples();
    let usage = docker(&["stats", "--no-stream", "--format", "{{.MemUsage}}", &name]);
    let ended = recording.stop().expect(0);

    let report = home.report();
    let ticks = report["totals"]["cpu_percent"]["change"].as_f64().unwrap();
    let hertz = report["system"]["ticks_per_second"].as_f64().unwrap();
    assert!(ticks / hertz > 0.39, "{ticks}");
    let memory = total(&report, "memory_bytes", "last") / f64::from(1 << 20);
    let docker: f64 = usage.split("MiB").next().unwrap().parse().unwrap();
    assert!((60.0..70.0).contains(&memory), "{memory}");
    assert!((memory - docker).abs() < 3.0, "{memory} {usage}");

    let row = |label: &str| {
        let mut lines = ended.out.lines();
        lines.find(|line| line.starts_with(label)).unwrap()
    };
    assert!(row("  CPU ").ends_with("  limit 150%"), "{}", ended.out);
    assert!(!ended.out.contains("CPU limit reached"), "{}", ended.out);
    assert!(row("  Memory ").ends_with("  limit 200 MiB"));
    let processes = &report["processes"];
    let own = |which| {
        processes["listed"][0]["memory_bytes"][which]
            .as_f64()
            .unwrap()
    };
    let others = processes["others"]["memory_bytes"].as_f64().unwrap();
    let mean = total(&report, "memory_bytes", "mean");
    assert!(own("max") / f64::from(1 << 20) > 59.0, "{processes}");
    assert!((own("mean") + others - mean).abs() < 2.0, "{processes}");
}

#[test]
#[ignore = "needs Docker"]
fn a_reached_cpu_limit_is_noted() {
    let home = Home::new("docker-cpu");
    let mut image = Image::new(&home, "cpu");
    let name = image.start(&["--cpus", "0.2"], &["hold", "1"]);
    let recording = start(&home, &name, &FAST, |_| {});
    // Takes at least 14 periods of 100 ms, and uses up all but the last one.
    docker(&["exec", &name, "/pa-test", "burn", "300"]);
    some_samples();
    let ended = recording.stop().expect(0);
    let limited_ms = home.report()["container"]["cpu_limited_ms"].as_u64();
    assert!(limited_ms.unwrap() >= 1_000, "{limited_ms:?}");
    assert!(
        ended.out.contains("\n  CPU limit reached "),
        "{}",
        ended.out
    );
}

#[test]
#[ignore = "needs Docker"]
fn a_stop_or_restart_ends_the_recording() {
    let home = Home::new("docker-ends");
    let mut image = Image::new(&home, "ends");
    let name = image.start(&[], &["wait"]);
    for how in [&["restart", "--time", "0"][..], &["kill"]] {
        let recording = start(&home, &name, &FAST, |_| {});
        docker(&[how, &[name.as_str()]].concat());
        let ended = recording.end().expect(0);
        assert!(!ended.out.contains("out of memory"), "{}", ended.out);
        assert_eq!(home.report()["stop"]["reason"], "target_exited");
        std::fs::remove_file(home.report_path().unwrap()).unwrap();
    }
    let line = ended(home.run(&["docker", &name])).expect(3).err;
    assert_eq!(line, format!("{name} is not running.\n"));
}

#[test]
#[ignore = "needs Docker"]
fn only_the_answer_of_docker_counts() {
    let home = Home::new("docker-answer");
    let mut image = Image::new(&home, "answer");
    let name = image.start(&[], &["wait"]);
    let id = docker(&["inspect", "--format", "{{.Id}}", &name]);
    let given = |id: &str| {
        let text = answer("200 OK", id, main_process(&name));
        let home = Home::new("docker-stand-in");
        let socket = engine(&home, move |stream| {
            stream.write_all(text.as_bytes()).unwrap();
        });
        (home, socket)
    };

    let (home, socket) = given(&id.chars().rev().collect::<String>());
    let line = refused(&home, &socket, 3);
    assert_eq!(line, "shop-db does not run directly on this computer.\n");

    let (home, socket) = given(&id);
    let recording = start(&home, "shop", &FAST, |command| {
        command.env(SOCKET, &socket);
    });
    std::fs::remove_file(&socket).unwrap();
    some_samples();
    recording.stop().expect(0);
    let report = home.report();
    assert_eq!(report["container"]["name"], "shop-db");
    assert_eq!(report["stop"]["reason"], "interrupt");
}

#[test]
#[ignore = "needs Docker"]
fn kills_at_the_memory_limit_are_noted() {
    let home = Home::new("docker-kills");
    let mut image = Image::new(&home, "kills");
    let small = ["--memory", "20m", "--memory-swap", "20m"];
    let note = "\n  1 process killed, out of memory\n";

    let name = image.start(&small, &["wait"]);
    let recording = start(&home, &name, &FAST, |_| {});
    docker(&["exec", "--detach", &name, "/pa-test", "grow-after", "0"]);
    wait_for("the kill", || {
        let events = Command::new("docker")
            .args(["top", &name, "-eo", "args"])
            .output();
        let text = String::from_utf8(events.unwrap().stdout).unwrap();
        (!text.contains("grow-after")).then_some(())
    });
    some_samples();
    let ended = recording.stop().expect(0);
    assert!(ended.out.contains(note), "{}", ended.out);
    assert!(!ended.out.contains("Host:"), "{}", ended.out);
    std::fs::remove_file(home.report_path().unwrap()).unwrap();

    let name = image.start(&small, &["grow-after", "2"]);
    let ended = start(&home, &name, &FAST, |_| {}).end().expect(0);
    let report = home.report();
    assert_eq!(report["stop"]["reason"], "target_exited");
    // The kernel deletes the count within a millisecond. On a busy computer,
    // that can be too early for so small a container.
    let expected = match report["container"]["oom_kills"].as_u64() {
        Some(count) => {
            assert_eq!(count, 1);
            note
        }
        None => "\n  Out-of-memory kills not readable\n",
    };
    assert!(ended.out.contains(expected), "{}", ended.out);
}

#[test]
#[ignore = "needs Docker"]
fn both_processes_can_record_a_container() {
    let home = Home::new("docker-split");
    let mut image = Image::new(&home, "split");
    let name = image.start(&["--memory", "100m"], &["children", "1"]);
    await_processes(&name, 2);
    let is_root = user().is_some();
    let recording = start(&home, &name, &FAST, |command| {
        if !is_root {
            rehearse(command);
        }
    });
    let writer = home.report()["analyzer"]["pid"].as_u64().unwrap();
    assert_ne!(writer, u64::from(recording.id()));
    let links = std::fs::read_dir(format!("/proc/{writer}/fd")).unwrap();
    let links = links.filter_map(|link| std::fs::read_link(link.ok()?.path()).ok());
    let is_socket = |link: &PathBuf| link.to_string_lossy().starts_with("socket:");
    // More descriptors can lead to the same connection.
    assert_eq!(links.filter(is_socket).collect::<BTreeSet<_>>().len(), 1);
    some_samples();
    recording.signal(Signal::INT);
    let ended = recording.end().expect(0);
    assert!(ended.out.contains("  limit 100 MiB\n"), "{}", ended.out);
    let report = home.report();
    assert_eq!(report["container"]["name"], name.as_str());
    assert_eq!(total(&report, "processes", "last"), 2.0);
}

#[test]
#[ignore = "needs Docker"]
fn a_container_of_root_requires_root() {
    let home = Home::new("docker-root");
    let mut image = Image::new(&home, "root");
    let name = image.start_as("0:0", &[], &["wait"]);
    if user().is_some() {
        start(&home, &name, &FAST, |_| {}).stop().expect(0);
        assert_eq!(home.report()["container"]["name"], name.as_str());
        return;
    }
    let refused = ended(home.run(&["docker", &name])).expect(3);
    assert_eq!(refused.err, format!("{name} requires root. Use sudo.\n"));
    assert!(home.files().is_empty());

    let name = image.start(&[], &["wait"]);
    docker(&["exec", "--detach", "--user", "0", &name, "/pa-test"]);
    await_processes(&name, 2);
    let ended = start(&home, &name, &FAST, |_| {}).stop().expect(0);
    let note = "\n  1 process requires root, included only in CPU and memory\n";
    assert!(ended.out.contains(note), "{}", ended.out);
    assert_eq!(total(&home.report(), "processes", "last"), 1.0);
}

#[test]
#[ignore = "needs Docker, root and perf"]
fn real_perf_knows_the_functions_of_a_container() {
    let home = Home::new("docker-perf");
    let mut image = Image::new(&home, "perf");
    let name = image.start(&[], &["burn", "600000"]);
    let args = [&FAST[..], &["--profile", "--duration", "5s"]].concat();
    let ended = start(&home, &name, &args, |_| {}).end().expect(0);
    let profile = &home.report()["profile"];
    let functions = profile["functions"].as_array().unwrap();
    let mut names = functions.iter().map(|function| &function["name"]);
    assert!(names.any(|name| name == "burn"), "{functions:?}");
    assert_eq!(profile["problem"], Value::Null);
    assert!(profile["stacks"].as_u64().unwrap() >= 50, "{}", ended.out);
}

#[test]
#[ignore = "needs Docker, root and kernel tracing"]
fn real_trace_follows_every_process_of_a_container() {
    let home = Home::new("docker-trace");
    let mut image = Image::new(&home, "trace");
    let name = image.start(&[], &[]);
    let recording = start(&home, &name, &["--trace"], |_| {});
    home.await_report();
    docker(&["exec", &name, "/pa-test", "burn", "2500"]);
    recording.signal(Signal::INT);
    recording.end().expect(0);
    let calls = &home.report()["system_calls"];
    assert_eq!(calls["problem"], Value::Null);
    let calls = calls["calls"].as_array().unwrap();
    // The first process only waits.
    let mut names = calls.iter().map(|call| &call["name"]);
    assert!(names.any(|name| name == "exit_group"), "{calls:?}");
}
