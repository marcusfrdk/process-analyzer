//! Most of these use a stand-in for NVIDIA's library. The ones that need a real
//! NVIDIA card are off by default:
//!
//!     cargo test --test gpu real_card -- --ignored

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdout, Command};
use std::sync::RwLock;
use std::time::Duration;

use common::*;
use rustix::process::{Pid, Signal};
use serde_json::{Value, json};

const FAST: [&str; 2] = ["--interval", "100ms"];
const MIB: u64 = 1 << 20;
const NOTHING_USED: &str = "
  GPU                 0%         0%         0%
  GPU memory           0          0          0
";
const NOT_KNOWN: &str = "
  GPU                n/a        n/a        n/a
  GPU memory         n/a        n/a        n/a
";

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

struct Fake {
    home: Home,
    target: Target,
    recording: Recording,
}

impl Fake {
    fn start(name: &str, how: &str, change: impl FnOnce(&mut Command)) -> Fake {
        let home = Home::new(name);
        let cards = Cards::new(&home);
        let target = cards.user();
        let recording = home.start_unchecked(target.id(), &FAST, |command| {
            cards.behave(how, target.id())(command);
            change(command);
        });
        home.await_report();
        Fake {
            home,
            target,
            recording,
        }
    }

    fn reader(&self) -> (u32, u64) {
        gpu_reader(self.home.report()["analyzer"]["pid"].as_u64().unwrap() as u32)
    }

    fn stop_after(self, seconds: f64) -> (Value, Ended) {
        std::thread::sleep(Duration::from_secs_f64(seconds));
        let ended = self.recording.stop().expect(0);
        (self.home.report(), ended)
    }
}

/// When each reading was taken, and what it said.
fn readings(report: &Value, metric: &str) -> Vec<(u64, Value)> {
    let samples = report["recent"].as_array().unwrap().iter();
    let found = samples.filter_map(|sample| {
        let reading = sample.get(metric)?.clone();
        Some((sample["t_ms"].as_u64().unwrap(), reading))
    });
    found.collect()
}

fn values(report: &Value, metric: &str) -> Vec<u64> {
    let readings = readings(report, metric).into_iter();
    readings.filter_map(|(_, value)| value.as_u64()).collect()
}

fn failed() -> Value {
    json!({"missing": "failed"})
}

#[test]
fn a_program_without_a_card_has_no_reader() {
    let home = Home::new("no-card");
    let cards = Cards::new(&home);
    let target = Target::idle();
    let behave = cards.behave("", target.id());
    let recording = home.start_unchecked(target.id(), &FAST, behave);
    home.await_report();
    std::thread::sleep(Duration::from_millis(300));
    assert!(children(recording.id()).is_empty());
    let ended = recording.stop().expect(0);
    assert!(ended.out.contains(NOTHING_USED), "{}", ended.out);
    let report = home.report();
    assert_eq!(report["gpu"], json!({"used": false}));
    assert!(report["analyzer"].get("gpu_reader").is_none());
    assert_eq!(values(&report, "gpu_percent"), [0]);
}

#[test]
fn a_card_that_is_opened_later_is_noticed_soon() {
    let home = Home::new("later");
    let cards = Cards::new(&home);
    let card = home.0.join("nvidia0");
    // The number of descriptors stays the same.
    let script = format!(
        "exec 5</dev/null; echo ready; read x; exec 5<'{}'; read x",
        card.display()
    );
    let mut target = Target::shell(&script);
    let behave = cards.behave("", target.id());
    let recording = home.start_unchecked(target.id(), &FAST, behave);
    home.await_report();
    std::thread::sleep(Duration::from_millis(1300));
    target.go_on();
    std::thread::sleep(Duration::from_millis(2500));
    recording.stop().expect(0);
    let memory = readings(&home.report(), "gpu_memory_bytes");
    let first = memory.iter().find(|(_, value)| *value != 0).unwrap().0;
    assert!((1300..5000).contains(&first), "{memory:?}");
    assert!(memory[0].1 == 0 && memory[1].1 == 0, "{memory:?}");
}

#[test]
fn another_graphics_device_is_not_zero() {
    let home = Home::new("other-device");
    let cards = Cards::new(&home);
    let device = home.0.join("dri/renderD128");
    std::fs::create_dir(home.0.join("dri")).unwrap();
    std::fs::write(&device, "").unwrap();
    let script = format!("exec 5<'{}'; echo ready; read x", device.display());
    let target = Target::shell(&script);
    let behave = cards.behave("", target.id());
    let recording = home.start_unchecked(target.id(), &FAST, behave);
    home.await_report();
    let ended = recording.stop().expect(0);
    assert!(ended.out.contains(NOT_KNOWN), "{}", ended.out);
    assert!(ended.out.contains("\n  GPU not readable\n"));
    let report = home.report();
    assert_eq!(report["gpu"]["used"], true);
    let expected = json!({"missing": "unsupported"});
    assert_eq!(readings(&report, "gpu_percent")[0].1, expected);
}

#[test]
fn two_cards_add_up_and_two_lists_do_not() {
    let fake = Fake::start("two-cards", "two cards", |_| {});
    let (report, ended) = fake.stop_after(1.6);
    // The first card says 10 more with every question.
    let used = values(&report, "gpu_percent");
    assert!(!used.is_empty() && used.iter().all(|used| used % 10 == 5));
    assert!(used[0] >= 55, "{used:?}");
    let memory = values(&report, "gpu_memory_bytes");
    assert!(memory.iter().all(|memory| *memory == 150 * MIB));
    assert_eq!(memory.len(), used.len());
    assert!(ended.out.contains("\n  GPU memory     150 MiB "));

    let expected = json!({
        "used": true,
        "answered": true,
        "driver": "1.2.3",
        "cards": [
            {"name": "Card 1", "memory_bytes": 1000 * MIB},
            {"name": "Card 2", "memory_bytes": 2000 * MIB},
        ],
    });
    let mut gpu = report["gpu"].clone();
    // A busy computer can cause a late answer.
    gpu.as_object_mut().unwrap().remove("problem");
    assert_eq!(gpu, expected);
    assert!(report["analyzer"]["gpu_reader"]["cpu_ms"].is_number());
    assert!(!report.to_string().contains("7654321"), "another program");
}

#[test]
fn a_program_and_its_child_add_up() {
    let home = Home::new("family");
    let cards = Cards::new(&home);
    // Only the child opens the card at first.
    let script = format!(
        "sleep 60 5<'{0}' & echo $! > '{1}'; echo ready; read x; exec 5<'{0}'; read x",
        home.0.join("nvidia0").display(),
        home.0.join("child").display()
    );
    let target = Target::shell(&script);
    let child = children(target.id())[0];
    let behave = cards.behave("", target.id());
    let recording = home.start_unchecked(target.id(), &FAST, behave);
    home.await_report();
    std::thread::sleep(Duration::from_millis(1600));
    let ended = recording.stop().expect(0);
    let child_pid = Pid::from_raw(child as i32).unwrap();
    rustix::process::kill_process(child_pid, Signal::KILL).unwrap();

    let report = home.report();
    let used = values(&report, "gpu_percent");
    assert!(
        !used.is_empty() && used.iter().all(|used| used % 10 == 7),
        "{used:?}"
    );
    let memory = values(&report, "gpu_memory_bytes");
    assert!(
        memory.iter().all(|memory| *memory == 125 * MIB),
        "{memory:?}"
    );
    let listed = report["processes"]["listed"].as_array().unwrap();
    for (process, pid, memory) in [(0, target.id(), 100 * MIB), (1, child, 25 * MIB)] {
        assert_eq!(listed[process]["pid"], pid);
        assert_eq!(listed[process]["gpu_memory_bytes"]["mean"], memory);
    }
    assert_eq!(listed[1]["gpu_percent"]["mean"], 7);
    assert_eq!(report["processes"]["others"]["gpu_percent"], 0);
    assert!(ended.out.contains(" 7%     25 MiB\n"), "{}", ended.out);
}

#[test]
fn readings_are_a_second_apart() {
    let fake = Fake::start("apart", "idle", |_| {});
    let (report, _) = fake.stop_after(2.5);
    let readings = readings(&report, "gpu_percent");
    assert!((2..=3).contains(&readings.len()), "{readings:?}");
    for pair in readings.windows(2) {
        let apart = pair[1].0 - pair[0].0;
        assert!(apart >= 950, "{readings:?}");
    }
    let answered = readings.iter().filter(|(_, value)| *value != failed());
    assert!(answered.clone().count() > 0);
    // The driver answered that nothing was used.
    assert!(answered.clone().all(|(_, value)| *value == 0));
}

#[test]
fn a_program_that_the_driver_does_not_list_uses_nothing() {
    let fake = Fake::start("unknown", "unknown", |_| {});
    let (report, ended) = fake.stop_after(1.3);
    // In a container, the driver hides its programs.
    let namespace = std::fs::read_link("/proc/self/ns/pid").unwrap();
    let is_first = namespace.as_os_str() == "pid:[4026531836]";
    let expected = if is_first { NOTHING_USED } else { NOT_KNOWN };
    assert!(ended.out.contains(expected), "{}", ended.out);
    assert_eq!(ended.out.contains("GPU not readable"), !is_first);
    assert_eq!(report["gpu"]["used"], true);
    assert_eq!(report["gpu"]["driver"], "1.2.3");
}

#[test]
fn a_lost_card_makes_the_sum_missing() {
    let fake = Fake::start("lost-card", "two cards, one lost", |_| {});
    let (report, ended) = fake.stop_after(1.3);
    let readings = readings(&report, "gpu_memory_bytes");
    assert!(!readings.is_empty());
    assert!(readings.iter().all(|(_, value)| *value == failed()));
    assert!(ended.out.contains("\n  GPU memory         n/a "));
    let problem = report["gpu"]["problem"].as_str().unwrap();
    assert!(problem == "GPU is lost" || problem.contains("in time"));
}

#[test]
fn a_library_that_cannot_be_used_has_a_note_and_a_cause() {
    let causes = [
        ("mismatch", "Driver/library version mismatch"),
        ("no cards", "the driver found no card"),
        ("missing", "cannot open shared object file"),
    ];
    for (how, cause) in causes {
        let fake = Fake::start(&how.replace(' ', "-"), how, |command| {
            if how == "missing" {
                let folder = command.get_envs().find(|(name, _)| *name == "HOME");
                let folder = folder.unwrap().1.unwrap().to_owned();
                let library = std::path::Path::new(&folder).join("libnvidia-ml.so.1");
                std::fs::remove_file(library).unwrap();
            }
        });
        let (report, ended) = fake.stop_after(1.2);
        assert!(
            ended.out.contains("\n  GPU not readable\n"),
            "{}",
            ended.out
        );
        assert!(ended.out.contains(NOT_KNOWN), "{}", ended.out);
        let problem = report["gpu"]["problem"].as_str().unwrap();
        assert!(problem.contains(cause), "{problem}");
        assert_eq!(report["state"], "complete");
        assert!(values(&report, "gpu_percent").is_empty());
    }
}

#[test]
fn a_hanging_library_does_not_stop_the_recording() {
    let fake = Fake::start("hangs", "hangs", |_| {});
    let reader = fake.reader();
    std::thread::sleep(Duration::from_millis(2600));
    let before = std::time::Instant::now();
    let (report, ended) = fake.stop_after(0.0);
    assert!(before.elapsed() < Duration::from_secs(3));
    assert!(!is_running(reader.0, reader.1));

    let readings = readings(&report, "gpu_percent");
    assert_eq!(readings.last().unwrap().1, failed(), "{readings:?}");
    assert!(values(&report, "gpu_percent").len() <= 1);
    let problem = report["gpu"]["problem"].as_str().unwrap();
    assert_eq!(problem, "the GPU reader did not answer in time");
    assert_eq!(report["state"], "complete");
    let samples = &report["samples"];
    let taken = samples["taken"].as_u64().unwrap();
    let skipped = samples["skipped"].as_u64().unwrap();
    assert!(taken >= 20 && skipped <= 3, "{samples}");
    assert!(ended.err.starts_with("Saved "), "{}", ended.err);
}

#[test]
fn a_library_that_never_starts_is_noticed() {
    let fake = Fake::start("never-starts", "never starts", |_| {});
    let reader = fake.reader();
    let (report, ended) = fake.stop_after(1.6);
    assert!(ended.out.contains("\n  GPU not readable\n"));
    assert_eq!(readings(&report, "gpu_percent").len(), 1);
    assert!(!is_running(reader.0, reader.1));
}

#[test]
fn a_late_answer_is_discarded() {
    let fake = Fake::start("late", "is late", |_| {});
    let (report, _) = fake.stop_after(3.5);
    let readings = readings(&report, "gpu_percent");
    let used = values(&report, "gpu_percent");
    assert!(readings.iter().any(|(_, value)| *value == failed()));
    assert!(!used.contains(&20), "{readings:?}");
    assert!(used.iter().any(|used| *used >= 30), "{readings:?}");
}

#[test]
fn a_reader_that_ends_early_leaves_a_complete_report() {
    for how in ["crashes", "is killed"] {
        let fake = Fake::start(&how.replace(' ', "-"), how, |_| {});
        std::thread::sleep(Duration::from_millis(700));
        if how == "is killed" {
            let reader = Pid::from_raw(fake.reader().0 as i32).unwrap();
            rustix::process::kill_process(reader, Signal::KILL).unwrap();
        }
        let (report, ended) = fake.stop_after(1.9);
        assert_eq!(report["state"], "complete");
        assert_eq!(readings(&report, "gpu_percent").last().unwrap().1, failed());
        let problem = report["gpu"]["problem"].as_str().unwrap();
        assert_eq!(problem, "the GPU reader ended early", "{how}");
        assert!(ended.out.contains("\n  GPU "), "{}", ended.out);
        assert!(ended.out.contains("\n  1 gap, "), "{}", ended.out);
    }
}

#[test]
fn an_answer_after_the_target_has_exited_adds_nothing() {
    let mut fake = Fake::start("outlives", "outlives", |_| {});
    let waiting = fake.home.0.join("waiting");
    wait_for("the second question", || waiting.exists().then_some(()));
    fake.target.kill();
    fake.recording.end().expect(0);
    let report = fake.home.report();
    assert_eq!(report["stop"]["reason"], "target_exited");
    assert!(!values(&report, "gpu_percent").contains(&20), "{report}");
    assert!(values(&report, "gpu_memory_bytes").len() <= 1);
}

#[test]
fn only_the_reader_loads_the_library() {
    let fake = Fake::start("loads", "", |_| {});
    let (reader, _) = fake.reader();
    check_gpu_reader(reader, &[fake.recording.id()], uid());

    let fake = Fake::start("loads-split", "", rehearse);
    let writer = fake.home.report()["analyzer"]["pid"].as_u64().unwrap() as u32;
    let (reader, _) = fake.reader();
    check_gpu_reader(reader, &[fake.recording.id(), writer], uid());
}

/// The library hangs, so that the reader cannot notice a closed connection.
#[test]
fn no_reader_outlives_the_tool() {
    for (name, change) in [("alone", None), ("both", Some(()))] {
        let start = |end: &str| {
            let name = format!("outlive-{name}-{end}");
            let fake = Fake::start(&name, "never starts", |command| match change {
                Some(()) => rehearse(command),
                None => {
                    use std::os::unix::process::CommandExt;
                    command.process_group(0);
                }
            });
            let reader = fake.reader();
            check_gpu_reader(reader.0, &[], uid());
            (fake, reader)
        };
        let is_gone = |reader: (u32, u64)| {
            wait_for("the end of the reader", || {
                (!is_running(reader.0, reader.1)).then_some(())
            });
        };

        let (fake, reader) = start("killed");
        fake.recording.signal(Signal::KILL);
        is_gone(reader);

        let (fake, reader) = start("forced");
        let group = Pid::from_child(fake.recording.child());
        rustix::process::kill_process_group(group, Signal::INT).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let _ = rustix::process::kill_process_group(group, Signal::INT);
        fake.recording.end();
        is_gone(reader);
    }
}

/// A program with a real card, which does what it is told.
/// Only one test needs the card for itself.
static CARD: RwLock<()> = RwLock::new(());

struct RealCard {
    target: Target,
    answers: BufReader<ChildStdout>,
}

impl RealCard {
    fn new() -> RealCard {
        let program = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/gpu_load.py");
        let mut target = Target::new(Command::new("python3").arg(program));
        let answers = BufReader::new(target.0.stdout.take().unwrap());
        RealCard { target, answers }
    }

    fn tell(&mut self, word: &str) {
        let stdin = self.target.0.stdin.as_mut().unwrap();
        writeln!(stdin, "{word}").unwrap();
        let mut answer = String::new();
        self.answers.read_line(&mut answer).unwrap();
        assert_eq!(answer, "done\n");
    }

    fn record(&mut self, home: &Home, args: &[&str], during: impl FnOnce(&mut Self)) -> Value {
        let recording = home.start(self.target.id(), args);
        during(self);
        recording.stop().expect(0);
        home.report()
    }
}

fn wait(seconds: f64) {
    std::thread::sleep(Duration::from_secs_f64(seconds));
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_use_follows_the_load() {
    let _card = CARD.write();
    let home = Home::new("real-use");
    let mut card = RealCard::new();
    card.tell("open");
    // Opening the card uses it for a moment.
    wait(1.5);
    let mut marks = Vec::new();
    let report = card.record(&home, &[], |card| {
        let start = std::time::Instant::now();
        for word in ["idle", "busy", "idle"] {
            card.tell(word);
            marks.push(start.elapsed().as_millis() as u64);
            wait(5.0);
        }
    });
    let readings = readings(&report, "gpu_percent");
    let during = |from: u64, to: u64| -> Vec<u64> {
        let inside = readings.iter().filter(|(at, _)| (from..to).contains(at));
        inside.map(|(_, value)| value.as_u64().unwrap()).collect()
    };
    let (busy, idle) = (marks[1], marks[2]);
    assert!(
        during(0, busy).iter().all(|used| *used == 0),
        "{readings:?}"
    );
    let full = during(busy + 2000, idle);
    assert!(
        full.len() >= 2 && full.iter().all(|used| *used >= 90),
        "{readings:?}"
    );
    let after = during(idle + 2000, u64::MAX);
    assert!(
        after.len() >= 2 && after.iter().all(|used| *used == 0),
        "{readings:?}"
    );
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_memory_follows_an_allocation() {
    let _card = CARD.read();
    let home = Home::new("real-memory");
    let mut card = RealCard::new();
    card.tell("open");
    let report = card.record(&home, &[], |card| {
        wait(2.5);
        card.tell("allocate");
        wait(2.5);
    });
    let memory = values(&report, "gpu_memory_bytes");
    let grown = memory.last().unwrap() - memory[0];
    assert!((508 * MIB..=516 * MIB).contains(&grown), "{memory:?}");
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_children_add_up() {
    let _card = CARD.read();
    let home = Home::new("real-children");
    let program = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/gpu_load.py");
    let target = Target::python(&format!(
        "import subprocess as s, sys
pair = [s.Popen(['python3', '{program}'], stdin=s.PIPE, stdout=s.PIPE) for _ in range(2)]
def tell(word):
    for one in pair:
        one.stdin.write(word); one.stdin.flush(); one.stdout.readline()
for one in pair: one.stdout.readline()
tell(b'open\\n'); tell(b'allocate\\n')
print('ready', flush=True); sys.stdin.read()"
    ));
    let recording = home.start(target.id(), &[]);
    wait(2.5);
    recording.stop().expect(0);
    let report = home.report();
    let listed = report["processes"]["listed"].as_array().unwrap();
    let held = |process: &Value| process["gpu_memory_bytes"]["mean"].as_f64().unwrap();
    let held: Vec<_> = listed.iter().map(held).collect();
    assert_eq!((held.len(), held[0]), (3, 0.0));
    assert!(
        held[1] > 512.0 * MIB as f64 && held[2] == held[1],
        "{held:?}"
    );
    let last = values(&report, "gpu_memory_bytes").pop().unwrap();
    assert_eq!(last as f64, held[1] + held[2]);
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_readings_have_their_own_pace() {
    let _card = CARD.read();
    let home = Home::new("real-pace");
    let mut card = RealCard::new();
    card.tell("open");
    let args = ["--interval", "100ms", "--duration", "3s"];
    let recording = home.start(card.target.id(), &args);
    recording.end().expect(0);
    let report = home.report();
    let total = &report["totals"]["gpu_percent"];
    let count = total["n"].as_u64().unwrap();
    assert!((3..=4).contains(&count), "{total}");
    assert_eq!(total["missing"], json!({}));
    assert_eq!(report["gpu"]["answered"], true);
    assert!(report["gpu"].get("problem").is_none());
    for card in report["gpu"]["cards"].as_array().unwrap() {
        assert!(card["name"].is_string() && card["memory_bytes"].is_u64());
    }
    let reader = &report["analyzer"]["gpu_reader"];
    assert!(reader["cpu_ms"].as_f64().unwrap() > 0.0);
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_opened_later_is_noticed() {
    let _card = CARD.read();
    let home = Home::new("real-later");
    let mut card = RealCard::new();
    let report = card.record(&home, &[], |card| {
        wait(2.5);
        card.tell("open");
        wait(4.0);
    });
    let memory = readings(&report, "gpu_memory_bytes");
    let first = memory.iter().find(|(_, value)| *value != 0).unwrap().0;
    assert!((2500..=5100).contains(&first), "{memory:?}");
    assert!(memory.iter().all(|(_, value)| value.is_u64()));
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_report_names_no_other_program() {
    let _card = CARD.read();
    let home = Home::new("real-private");
    let (mut card, mut other) = (RealCard::new(), RealCard::new());
    card.tell("open");
    other.tell("open");
    let report = card.record(&home, &[], |_| wait(2.5));
    assert!(values(&report, "gpu_memory_bytes")[0] > 0);
    let text = report.to_string();
    assert!(!text.contains(&other.target.id().to_string()));
    let ids = Command::new("nvidia-smi")
        .args([
            "--query-gpu=uuid,serial,pci.bus_id",
            "--format=csv,noheader",
        ])
        .output()
        .unwrap();
    let ids = String::from_utf8(ids.stdout).unwrap();
    assert!(ids.contains("GPU-"));
    for id in ids.trim().split([',', '\n']).map(str::trim) {
        assert!(id.starts_with('[') || !text.contains(id), "{id}");
    }
}

#[test]
#[ignore = "needs an NVIDIA card"]
fn real_card_library_is_loaded_only_by_the_reader() {
    let _card = CARD.read();
    for change in [None, Some(())] {
        let home = Home::new("real-loads");
        let mut card = RealCard::new();
        card.tell("open");
        let recording = home.start_unchecked(card.target.id(), &FAST, |command| {
            if change.is_some() {
                rehearse(command);
            }
        });
        home.await_report();
        let writer = home.report()["analyzer"]["pid"].as_u64().unwrap() as u32;
        let (reader, _) = gpu_reader(writer);
        check_gpu_reader(reader, &[recording.id(), writer], uid());
    }
}
