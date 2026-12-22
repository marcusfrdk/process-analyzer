//! How a target ended. This needs a kernel that tells processes other than the
//! parent, so it is off by default. Run it with:
//!
//!     cargo test --test kernel -- --ignored

mod common;

use common::*;
use rustix::process::Signal;
use serde_json::json;

#[test]
#[ignore = "needs a kernel that supplies the exit cause"]
fn exit_codes_and_signals_are_reported() {
    // The analyzer is not the parent of any of these.
    for (name, ending, exit, text) in [
        (
            "code",
            "exit 3",
            json!({"code": 3}),
            "target exited with code 3",
        ),
        (
            "zero",
            "exit 0",
            json!({"code": 0}),
            "target exited with code 0",
        ),
        (
            "segv",
            "kill -SEGV $$",
            json!({"signal": 11}),
            "target was killed by signal 11 (SIGSEGV)",
        ),
        (
            "kill",
            "kill -KILL $$",
            json!({"signal": 9}),
            "target was killed by signal 9 (SIGKILL)",
        ),
    ] {
        let home = Home::new(&format!("exit-{name}"));
        let mut target = Target::shell(&format!("echo ready; read x; {ending}"));
        let recording = home.start(target.id(), &["--interval", "100ms"]);
        target.go_on();
        target.collect();
        let ended = recording.end().expect(0);
        let report = home.report();
        assert_eq!(
            report["stop"],
            json!({"reason": "target_exited", "exit": exit})
        );
        let expected = format!("Ended         {text}, reported by the kernel\n");
        assert!(ended.out.contains(&expected), "{}", ended.out);
    }
}

#[test]
#[ignore = "needs a kernel that supplies the exit cause"]
fn waiting_for_the_cause_does_not_lengthen_the_recording() {
    let record = |name: &str, collect: bool| {
        let home = Home::new(name);
        let mut target = Target::idle();
        let recording = home.start(target.id(), &[]);
        std::thread::sleep(std::time::Duration::from_millis(1500));
        target.0.kill().unwrap();
        if collect {
            target.collect();
        }
        recording.end().expect(0);
        let report = home.report();
        let time =
            |field: &str| -> jiff::Timestamp { report[field].as_str().unwrap().parse().unwrap() };
        let waited = time("saved_utc").as_millisecond() - time("ended_utc").as_millisecond();
        let length = report["duration_ms"].as_u64().unwrap();
        (
            report["stop"]["exit"].clone(),
            report["samples"].clone(),
            length,
            waited,
        )
    };
    let (exit, samples, length, waited) = record("collected", true);
    assert_eq!(exit, json!({"signal": Signal::KILL.as_raw()}));
    assert!(waited < 500, "{waited}");

    let (exit, same_samples, same_length, waited) = record("never-collected", false);
    assert_eq!(exit, json!({"missing": "timeout"}));
    assert!((2000..2500).contains(&waited), "{waited}");
    assert_eq!(same_samples, samples);
    assert!(
        length.abs_diff(same_length) < 200,
        "{length} and {same_length}"
    );
}
