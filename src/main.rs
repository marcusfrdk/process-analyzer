//! Commands, messages and exit status.

#[cfg(not(target_os = "linux"))]
compile_error!(
    "process-analyzer only supports Linux. It reads /proc and uses Linux process handles."
);

mod linux;
mod record;
mod report;
mod store;
mod timeline;

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{ArgAction, CommandFactory, Parser, Subcommand, value_parser};
use jiff::tz::TimeZone;

use record::{FAILED, OK, Options, USAGE};
use report::{View, print_error, print_lines, print_out};

const USAGE_LINES: &str = "process-analyzer PID [--duration TIME] [--interval TIME] [--label TEXT]
                            [--output FILE] [--quiet]
       process-analyzer report list
       process-analyzer report last [--json]
       process-analyzer report ID|PATH [--json]
       process-analyzer --help | --version";

const AFTER_HELP: &str = "\
TIME is a whole number followed by ms, s, m or h, such as 500ms or 10m.

Without --duration, the recording continues until Ctrl+C or until the process
exits. A report is always saved. A second Ctrl+C stops at once, without saving
anything more.

Where reports are saved:
  ~/.local/share/process-analyzer/reports/
  This folder is fixed. XDG_DATA_HOME is deliberately ignored, so that all your
  reports stay in one place. Use --output to save one somewhere else.
  Nothing is deleted automatically.

Privacy:
  Reports are private: they stay on this computer, readable only by you.
  Your --label is stored in the report.
  Summaries are not sanitized. They contain names, paths and your label, so
  read one before you share it.

Exit status:
  0  the report was saved
  1  something failed, or the recording was stopped before it began
  2  invalid usage
  3  the process could not be observed";

#[derive(Parser)]
#[command(
    name = "process-analyzer",
    version,
    about = "Records one running process and always leaves a saved report behind.",
    override_usage = USAGE_LINES,
    after_help = AFTER_HELP,
    disable_help_flag = true,
    disable_help_subcommand = true,
    disable_version_flag = true,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    /// The process to record
    #[arg(value_name = "PID", required = true, value_parser = value_parser!(u32).range(1..=i64::from(i32::MAX)))]
    pid: Option<u32>,

    /// Stop after this time, which must be at least one interval
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    duration: Option<u64>,

    /// Time between samples, from 100ms to 60s
    #[arg(long, value_name = "TIME", default_value = "1s", value_parser = parse_interval)]
    interval: u64,

    /// A name for this recording, stored in the report
    #[arg(long, value_name = "TEXT")]
    label: Option<OsString>,

    /// Save the report here instead. The file must not exist yet
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Hide the status line and the startup messages
    #[arg(long)]
    quiet: bool,

    /// Print this help
    #[arg(long, action = ArgAction::Help, global = true)]
    help: Option<bool>,

    /// Print the version
    #[arg(long, action = ArgAction::Version)]
    version: Option<bool>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List or show saved reports
    #[command(override_usage = "process-analyzer report list
       process-analyzer report last [--json]
       process-analyzer report ID|PATH [--json]")]
    Report {
        /// `list`, `last`, the beginning of an ID, or a path. Anything with a
        /// `/` or ending in `.json` is a path
        #[arg(value_name = "list|last|ID|PATH")]
        which: OsString,

        /// Print the saved data instead of the summary
        #[arg(long)]
        json: bool,
    },
}

/// Parses a whole number with a unit into milliseconds.
fn parse_time(text: &str) -> Result<u64, String> {
    let digits = text.trim_end_matches(|c: char| !c.is_ascii_digit());
    let factor = match &text[digits.len()..] {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => 0,
    };
    let is_number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    if factor == 0 || !is_number {
        return Err("use a whole number followed by ms, s, m or h, such as 500ms or 10m".into());
    }
    let ms = digits.parse::<u64>().ok();
    ms.and_then(|ms| ms.checked_mul(factor))
        .ok_or_else(|| "this time is too long".into())
}

fn parse_interval(text: &str) -> Result<u64, String> {
    match parse_time(text)? {
        ms @ 100..=60_000 => Ok(ms),
        _ => Err("the interval must be from 100ms to 60s".into()),
    }
}

/// Parses the command line, including the rules that involve two options.
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Cli, clap::Error> {
    let cli = Cli::try_parse_from(args)?;
    let invalid = |kind, message: &str| Err(Cli::command().error(kind, message));
    if cli.duration.is_some_and(|duration| duration < cli.interval) {
        let message = "--duration must be at least one interval";
        return invalid(ErrorKind::ValueValidation, message);
    }
    match &cli.command {
        Some(Command::Report { which, json: true }) if which == "list" => {
            let message = "--json cannot be used with 'report list'";
            invalid(ErrorKind::ArgumentConflict, message)
        }
        _ => Ok(cli),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let cli = match parse(args.clone()) {
        Ok(cli) => cli,
        Err(error) if !error.use_stderr() => {
            print_out(&error.render().to_string());
            return ExitCode::from(OK);
        }
        Err(_) => {
            // The message repeats what was typed. Parsing a harmless copy of
            // the arguments gives the same message without hostile text.
            let safe = args
                .iter()
                .map(|arg| report::escape(&linux::text(arg.as_bytes())).into());
            let message = match parse(safe) {
                Err(error) => error.render().to_string(),
                Ok(_) => "error: an argument contains characters that cannot be used".into(),
            };
            message.trim_end().lines().for_each(print_error);
            return ExitCode::from(USAGE);
        }
    };

    if rustix::process::geteuid().is_root() || rustix::process::getuid().is_root() {
        print_error("error: recording as root, for example with sudo, is not available yet.");
        print_error("Run process-analyzer as an ordinary user.");
        return ExitCode::from(USAGE);
    }

    ExitCode::from(match (cli.command, cli.pid) {
        (Some(Command::Report { which, .. }), _) if which == "list" => list_reports(),
        (Some(Command::Report { which, json }), _) => show_report(&which, json),
        (None, Some(pid)) => record::run(Options {
            pid,
            duration_ms: cli.duration,
            interval_ms: cli.interval,
            label: cli.label.map(|label| linux::text(label.as_bytes())),
            output: cli.output,
            quiet: cli.quiet,
        }),
        (None, None) => USAGE,
    })
}

impl View {
    pub fn here(running: bool, saved: bool) -> View {
        let home = store::home().ok();
        View {
            tz: TimeZone::system(),
            home: home.map(|home| linux::text(home.as_os_str().as_bytes())),
            running,
            saved,
        }
    }
}

fn show_report(which: &OsStr, json: bool) -> u8 {
    let opened = store::find(which).and_then(|path| store::open(&path));
    match opened {
        Ok((_, text)) if json => print_out(&report::escape_json(&text)),
        Ok((report, _)) => {
            let running = store::is_live(&report);
            print_lines(&report.summary(&View::here(running, true)));
        }
        Err(error) => {
            print_error(&format!("error: {error}"));
            return FAILED;
        }
    }
    OK
}

fn list_reports() -> u8 {
    let (entries, problems) = match store::history("") {
        Ok(found) => found,
        Err(error) => {
            print_error(&format!("error: {error}"));
            return FAILED;
        }
    };
    for problem in problems {
        print_error(&format!("warning: {problem}"));
    }
    if entries.is_empty() {
        print_lines(&["There are no saved reports yet.".into()]);
        return OK;
    }
    let tz = TimeZone::system();
    let mut rows = vec![["ID", "STARTED", "TARGET", "LABEL", "LENGTH", "STATE"].map(String::from)];
    for entry in &entries {
        let report = &entry.report;
        let row = [
            entry.id.clone(),
            report.started(&tz),
            format!("{} ({})", report.target_name(), report.target.pid),
            report.settings.label.clone().unwrap_or_else(|| "-".into()),
            report::length(report.duration_ms),
            report.state_text(store::is_live(report)).into(),
        ];
        // Escaped first, so that the columns still line up.
        rows.push(row.map(|cell| report::escape(&cell)));
    }
    let widths: [usize; 6] = std::array::from_fn(|column| {
        let cells = rows.iter().map(|row| row[column].chars().count());
        cells.max().unwrap_or(0)
    });
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            let cells = row.iter().zip(widths);
            let line: String = cells
                .map(|(cell, width)| format!("{cell:<width$}  "))
                .collect();
            line.trim_end().to_string()
        })
        .collect();
    print_lines(&lines);
    OK
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Cli, ErrorKind> {
        let args = line.split(' ').map(OsString::from);
        parse(std::iter::once("process-analyzer".into()).chain(args)).map_err(|error| error.kind())
    }

    #[test]
    fn times_need_a_whole_number_and_a_unit() {
        assert_eq!(parse_time("500ms"), Ok(500));
        assert_eq!(parse_time("10s"), Ok(10_000));
        assert_eq!(parse_time("2m"), Ok(120_000));
        assert_eq!(parse_time("3h"), Ok(10_800_000));
        for text in [
            "", "5", "s", "1.5s", "-1s", "+1s", "1 s", "1S", "1d", "1s1s", "٣s",
        ] {
            assert!(parse_time(text).is_err(), "{text}");
        }
        assert!(parse_time("99999999999999999999s").is_err());
        assert!(parse_time("9999999999999999999h").is_err());
    }

    #[test]
    fn limits_apply_before_anything_starts() {
        assert_eq!(parsed("1").unwrap().interval, 1000);
        assert_eq!(parsed("1 --interval 100ms").unwrap().interval, 100);
        assert_eq!(parsed("1 --interval 60s").unwrap().interval, 60_000);
        assert_eq!(parsed("1 --duration 1s").unwrap().duration, Some(1000));
        for line in [
            "1 --interval 99ms",
            "1 --interval 61s",
            "1 --interval 0s",
            "1 --duration 999ms",
            "1 --duration 0s",
            "1 --interval 10s --duration 5s",
            "0",
            "-1",
            "4294967295",
            "x",
            "1 2",
            "1 --colour",
            "1 -q",
            "",
            "report",
            "report list --json",
            "report last list",
            "1 report last",
            "help",
        ] {
            assert!(parsed(line).is_err(), "{line}");
        }
    }

    #[test]
    fn help_and_version_are_not_errors() {
        assert_eq!(parsed("--help").err(), Some(ErrorKind::DisplayHelp));
        assert_eq!(parsed("report --help").err(), Some(ErrorKind::DisplayHelp));
        assert_eq!(parsed("--version").err(), Some(ErrorKind::DisplayVersion));
    }
}
