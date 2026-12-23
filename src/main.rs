#[cfg(not(target_os = "linux"))]
compile_error!(
    "process-analyzer only supports Linux. It reads /proc and uses Linux process handles."
);

mod docker;
mod gpu;
mod linux;
mod profile;
mod record;
mod report;
mod split;
mod store;
mod timeline;
mod trace;
mod tree;

use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand, value_parser};
use jiff::tz::TimeZone;

use record::{FAILED, NOT_OBSERVED, OK, Options, USAGE, Which};
use report::{Report, compare, print_error, print_lines, print_out, say};
use split::Role;

const USAGE_LINES: &str = "pa PID [--duration TIME] [--interval TIME] [--label TEXT]
              [--output FILE] [--quiet] [--profile] [--trace]
       pa docker NAME [the same options]
       pa report list
       pa report last|ID|PATH [--json|--html]
       pa compare BEFORE [AFTER]
       pa --help | --version";

const AFTER_HELP: &str = "\
TIME is a number and a unit, such as 500ms, 10s, 5m or 2h.
Reports are saved in ~/.local/share/process-analyzer/reports/
They are private. Summaries are not sanitized, so read one before you share it.";

#[derive(Parser)]
#[command(
    name = "process-analyzer",
    version,
    about = "Records a running process or Docker container and saves a report.",
    help_template = "{about}\n\n{usage-heading} {usage}\n\nOptions:\n{options}{after-help}",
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

    #[command(flatten)]
    recording: Recording,

    /// Print this help
    #[arg(long, action = ArgAction::Help, global = true)]
    help: Option<bool>,

    /// Print the version
    #[arg(long, action = ArgAction::Version)]
    version: Option<bool>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Args)]
struct Recording {
    /// Stop after this time
    #[arg(long, value_name = "TIME", value_parser = parse_time)]
    duration: Option<u64>,

    /// Time between samples, from 100ms to 60s
    #[arg(long, value_name = "TIME", default_value = "1s", value_parser = parse_interval)]
    interval: u64,

    /// A name for this recording
    #[arg(long, value_name = "TEXT")]
    label: Option<OsString>,

    /// Save the report here instead
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Hide the live panel
    #[arg(long)]
    quiet: bool,

    /// Also find the functions that use the CPU, with sudo
    #[arg(long)]
    profile: bool,

    /// Also time the system calls, with sudo. Slows it down
    #[arg(long)]
    trace: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Record a Docker container
    #[command(
        override_usage = "pa docker NAME [--duration TIME] [--interval TIME] [--label TEXT]
                      [--output FILE] [--quiet] [--profile] [--trace]"
    )]
    Docker {
        /// Its name, its ID, or the beginning of the ID
        #[arg(value_name = "NAME")]
        name: Option<OsString>,

        #[command(flatten)]
        recording: Recording,
    },
    /// List or show saved reports
    #[command(override_usage = "pa report list
       pa report last [--json|--html]
       pa report ID|PATH [--json|--html]")]
    Report {
        /// `list`, `last`, the beginning of an ID, or a path. Anything with a
        /// `/` or ending in `.json` is a path
        #[arg(value_name = "list|last|ID|PATH")]
        which: OsString,

        /// Print the saved data instead of the summary
        #[arg(long, conflicts_with = "html")]
        json: bool,

        /// Print a page for a browser instead, to save as a file
        #[arg(long)]
        html: bool,
    },
    /// Show what changed between two reports
    #[command(override_usage = "pa compare BEFORE [AFTER]")]
    Compare {
        /// Anything that `pa report` can show
        #[arg(value_name = "BEFORE")]
        before: OsString,

        /// The same
        #[arg(value_name = "AFTER", default_value = "last")]
        after: OsString,
    },
}

enum Form {
    Summary,
    Json,
    Page,
}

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

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Cli, clap::Error> {
    let cli = Cli::try_parse_from(args)?;
    let invalid = |kind, message: &str| Err(Cli::command().error(kind, message));
    let recording = match &cli.command {
        Some(Command::Docker { recording, .. }) => recording,
        _ => &cli.recording,
    };
    let interval = recording.interval;
    if recording
        .duration
        .is_some_and(|duration| duration < interval)
    {
        let message = "--duration must be at least one interval";
        return invalid(ErrorKind::ValueValidation, message);
    }
    match &cli.command {
        Some(Command::Report { which, json, html }) if which == "list" && (*json || *html) => {
            let option = if *json { "--json" } else { "--html" };
            let message = format!("{option} cannot be used with 'report list'");
            invalid(ErrorKind::ArgumentConflict, &message)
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

    let role = match split::role(args.first().map(OsString::as_os_str)) {
        Ok(role) => role,
        Err((status, line)) => {
            say(&line);
            return ExitCode::from(status);
        }
    };
    let account = match &role {
        Role::Copy(user) => user.account(),
        _ => None,
    };
    let text = |given: OsString| linux::text(given.as_bytes());
    if let (Some(Command::Report { .. } | Command::Compare { .. }), Role::Root(user)) =
        (&cli.command, &role)
    {
        let error = user.take_over();
        say(&format!("cannot continue as the user of sudo: {error}"));
        return ExitCode::from(FAILED);
    }
    let (which, recording) = match (cli.command, cli.pid) {
        (Some(Command::Report { which, .. }), _) if which == "list" => {
            return ExitCode::from(list_reports(account));
        }
        (Some(Command::Report { which, json, html }), _) => {
            let form = match (json, html) {
                (true, _) => Form::Json,
                (_, true) => Form::Page,
                _ => Form::Summary,
            };
            return ExitCode::from(show_report(account, &which, &form));
        }
        (Some(Command::Compare { before, after }), _) => {
            return ExitCode::from(compare_reports(account, &before, &after));
        }
        (Some(Command::Docker { name, recording }), _) => {
            let Some(name) = name else {
                say("which container? docker ps lists them.");
                return ExitCode::from(USAGE);
            };
            (Which::Container(text(name)), recording)
        }
        (None, Some(pid)) => (Which::Process(pid), cli.recording),
        (None, None) => return ExitCode::from(USAGE),
    };
    if let Err((status, line)) = check(&recording, &role) {
        say(line);
        return ExitCode::from(status);
    }
    let options = Options {
        which,
        duration_ms: recording.duration,
        interval_ms: recording.interval,
        label: recording.label.map(text),
        output: recording.output,
        quiet: recording.quiet,
        profile: recording.profile,
        trace: recording.trace,
        account,
    };
    ExitCode::from(match role {
        Role::Ordinary => record::run(options, None),
        Role::Root(user) => record::run(options, Some(user)),
        Role::Copy(_) => split::write(options),
        Role::GpuReader => gpu::serve(),
    })
}

/// Whether the tools of the full suite can be used.
fn check(recording: &Recording, role: &Role) -> Result<(), (u8, &'static str)> {
    let Recording { profile, trace, .. } = *recording;
    match role {
        Role::Ordinary if profile => Err((NOT_OBSERVED, "--profile requires root. Use sudo.")),
        Role::Ordinary if trace => Err((NOT_OBSERVED, "--trace requires root. Use sudo.")),
        Role::Root(_) if profile && !profile::is_possible() => Err((
            FAILED,
            "--profile needs perf, which is not installed for this kernel.",
        )),
        Role::Root(_) if trace && !trace::is_possible() => Err((
            FAILED,
            "--trace needs kernel tracing, which is not available here.",
        )),
        _ => Ok(()),
    }
}

fn open_report(account: Option<u32>, which: &OsStr) -> Result<(Report, String), String> {
    store::find(account, which).and_then(|path| store::open(&path))
}

fn show_report(account: Option<u32>, which: &OsStr, form: &Form) -> u8 {
    if matches!(form, Form::Page) && std::io::stdout().is_terminal() {
        say("add > report.html to save the page.");
        return USAGE;
    }
    let shown = open_report(account, which).and_then(|(report, text)| {
        let running = store::is_live(&report);
        match form {
            Form::Summary => {
                report::print_summary(&report, running, true);
                Ok(())
            }
            Form::Json => report::export(&report::escape_json(&text)),
            Form::Page => report::export(&report.page(running)),
        }
    });
    finish(shown)
}

fn finish(result: Result<(), String>) -> u8 {
    match result {
        Ok(()) => OK,
        Err(error) => {
            say(&error);
            FAILED
        }
    }
}

fn compare_reports(account: Option<u32>, before: &OsStr, after: &OsStr) -> u8 {
    let open = |which| open_report(account, which).map(|(report, _)| report);
    let opened = open(before).and_then(|before| Ok((before, open(after)?)));
    let writer = |report: &Report| {
        let writer = &report.analyzer;
        (writer.boot_id.clone(), writer.pid, writer.start_ticks)
    };
    match opened {
        // An ID can be there twice, but every recording has its own process.
        Ok((before, after)) if writer(&before) == writer(&after) => {
            say("both are the same report.");
            USAGE
        }
        Ok((before, after)) => {
            print_lines(&compare(&before, &after, &TimeZone::system()));
            OK
        }
        Err(error) => finish(Err(error)),
    }
}

fn list_reports(account: Option<u32>) -> u8 {
    let (entries, problems) = match store::history(account, "") {
        Ok(found) => found,
        Err(error) => {
            say(&error);
            return FAILED;
        }
    };
    for problem in problems {
        say(&problem);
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
            match &report.container {
                Some(container) => container.is.name.clone(),
                None => format!("{} ({})", report.target_name(), report.target.pid),
            },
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
        parse(std::iter::once("pa".into()).chain(args)).map_err(|error| error.kind())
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
        assert_eq!(parsed("1").unwrap().recording.interval, 1000);
        assert_eq!(
            parsed("1 --interval 100ms").unwrap().recording.interval,
            100
        );
        assert_eq!(
            parsed("1 --interval 60s").unwrap().recording.interval,
            60_000
        );
        assert_eq!(
            parsed("1 --duration 1s").unwrap().recording.duration,
            Some(1000)
        );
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
            "report list --html",
            "report last --json --html",
            "compare",
            "compare 1 2 3",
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
