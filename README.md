# Process Analyzer

Records the CPU, memory, threads, file descriptors, disk I/O and NVIDIA GPU use of a running Linux process with its child processes, or of a Docker container, and saves a report.

## Requirements

- 64-bit Linux, kernel 5.3 or newer
- Rust (stable)
- `perf`, only for `--profile`

## Installation

```sh
git clone https://github.com/marcusfrdk/process-analyzer.git
cd process-analyzer
cargo build --release --locked
sudo install target/release/pa /usr/local/bin/
```

## Uninstallation

```sh
sudo rm /usr/local/bin/pa
```

This keeps your saved reports.

## Usage

```sh
pa PID                  # record until Ctrl+C
pa PID --duration 10m   # record for ten minutes
sudo pa PID             # record a process that requires root
sudo pa docker NAME     # record a Docker container
sudo pa PID --profile   # also find the functions that use the CPU
sudo pa PID --trace     # also time the system calls
pa report last          # show the latest report
pa report list          # list all reports
pa compare ID           # compare a report with the latest one
pa report last --html > report.html   # save a page to share
```

Reports are saved in `~/.local/share/process-analyzer/reports/`. See `pa --help` for all options.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

This project is licensed under the MIT license. Read the [LICENSE file](./LICENSE) for more information.
