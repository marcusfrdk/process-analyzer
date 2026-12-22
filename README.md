# Process Analyzer

Records the CPU, memory, threads, file descriptors and disk I/O of a running Linux process, and saves a report.

## Requirements

- 64-bit Linux, kernel 5.3 or newer
- Rust (stable)

## Installation

```sh
git clone https://github.com/marcusfrdk/process-analyzer.git
cd process-analyzer
cargo install --locked --path .
```

## Uninstallation

```sh
cargo uninstall process-analyzer
```

This keeps your saved reports.

## Usage

```sh
process-analyzer PID                  # record until Ctrl+C
process-analyzer PID --duration 10m   # record for ten minutes
process-analyzer report last          # show the latest report
process-analyzer report list          # list all reports
```

Reports are saved in `~/.local/share/process-analyzer/reports/`. See `process-analyzer --help` for all options.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

This project is licensed under the MIT license. Read the [LICENSE file](./LICENSE) for more information.
