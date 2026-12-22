# Process Analyzer

Process Analyzer is a Rust CLI for observing processes on Linux and macOS. Reports must make clear what was measured, what was unavailable and which conclusions the evidence supports.

## Working in this repository

- Read the relevant code, tests and documentation before editing. Check the working tree and preserve unrelated changes.
- For milestone work, follow the approved revision of `DESIGN.md`. A draft, roadmap item or example does not authorize implementation. During design work, leave implementation files alone.
- Keep changes focused on the requested outcome. If a requirement conflicts with observed platform behavior, document the evidence and surface the decision. Never quietly change the contract or weaken a test to make the work pass.

## Engineering principles

- **YAGNI.** Build only what the current task needs. Defer speculative configuration, extension points and abstractions. A future Windows backend alone is insufficient reason to introduce a plugin system.
- **KISS.** Prefer the simplest design that satisfies the requirements. Start with straightforward control flow. Introduce concurrency or caching when a concrete constraint justifies the extra state and failure modes.
- **DRY.** Give each rule one authoritative implementation. Share calculations when their semantics match. Keep platform-specific logic separate when similar-looking metrics have different meanings.
- **Chesterton's fence.** Before removing a check, workaround, dependency or test, understand why it exists. Consult history when the reason is unclear. Verify that the original failure is still prevented or explain why it no longer applies.
- **No cargo cult.** Be able to explain what problem a pattern, dependency, optimization or lint suppression solves here. Check assumptions against documentation, tests or measurements. Existing usage elsewhere is insufficient justification.
- **Comments.** Write one only when it says what the code cannot, such as a reason or a platform quirk. If a name needs explaining, rename it.

## Rust and measurement correctness

- Prefer safe Rust. Keep unavoidable `unsafe` blocks small and document the invariants that make each one sound with a nearby `// SAFETY:` comment.
- Treat target exit, PID reuse and permission changes as expected conditions. Never merge measurements from different process instances or represent unavailable data as zero.
- Keep observation read-only by default. Never escalate privileges automatically. Keep process, container and host measurements distinct.
- Preserve automatic report saving, including partial results. Report write failures honestly. Use synthetic fixtures in tests and examples to avoid exposing private process data.

## Verification

- Add or update tests for changed behavior. For a bug fix, reproduce the failure first when practical.
- Follow the repository's CI checks. For a standard Rust workspace, use these defaults where applicable.

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```

- Review the final diff. Report what changed, which checks passed, and what remains unverified. For milestone work, map evidence to requirement IDs. Distinguish simulated checks from native Linux, macOS and Docker runs.

## Git commits

- Use the configured Git author. Never add co-authors, `Co-authored-by:` trailers, agent signatures or generated-by attribution anywhere in a commit message.
- Use Conventional Commits without a scope or domain. Write `type: description` with a lowercase type and a concise imperative description. For breaking changes, use a `BREAKING CHANGE:` footer.
- Keep each commit focused on one logical change. Review the staged diff before committing. Use the body to explain non-obvious decisions when useful.

| Use                                             | Avoid                                               |
| ----------------------------------------------- | --------------------------------------------------- |
| `feat: save a report when monitoring stops`     | `feat(report): save a report when monitoring stops` |
| `fix: stop sampling when a PID is reused`       | `fix(linux): stop sampling when a PID is reused`    |
| `test: cover partial access to process metrics` | `test: update tests`                                |
