# Changelog

All notable changes to WP-Mantis are documented here. This project follows the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format. Versions use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- WordPress audit workflow profile with a dedicated entrypoint inventory and
  Patchstack reportability triage stage.
- Per-finding evidence ledger shared by reproduction, Patchstack triage, and
  reporting. Static review status and runtime evidence state are recorded
  separately.
- Remote sandbox tool traces with before/after state summaries, per-finding
  reset reporting, and nonce-protected dynamic sentinels.
- Run exports for a Markdown review packet, transcript timeline, and environment
  cleanup report.
- Chinese WP-Mantis usage guide, development report, and first-run issue notes.

### Changed

- DeepSeek Flash no longer receives unsupported reasoning-effort settings;
  empty-response retries now prompt the model after the first empty turn.
- Dynamic stages are skipped only for a static-only sandbox, so remote runs can
  execute the history stage and dynamic reproducer.
- Transcript events carry sequence numbers and UTC timestamps, with stage-level
  input, output, tool-call, error, and recovery summaries.

### Fixed

- Findings without reached-sink evidence remain statically confirmed and cannot
  be promoted to dynamically confirmed.
- A previous sentinel cannot satisfy a later reproduction attempt.
- Duplicate ADK node output events no longer abort the stage after its first
  output has been recorded.

### Limitations

- Full WordPress container and database rollback requires a project-specific
  `reset_cmd` or `reset_argv` in the local workflow overlay. Without it, the
  cleanup report identifies the reset as partial.
- Database state diffs require a project-specific `state_probe_cmd` that emits
  JSON.
