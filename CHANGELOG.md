# Changelog

All notable changes to this project are documented here. This project follows [Semantic Versioning](https://semver.org/).

## [1.0.3] - 2026-12-27

### Fixed

- A tool that reads stdin, such as `cat` or `rg` without a path, gets end of file at once. It used to wait for the 15-second timeout.
- Values of options documented as `--flag=VALUE` or `--color[=WHEN]` are attached to the flag. As a separate argument, GNU tools took them for a file or pattern.
- Choices of a repeatable option apply to its items. Before, no array could satisfy the schema.
- Secrets under quoted JSON keys, such as `"password": "..."`, are masked in the output.

## [1.0.2] - 2026-12-07

### Fixed

- The help parser reads `--eval=...` flags, lowercase types as Cobra prints them (`--as string`), the subcommand lists of `git` and `gh`, and Python's unindented flags. `-b` and `-B` are separate options.
- A tool's own `--dry-run` and `--positional-args` flags become `flag_dry_run` and `flag_positional_args`, so they no longer collide with the properties mcp-forge adds.
- The firewall checks paths in `KEY=path` arguments, `~user` paths and a lone backslash against the workspace, and blocks relative `.ssh` paths.
- Trimmed output stays within small token budgets when it has error lines.
- Secrets in options such as `--api-key=...`, and bearer tokens that end in `=`, are masked completely.
- A command's stdout and stderr are both returned. Before, stderr was dropped when there was output on stdout.

## [1.0.1] - 2026-11-25

### Fixed

- `--workspace` and `--max-tokens` take effect. 1.0.0 listed them in its help but ignored them. Unknown options and invalid values are errors now.
- The help parser reads options that only have a short flag (`-C <path>`), repeatable options (`<GLOB>...`), optional values (`[=<path>]`) and `--[no-]flag`.
- The firewall recognizes Windows paths and binaries such as `rm.exe`, uppercase flags such as `--FORCE`, and paths in `--flag=value`. File names that only look sensitive, such as `app.environment.ts`, are allowed.
- With a workspace set, commands run inside it.
- Trimmed output stays within the token budget when it has many error lines, a single very long line is trimmed too, and private keys are masked.
- Malformed JSON-RPC requests get an error response.

## [1.0.0] - 2026-11-09

### Added

- `serve`: an MCP server over stdio that turns the `--help` text of local command-line tools into typed tools and runs them without a shell.
- `compile` prints the generated JSON Schema, and `audit` shows how the firewall judges a command.
- A firewall for destructive commands and flags, shell metacharacters, sensitive files and paths outside the workspace.
- Output trimmed to a token budget, keeping error lines and masking common secrets.
