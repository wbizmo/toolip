# CLI reference

Run `toolip --help` to list commands, or `toolip <command> --help` for options. Most project commands accept `--path` to select a project.

## Scanning and intelligence

| Command                                      | What it does                                    |
| -------------------------------------------- | ----------------------------------------------- |
| `toolip scan --offline --fail-on-incomplete` | Scan a project and check completion             |
| `toolip scan -o report.json`                 | Export a JSON report                            |
| `toolip doctor`                              | Audit source and security hygiene               |
| `toolip score --offline`                     | Calculate a security scorecard                  |
| `toolip ast-scan --json`                     | Analyze JavaScript and TypeScript ASTs          |
| `toolip vulnerabilities --offline`           | Match packages against offline advisories       |
| `toolip package-health --help`               | Inspect package health                          |
| `toolip dependency-confusion --help`         | Inspect dependency confusion risks              |
| `toolip install-scripts --help`              | Inspect install-script risks                    |
| `toolip reachability`                        | Inspect source imports and package reachability |
| `toolip licenses --help`                     | Inspect dependency licenses                     |
| `toolip tree --help`                         | Inspect dependency relationships                |
| `toolip docker-scan --help`                  | Inspect container configuration                 |
| `toolip monorepo --help`                     | Inspect workspace projects                      |

## Git and policy

| Command                                         | What it does                             |
| ----------------------------------------------- | ---------------------------------------- |
| `toolip git-audit`                              | Audit Git ignore and tracked-file safety |
| `toolip git-history --max-commits 1000`         | Scan recent Git history for secrets      |
| `toolip pre-commit --path .`                    | Check staged changes                     |
| `toolip hook install` / `toolip hook uninstall` | Manage the native Git hook               |
| `toolip diff main HEAD`                         | Summarize security-relevant changes      |
| `toolip pr-scan origin/main HEAD --json`        | Compare exact revisions                  |
| `toolip policy check --offline`                 | Evaluate a project policy                |
| `toolip policy explain --offline`               | Explain the policy decision              |
| `toolip upgrade-pr --help`                      | Prepare an isolated dependency upgrade   |

## Reports and evidence

| Command                                       | What it does                     |
| --------------------------------------------- | -------------------------------- |
| `toolip sbom --format cyclonedx -o sbom.json` | Export an SBOM                   |
| `toolip sbom --format spdx`                   | Export SPDX                      |
| `toolip sbom verify --help`                   | Verify signed SBOM evidence      |
| `toolip report verify --help`                 | Verify signed report evidence    |
| `toolip report badge --help`                  | Generate a verified policy badge |
| `toolip intelligence --help`                  | Manage advisory intelligence     |
| `toolip advisory-enrich --help`               | Enrich advisory records          |
| `toolip vex --help`                           | Work with VEX assessments        |
| `toolip publish`                              | Generate a static HTML report    |

## Local tools and integrations

| Command                                                                | What it does                              |
| ---------------------------------------------------------------------- | ----------------------------------------- |
| `toolip config init` / `toolip config validate` / `toolip config show` | Manage configuration                      |
| `toolip vault --help`                                                  | Manage encrypted local secrets            |
| `toolip external-vault capabilities`                                   | Discover external vault operations        |
| `toolip watch --help`                                                  | Watch project changes                     |
| `toolip mcp --help`                                                    | Configure local read-only MCP             |
| `toolip github-app --help`                                             | Configure a self-hosted GitHub App runner |
| `toolip notify send --help`                                            | Validate or deliver notifications         |
| `toolip editor-diagnostics --help`                                     | Analyze an unsaved source buffer          |
| `toolip self-test`                                                     | Verify the installation and runtime       |
| `toolip privacy explain`                                               | Inspect data egress boundaries            |

See [analysis status](ANALYSIS-STATUS.md) for exit codes, [offline advisory snapshots](ADVISORY-SNAPSHOTS.md) for provider coverage, and the [documentation index](README.md) for detailed guides.
