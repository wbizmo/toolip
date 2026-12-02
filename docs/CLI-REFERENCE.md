# Candidate integration CLI reference

Use `toolip --help` and the command's own --help for the complete current
interface. Existing npm release version remains 2.2.1 until release approval.

- `toolip scan --offline --fail-on-incomplete -o report.json`: zero-config
  local scan with structured evidence and incomplete-status failure.
- `toolip config init`: explicitly initialize optional local configuration.
- `toolip hook install` / `toolip hook uninstall`: native staged hook lifecycle.
- `toolip policy check --help`: protected organization policy, native GitLab
  reports and signed policy evidence options.
- `toolip report badge --help`: offline, independently verified policy badge.
- `toolip notify send --help`: explicit developer-owned notification delivery.
- `toolip editor-diagnostics`: bounded, local, versioned JSON-RPC request on
  stdin for unsaved JS/TS document AST diagnostics. Not a whole-project scan.

See CI-QUICKSTART.md, BADGES.md, NOTIFICATIONS.md, HOOK-INTEGRATIONS.md,
ECOSYSTEMS.md and integrations/vscode/README.md. Candidate integration
features require reviewed acceptance before public release.
