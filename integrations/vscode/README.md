# Toolip Security (candidate)

Local JS/TS document diagnostics, including unsaved editor buffers. Configure trusted absolute Node and Toolip CLI paths in User Settings; the extension rejects workspace-local executables and never reads workspace settings for execution. It is disabled in untrusted workspaces. No telemetry, downloads, external API, or source-code execution. Diagnostics use document-only AST rules; cross-file policy and dependency coverage are explicitly not evaluated. One debounced worker, eight-second deadline, bounded input/output and revision checks. No automatic code edits. VS Code host acceptance and signed VSIX distribution remain required before release.

## License

The v3.2.1 integration is subject to the included PolyForm Noncommercial license and historical MIT notices. See the repository's commercial licensing guide.
