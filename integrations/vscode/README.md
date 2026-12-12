# Toolip Security for VS Code

Scan JavaScript and TypeScript as you edit, including unsaved changes. Toolip runs locally with no telemetry or source uploads.

## Setup

In VS Code User Settings, configure absolute paths to a trusted Node.js executable and Toolip CLI outside the workspace. Open a trusted workspace to enable diagnostics.

The extension uses document-level AST rules with one debounced worker, an eight-second deadline and revision checks. Run the CLI for cross-file, dependency and policy analysis. Diagnostics never modify your code.

## Distribution

VSIX signing and installed-host verification are tracked in the [release validation guide](../../docs/RELEASE-VALIDATION.md).

## License

The v3.2.1 integration is subject to the included PolyForm Noncommercial license and historical MIT notices. See the repository's commercial licensing guide.
