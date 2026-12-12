# Toolip Security for VS Code

Scan JavaScript and TypeScript as you edit, including unsaved changes. Toolip runs locally with no telemetry or source uploads.

## Setup

In VS Code User Settings, configure absolute paths to a trusted Node.js executable and Toolip CLI outside the workspace. Open a trusted workspace to enable diagnostics.

The extension uses document-level AST rules with one debounced worker, an eight-second deadline and revision checks. Run the CLI for cross-file, dependency and policy analysis. Diagnostics never modify your code.

## Distribution

Install a verified VSIX from the approved editor distribution:

```sh
code --install-extension "$VERIFIED_VSIX"
code --list-extensions --show-versions
```

Upgrade by installing the next verified VSIX. Remove it with
`code --uninstall-extension wbizmo.toolip-security`. Configure the trusted
absolute CLI and Node paths again if the installation changes. The native
host tests passed during Batch 17; VSIX signing and public Marketplace
publication remain separate qualification steps. See the
[release validation guide](../../docs/RELEASE-VALIDATION.md).

## License

The v3.2.1 integration is subject to the included PolyForm Noncommercial license and historical MIT notices. See the repository's commercial licensing guide.
