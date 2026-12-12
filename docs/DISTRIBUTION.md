# Install Toolip

This guide targets v3.2.1. Until publication, install the current stable release:

```sh
npm install -g toolip@2.2.1
```

For project-local installation of the current release, use `npm install --save-dev --save-exact toolip@2.2.1`. See the [v2.2.1 documentation](https://github.com/wbizmo/toolip/tree/v2.2.1).

The version-pinned commands below apply once v3.2.1 is published.

## npm

Use Node.js 22.24.0+ or 24.24.0+. See [runtime requirements](RUNTIME-AND-DEPENDENCY-SECURITY.md).

```sh
npm install -g toolip@3.2.1
toolip --version
toolip self-test
```

For a project-local installation:

```sh
npm install --save-dev --save-exact toolip@3.2.1
npx --no-install toolip --help
```

To uninstall a global installation:

```sh
npm uninstall -g toolip
```

## Source build

Use a reviewed immutable release revision and the locked dependencies.

```sh
git clone https://github.com/wbizmo/toolip.git
cd toolip
git checkout v3.2.1
npm ci --ignore-scripts
npm audit signatures
npm run build
node dist/src/index.js self-test
```

## Upgrade and roll back

Repeat the exact-version npm install command with the approved version, then run
`toolip --version` and `toolip self-test`. For a project dependency, update the
exact version and review the lockfile. Remove it with `npm uninstall toolip`.

## Portable packages and other channels

Use the [GitHub releases page](https://github.com/wbizmo/toolip/releases) for published archives. Each channel is activated only after its own verification.

- [Portable archives and verified Unix/Windows installers](STANDALONE-BINARIES.md): install into a new versioned directory; remove the old directory after verification.
- [Homebrew](HOMEBREW.md): install, upgrade and uninstall the published formula.
- [OCI containers](OCI-DISTRIBUTION.md): build from authenticated bundles, run by digest and remove old images.
- [Toolip Security Policy](GITHUB-ACTION.md): the GitHub Action. Upgrade by reviewing a new immutable revision; remove the workflow step to disable.
- [Toolip Security](GITHUB-APP.md): the existing GitHub App and hosted runtime, with self-hosted operation also available. Update the verified engine/runtime; opt out or uninstall to stop scans. Public Marketplace onboarding is a separate qualification.
- [VS Code](../integrations/vscode/README.md) and [JetBrains](../integrations/jetbrains/README.md): install a verified extension/plugin archive, upgrade using a newer verified archive, or uninstall through the IDE.
- [MCP](MCP.md): configure the local stdio command using the verified CLI; upgrade the CLI and restart the client, or remove the client configuration.

See [release validation](RELEASE-VALIDATION.md) and [Marketplace publication](MARKETPLACE.md).

## Next steps

Read the [quick start](../README.md#quick-start), configure a [policy](POLICY-AS-CODE.md), or add Toolip to [CI](CI-QUICKSTART.md).
