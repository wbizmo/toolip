# Install Toolip

## npm

Use a supported patched Node.js 22 or 24 release. See [runtime requirements](RUNTIME-AND-DEPENDENCY-SECURITY.md).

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

## Portable packages and other channels

The [GitHub releases page](https://github.com/wbizmo/toolip/releases) lists published archives. Use the [release verification process](../RELEASING.md) to verify the exact artifact before installation. The repository includes portable runtime bundle, Homebrew, OCI and Windows installer tooling; see [Homebrew](HOMEBREW.md), [standalone distribution](STANDALONE-BINARIES.md) and [release validation](RELEASE-VALIDATION.md) for distribution-specific requirements.

## Next steps

Read the [quick start](../README.md#quick-start), configure a [policy](POLICY-AS-CODE.md), or add Toolip to [CI](CI-QUICKSTART.md).
