# Portable and standalone distribution

Install the npm CLI with a supported Node.js runtime, or choose a portable archive from [GitHub Releases](https://github.com/wbizmo/toolip/releases/tag/v3.2.1). See [installation](DISTRIBUTION.md).

Portable bundles package the Node runtime and Toolip CLI together. Use the architecture-specific archive and verify its checksum and provenance against the release evidence. The Unix and Windows installer tools are in [integrations/distribution](../integrations/distribution).

Portable bundles retain the Node module layout, runtime guard and worker entrypoints. See [release validation](RELEASE-VALIDATION.md) for supported artifact and platform evidence.

All five installers passed [native qualification](https://github.com/wbizmo/homebrew-tap/actions/runs/49104781577), including self-test and offline scanning.

## Supported release archives

The release workflow builds `toolip-3.2.1-linux-x64.tar.gz`,
`toolip-3.2.1-linux-arm64.tar.gz`, `toolip-3.2.1-darwin-x64.tar.gz`,
`toolip-3.2.1-darwin-arm64.tar.gz` and `toolip-3.2.1-win32-x64.zip`.
Download the matching archive from the published release and authenticate its
attestation and digest before installation. Use the installer from the same
reviewed release revision.

### Linux and macOS

With Python 3 installed, create an operator-owned private parent directory.
Set ARCHIVE and SHA256 to the verified local archive and authenticated digest.

```sh
mkdir -p "$HOME/.local/toolip"
chmod 700 "$HOME/.local/toolip"
sh integrations/distribution/install.sh "$ARCHIVE" "$SHA256" 3.2.1 "$HOME/.local/toolip/3.2.1"
"$HOME/.local/toolip/3.2.1/toolip" self-test
```

### Windows

Use an existing private parent directory without reparse points. Set the
archive and digest variables to the authenticated local download.

```powershell
$parent = Join-Path $HOME 'Toolip'
New-Item -ItemType Directory -Force -Path $parent | Out-Null
$destination = Join-Path $parent '3.2.1'
& .\integrations\distribution\install.ps1 -Archive $archive -Sha256 $sha256 -Version '3.2.1' -Destination $destination
& (Join-Path $destination 'toolip.cmd') self-test
```

Install an upgrade into a new versioned directory; retain the previous
verified version until the new one passes self-test. Remove the unused
versioned directory to uninstall. Neither installer modifies PATH or launches
downloaded code automatically.
