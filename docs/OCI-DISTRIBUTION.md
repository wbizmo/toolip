# OCI distribution

Toolip v3.2.1 is published to GitHub Container Registry for Linux AMD64 and ARM64. The image packages the verified standalone runtime bundles, runs as UID/GID 65532 and includes Git and trusted CA certificates.

## Pull the release

```sh
docker pull ghcr.io/wbizmo/toolip:3.2.1
```

For reproducible use, pin the exact qualified manifest index:

```sh
IMAGE=ghcr.io/wbizmo/toolip@sha256:700afe63c32953b33355650129207d5186068131b09a326fcd69843a7263446c
docker pull "$IMAGE"
docker run --rm --network none --read-only --cap-drop ALL --security-opt=no-new-privileges "$IMAGE" --version
```

The [GHCR package listing](https://github.com/wbizmo/homebrew-tap/pkgs/container/toolip) is public and identifies the expected index digest. [Anonymous native pulls and offline self-tests](https://github.com/wbizmo/homebrew-tap/actions/runs/49110463838) passed on AMD64 and ARM64. Use the pinned reference for reproducibility.

## Qualification and provenance

The [qualification workflow](https://github.com/wbizmo/homebrew-tap/actions/runs/49104781577) built the multi-platform archive from authenticated release assets using a digest-pinned Chainguard glibc Git developer base. The signed package repository supplied pinned C++ runtime dependencies before Toolip files were copied. Toolip preflight and native runtime scans ran without networking. Both architectures passed the high/critical vulnerability gate and non-root, read-only runtime tests. The archive contains BuildKit provenance and SPDX SBOM attestations for each platform.

The [publication workflow](https://github.com/wbizmo/homebrew-tap/actions/runs/49106341906) verified the artifact digest and full OCI graph, promoted it without rebuilding, and verified the registry digest and round-tripped manifests and attestations.

## Run a qualified image

Use the pinned `IMAGE` reference above. Use read-only source mounts, no network for offline analysis, and bounded memory/CPU.

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt=no-new-privileges --memory 1g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev -v "$PWD:/workspace:ro" "$IMAGE" scan --offline --fail-on-incomplete
```

Provide a verified advisory snapshot when dependency advisory coverage is required offline. Upgrade by selecting a new verified digest and rerunning self-test; remove an unused old image with `docker image rm "$IMAGE"`. See [release validation](RELEASE-VALIDATION.md).

## Build a local OCI archive

The release checkout includes [OCI build tooling](../integrations/distribution). Local builds are separate candidates and do not inherit the published image's qualification. The exact published build procedure is recorded in the [distribution qualification workflow](https://github.com/wbizmo/homebrew-tap/blob/5492477f8ba07df19bcdd4f8d736c29199911bb2/.github/workflows/qualify-distribution.yml).

From the reviewed release checkout, supply the two independently authenticated archive digests, the exact source commit, and new absolute output paths under a private operator-owned directory. The scripts reject existing output paths and incompatible ELF architectures.

```sh
sh integrations/distribution/prepare-oci-context.sh 3.2.1 "$CONTEXT" amd64 "$AMD64_ARCHIVE" "$AMD64_SHA256" arm64 "$ARM64_ARCHIVE" "$ARM64_SHA256"
sh integrations/distribution/build-oci.sh 3.2.1 "$SOURCE_SHA" "$CONTEXT" "$OCI_ARCHIVE"
```

Requires Python 3 and Docker Buildx with both platforms supported. The build creates a local OCI archive with SBOM and provenance; it does not push to a registry. Verify platform manifests, image contents, attestations and vulnerability scan results before promotion.
