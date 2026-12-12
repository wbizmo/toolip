# OCI distribution

Toolip's container tooling packages the verified Linux amd64 and arm64 runtime bundles into a non-root image. The build uses a digest-pinned base and no build network. Native image qualification and registry publication follow the GitHub release. No public image name is assigned until publication.

## Build a local OCI archive

From the reviewed release checkout, supply the two independently authenticated archive digests, the exact source commit, and new absolute output paths under a private operator-owned directory. The scripts reject existing output paths and incompatible ELF architectures.

```sh
sh integrations/distribution/prepare-oci-context.sh 3.2.1 "$CONTEXT" amd64 "$AMD64_ARCHIVE" "$AMD64_SHA256" arm64 "$ARM64_ARCHIVE" "$ARM64_SHA256"
sh integrations/distribution/build-oci.sh 3.2.1 "$SOURCE_SHA" "$CONTEXT" "$OCI_ARCHIVE"
```

Requires Python 3 and Docker Buildx with both platforms supported. The build creates a local OCI archive with SBOM and provenance; it does not push to a registry. Verify platform manifests, image contents, attestations and vulnerability scan results before promotion.

## Run a qualified image

Set `IMAGE` to the independently verified, locally available image reference by digest. Use read-only source mounts, no network for offline analysis, and bounded memory/CPU.

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt=no-new-privileges --memory 1g --cpus 2 --tmpfs /tmp:rw,nosuid,nodev -v "$PWD:/workspace:ro" "$IMAGE" scan --offline --fail-on-incomplete
```

Provide a verified advisory snapshot when dependency advisory coverage is required offline. Upgrade by selecting a new verified digest and rerunning self-test; remove an unused old image with `docker image rm "$IMAGE"`. See [release validation](RELEASE-VALIDATION.md).
