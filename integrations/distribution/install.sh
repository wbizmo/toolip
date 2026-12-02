#!/bin/sh
# Toolip local, verified-archive installer. Review this script before running.
set -eu
umask 077
if [ "$#" -ne 4 ]; then
  printf '%s\n' 'Usage: install.sh ARCHIVE INDEPENDENTLY_VERIFIED_SHA256 VERSION NEW_DESTINATION' >&2
  exit 64
fi
# Python 3 is an extraction dependency, not a Toolip runtime dependency.
# No network, sudo, execution of extracted code, or shell profile modifications.
exec python3 - "$@" <<'PY'
import hashlib, json, os, pathlib, re, shutil, stat, sys, tarfile, tempfile

archive, digest, version, destination = sys.argv[1:]
if not re.fullmatch(r"[a-f0-9]{64}", digest) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
    sys.exit("Invalid authenticated digest or release version.")
dest = pathlib.Path(destination)
if not dest.is_absolute() or dest.name in ("", ".", ".."):
    sys.exit("Destination must be a new absolute user-owned directory.")
parent = dest.parent.resolve(strict=True)
dest = parent / dest.name
if dest.exists() or dest.is_symlink():
    sys.exit("Destination exists; choose a new versioned directory.")
if not parent.is_dir() or parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o022:
    sys.exit("Destination parent must be owned by you and not group/world writable.")
stage = pathlib.Path(tempfile.mkdtemp(prefix=".toolip-install-", dir=parent))
try:
    # Hash a private copy; extraction must consume the exact authenticated bytes.
    local = stage / "archive"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(archive, flags), "rb") as source, local.open("xb") as out:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 2 * 1024**3:
            raise ValueError("Unsupported archive input.")
        h = hashlib.sha256()
        copied = 0
        while chunk := source.read(1024 * 1024):
            copied += len(chunk)
            if copied > 2 * 1024**3:
                raise ValueError("Archive exceeds size limit.")
            h.update(chunk)
            out.write(chunk)
    if h.hexdigest() != digest:
        raise ValueError("Authenticated archive digest mismatch.")
    tree = stage / "tree"
    tree.mkdir()
    seen = set()
    total = 0
    with tarfile.open(local, "r:gz") as tar:
        for member in tar:
            name = member.name.rstrip("/")
            parts = name.split("/")
            if len(seen) >= 100000 or not name or len(name) > 4096 or any(
                p in ("", ".", "..") or "\\" in p or ":" in p or any(ord(c) < 32 for c in p)
                for p in parts
            ) or name in seen:
                raise ValueError("Unsafe or duplicate archive path.")
            if not (member.isdir() or member.isfile()) or getattr(member, "sparse", None):
                raise ValueError("Unsupported archive entry.")
            seen.add(name)
            target = tree.joinpath(*parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if member.size < 0:
                raise ValueError("Invalid archive size.")
            total += member.size
            if total > 4 * 1024**3:
                raise ValueError("Expanded archive exceeds size limit.")
            target.parent.mkdir(parents=True, exist_ok=True)
            data = tar.extractfile(member)
            if data is None:
                raise ValueError("Missing archive entry.")
            with data, target.open("xb") as output:
                shutil.copyfileobj(data, output, 1024 * 1024)
            target.chmod(0o700 if member.mode & 0o111 else 0o600)
    for rel in ("toolip", "runtime/node", "app/package.json", "manifest.json"):
        if not (tree / rel).is_file():
            raise ValueError("Incomplete portable runtime bundle.")
    with (tree / "app/package.json").open() as f:
        pkg = json.load(f)
    if pkg.get("name") != "toolip" or pkg.get("version") != version:
        raise ValueError("Package identity mismatch.")
    if dest.exists() or dest.is_symlink():
        raise ValueError("Destination changed during installation.")
    tree.rename(dest)
    print("Installed verified local archive into " + str(dest))
    print("Run the versioned toolip launcher directly; no PATH changes were made.")
except (OSError, ValueError, tarfile.TarError) as error:
    sys.exit("Installation refused: " + str(error))
finally:
    shutil.rmtree(stage, ignore_errors=True)
PY
