#!/bin/sh
# Use only independently authenticated runtime bundles; never build target code.
set -eu
umask 077
if [ "$#" -lt 5 ] || [ "$((($# - 2) % 3))" -ne 0 ]; then
  echo 'Usage: prepare-oci-context.sh VERSION NEW_CONTEXT ARCH ARCHIVE AUTHENTICATED_SHA256 [ARCH ARCHIVE SHA256]' >&2
  exit 64
fi
version=$1
output=$2
shift 2
case "$output" in /*) ;; *) echo 'Context must be an absolute new directory.' >&2; exit 1;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || exit 1
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
parent=$(dirname -- "$output")
stage=$(mktemp -d "$parent/.toolip-oci-context-XXXXXXXX")
trap 'chmod -R u+w -- "$stage" 2>/dev/null || true; rm -rf -- "$stage"' EXIT HUP INT TERM
mkdir "$stage/bundles" "$stage/workspace"
while [ "$#" -gt 0 ]; do
  arch=$1; archive=$2; digest=$3; shift 3
  case "$arch" in amd64|arm64) ;; *) echo 'Unsupported OCI architecture.' >&2; exit 1;; esac
  sh "$script_dir/install.sh" "$archive" "$digest" "$version" "$stage/bundles/$arch"
  python3 - "$stage/bundles/$arch" "$arch" <<'PY'
import hashlib,json,os,pathlib,stat,struct,sys
root=pathlib.Path(sys.argv[1])
arch=sys.argv[2]
node=root/'runtime/node'
with node.open('rb') as f: data=f.read(20)
if len(data)!=20 or data[:4]!=b'\x7fELF' or data[4]!=2 or data[5]!=1 or struct.unpack('<H',data[18:20])[0] != {'amd64':62,'arm64':183}[arch]:
    sys.exit('Runtime ELF architecture mismatch.')
for directory,dirs,files in os.walk(root,topdown=False,followlinks=False):
    for name in dirs+files:
        p=pathlib.Path(directory)/name
        st=p.lstat()
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            sys.exit('Unsupported context entry.')
        p.chmod(0o555 if stat.S_ISDIR(st.st_mode) or st.st_mode&0o111 else 0o444)
root.chmod(0o555)
PY
done
cp "$script_dir/Dockerfile" "$stage/Dockerfile"
chmod 0555 "$stage/workspace"
# The parent must be private and operator-owned; refuse preexisting destinations.
[ ! -e "$output" ] && [ ! -L "$output" ] || exit 1
mv -- "$stage" "$output"
trap - EXIT HUP INT TERM
