#!/bin/bash
# Only for hosts that withhold CAP_SYS_RESOURCE (some CI and cloud sandboxes).
# There, gVisor's containerd shim aborts because it may not lower its own OOM
# score. This builds the same shim with that one failure ignored. Sandboxing is
# not affected. Usage:
#   dev/compat-shim.sh && export AUDIT_COMPAT_SHIM=$PWD/.cache/compat-shim
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=v0.0.0-20261230075105-b7ef2534a0ae
work=$(mktemp -d)
src=$(GOFLAGS=-mod=mod go mod download -json "gvisor.dev/gvisor@$VERSION" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')
cp -r "$src" "$work/src" && chmod -R u+w "$work/src" && cd "$work/src"
sed -i 's/err := sys.SetOOMScore(cmd.Process.Pid, oomScoreMax); err != nil {/err := sys.SetOOMScore(cmd.Process.Pid, oomScoreMax); err != nil \&\& !os.IsPermission(err) {/' pkg/shim/v1/manager.go
grep -q 'os.IsPermission(err)' pkg/shim/v1/manager.go
CGO_ENABLED=0 go build -trimpath -ldflags=-s -o "$OLDPWD/.cache/compat-shim" ./shim
echo "built .cache/compat-shim (temporary source left in $work)"
