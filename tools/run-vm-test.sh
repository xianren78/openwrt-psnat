#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build psnat_probe.ko and psnat.ko against a disposable VM kernel, then
# run live kernel tests inside a 4-vCPU KVM virtme-ng VM (never on the host).
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VM_KDIR="${VM_KDIR:-/root/.cache/openwrt-psnat/vm-6.18.67/linux-6.18.67}"
STAGE="${VM_STAGE:-/root/.cache/openwrt-psnat/vm-stage}"
CPUS="${VM_CPUS:-4}"
MEM="${VM_MEM:-1G}"

if [ ! -f "$VM_KDIR/arch/x86/boot/bzImage" ] || [ ! -f "$VM_KDIR/Module.symvers" ]; then
	echo "ERROR: Disposable VM kernel not built at $VM_KDIR" >&2
	exit 1
fi

rm -rf -- "$STAGE"
mkdir -p "$STAGE/kernel" "$STAGE/tests" "$STAGE/tools"
cp "$REPO_DIR/Makefile" "$STAGE/"
cp "$REPO_DIR/kernel/Kbuild" "$REPO_DIR/kernel/psnat_probe.c" \
   "$REPO_DIR/kernel/psnat.c" "$REPO_DIR/kernel/psnat_uapi.h" \
   "$REPO_DIR/kernel/selector.h" "$STAGE/kernel/"
cp "$REPO_DIR/tests/kmod_netns.py" "$REPO_DIR/tests/eim_lifetime_netns.py" "$STAGE/tests/"
mkdir -p "$STAGE/openwrt/psnat/files"
cp "$REPO_DIR/openwrt/psnat/files/psnat-eif.nft" \
   "$REPO_DIR/openwrt/psnat/files/psnat-eif-input.nft" "$STAGE/openwrt/psnat/files/"
cp "$REPO_DIR/tools/psnat-ctl.py" "$REPO_DIR/tools/psnat-ctl.c" "$STAGE/tools/"
# Optional: a luci-app-jp-ipoe checkout whose live backend-switch test also runs.
if [ -n "${JP_IPOE_DIR:-}" ]; then
	if ! grep -q '^CONFIG_NFT_NUMGEN=y' "$VM_KDIR/.config"; then
		echo "ERROR: jp-ipoe's weighted nft rules need CONFIG_NFT_NUMGEN=y in $VM_KDIR" >&2
		exit 1
	fi
	mkdir -p "$STAGE/jp-ipoe/tests" "$STAGE/jp-ipoe/root/usr/libexec"
	cp "$JP_IPOE_DIR/tests/snat-backend-switch.py" "$STAGE/jp-ipoe/tests/"
	cp "$JP_IPOE_DIR/root/usr/libexec/jp-ipoe-map-nft" "$STAGE/jp-ipoe/root/usr/libexec/"
fi

make -C "$STAGE" KDIR="$VM_KDIR" probe ctl

cat > "$STAGE/guest-test.sh" <<'EOF'
#!/bin/sh
set -eu

echo "=== GUEST KERNEL ==="
uname -a
nproc
dmesg -C

if insmod build/probe/psnat_probe.ko 2>/dev/null; then
	echo "ERROR: psnat_probe.ko unexpectedly succeeded insmod" >&2
	exit 1
fi
echo "PASS: psnat_probe.ko rejected insmod with EOPNOTSUPP as designed"

insmod build/probe/psnat.ko
lsmod | grep -w psnat

export PYTHONDONTWRITEBYTECODE=1
# Mostly waits for a two-minute timer, so it runs next to the other suites.
python3 tests/eim_lifetime_netns.py >/tmp/eim-lifetime.log 2>&1 &
lifetime_pid=$!
echo "=== RUN 1: kmod_netns (Python CTL) ==="
python3 tests/kmod_netns.py
echo "=== RUN 2: kmod_netns (C psnat-ctl, netns exit/reinit) ==="
PSNAT_CTL="./build/psnat-ctl" python3 tests/kmod_netns.py
echo "=== EIM binding lifetime (started before run 1) ==="
lifetime_rc=0
wait "$lifetime_pid" || lifetime_rc=$?
cat /tmp/eim-lifetime.log
[ "$lifetime_rc" -eq 0 ] || exit "$lifetime_rc"
if [ -d jp-ipoe ]; then
	echo "=== RUN 3: jp-ipoe nft <-> kmod backend switch ==="
	python3 jp-ipoe/tests/snat-backend-switch.py --ctl ./build/psnat-ctl
fi

rmmod psnat
insmod build/probe/psnat.ko
rmmod psnat
echo "PASS: rmmod -> insmod -> rmmod clean"

echo "=== DMESG CHECK ==="
if dmesg | grep -E 'BUG:|WARNING:|Call Trace:|Oops:|lockdep|possible .* locking deadlock|rcu_sched|refcount_t:|KASAN:'; then
	echo "ERROR: kernel diagnostic detected in dmesg" >&2
	exit 1
fi
echo "PASS: zero kernel warnings, lockdep splats, RCU stalls or refcount errors"
EOF
chmod +x "$STAGE/guest-test.sh"

vng --run "$VM_KDIR/arch/x86/boot/bzImage" \
	--cpus "$CPUS" \
	--memory "$MEM" \
	--force-9p \
	--cwd "$STAGE" \
	--exec "sh $STAGE/guest-test.sh"
