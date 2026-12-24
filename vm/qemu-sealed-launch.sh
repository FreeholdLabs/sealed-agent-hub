#!/usr/bin/env bash
# sealed-agent-hub — Mount-Free Linux QEMU/KVM Appliance Launcher (v0.1.0-alpha)
# Boots an ephemeral overlay guest with restricted SLIRP networking (restrict=on),
# ZERO virtiofs/9p host directory shares, and guestfwd channels strictly limited
# to the three host loopback doors (:18801, :18802, :18803).

set -euo pipefail

BASE_IMAGE="${SEALED_BASE_IMAGE:-./sealed-ubuntu-base.qcow2}"
OVERLAY_IMAGE="${SEALED_OVERLAY_IMAGE:-/tmp/sealed-agent-ephemeral.qcow2}"
CPUS="${SEALED_VM_CPUS:-4}"
MEM="${SEALED_VM_MEM:-8192}"
QEMU_BIN="${SEALED_QEMU_BIN:-qemu-system-$(uname -m)}"

if [[ ! -f "$BASE_IMAGE" ]]; then
  echo "error: base image not found at $BASE_IMAGE" >&2
  exit 1
fi

qemu-img create -f qcow2 -F qcow2 -b "$(realpath "$BASE_IMAGE")" "$OVERLAY_IMAGE" >/dev/null

# Note: restrict=on disables general SLIRP WAN/LAN routing and DNS inside QEMU;
# guest applications can only reach the three explicitly forwarded host loopback services.
exec "$QEMU_BIN" \
  -enable-kvm \
  -cpu host \
  -smp "$CPUS" \
  -m "$MEM" \
  -nographic \
  -nodefaults \
  -serial mon:stdio \
  -drive "file=${OVERLAY_IMAGE},if=virtio,format=qcow2,cache=writeback" \
  -netdev "user,id=sealednet0,restrict=on,net=10.0.2.0/24,host=10.0.2.2,guestfwd=tcp:10.0.2.101:18801-tcp:127.0.0.1:18801,guestfwd=tcp:10.0.2.102:18802-tcp:127.0.0.1:18802,guestfwd=tcp:10.0.2.103:18803-tcp:127.0.0.1:18803" \
  -device virtio-net-pci,netdev=sealednet0
