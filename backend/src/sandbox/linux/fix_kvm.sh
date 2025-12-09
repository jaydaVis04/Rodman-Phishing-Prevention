#!/usr/bin/env bash
# USE THIS FILE IF MULTIPASS ISNT GOOD.
set -euo pipefail

# udev rule so /dev/kvm is group kvm:0660
sudo bash -c 'cat >/etc/udev/rules.d/99-kvm.rules <<RULE
KERNEL=="kvm", GROUP="kvm", MODE="0660"
RULE'
sudo addgroup --system kvm || true
sudo udevadm control --reload-rules && sudo udevadm trigger -c add -s misc

# add your user to kvm + libvirt
sudo usermod -aG kvm,libvirt "$USER"

say() { printf "\n=== %s ===\n" "$*"; }

say "1) Check CPU virtualization flags (vmx=Intel, svm=AMD)"
if ! egrep -qi '(vmx|svm)' /proc/cpuinfo; then
  echo "FATAL: CPU virtualization not detected. Enable VT-x/AMD-V in BIOS/UEFI and try again."
  exit 1
fi
echo "OK: virtualization flag present."

say "2) Install KVM/libvirt bits (and extra kernel modules)"
sudo apt-get update -y
sudo apt-get install -y qemu-kvm libvirt-daemon-system libvirt-clients bridge-utils cpu-checker "linux-modules-extra-$(uname -r)" || true

say "3) Load KVM kernel modules"
sudo modprobe kvm || true
if lscpu | grep -qi intel; then
  sudo modprobe kvm_intel || true
  VENDOR=kvm_intel
elif lscpu | grep -qi amd; then
  sudo modprobe kvm_amd || true
  VENDOR=kvm_amd
else
  VENDOR=kvm_intel
fi

say "4) Enable nested virtualization (harmless if unsupported)"
sudo bash -c "cat >/etc/modprobe.d/kvm-nested.conf" <<CFG
options kvm_intel nested=1
options kvm_amd nested=1
CFG

say "5) Ensure /dev/kvm permissions via udev (group kvm, 0660)"
sudo addgroup --system kvm 2>/dev/null || true
sudo bash -c "cat >/etc/udev/rules.d/99-kvm.rules" <<RULE
KERNEL=="kvm", GROUP="kvm", MODE="0660"
RULE
sudo udevadm control --reload-rules
sudo udevadm trigger -c add -s misc || true

say "6) Put your user in kvm & libvirt groups"
sudo usermod -aG kvm,libvirt "$SUDO_USER" 2>/dev/null || sudo usermod -aG kvm,libvirt "$USER" || true

say "7) Quick health checks"
if command -v kvm-ok >/dev/null 2>&1; then
  kvm-ok || true
fi
ls -l /dev/kvm || true
lsmod | egrep 'kvm(_intel|_amd)?' || true
dmesg | egrep -i 'kvm|virt' | tail -n 20 || true

say "8) Ensure Multipass uses QEMU (not LXD) and restart it"
multipass get local.driver 2>/dev/null || true
multipass set local.driver=qemu || true
sudo snap restart multipass || true

say "Done. REBOOT is recommended if groups changed. After reboot, run the post-checks below."
