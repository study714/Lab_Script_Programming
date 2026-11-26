#!/usr/bin/env bash
# Dựng 2 máy ảo VMware Workstation cho lab Nmap (không cần sudo).
#
#   lab/vm/make-vms.sh ubuntu|kali|all
#
# Đầu vào ở $LAB/downloads (đã kiểm SHA256):
#   ubuntu-24.04-server-cloudimg-amd64.img, kali-linux-2026.3-vmware-amd64.7z
# Đầu ra: $LAB/ubuntu-target/ubuntu-target.vmx, $LAB/kali/<...>.vmx
# Mạng: ethernet0 = Host-only vmnet1 (192.168.56.0/24, không DHCP), ethernet1 = NAT vmnet8.
set -euo pipefail

LAB=${LAB:-$HOME/vmware/nmap-lab}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
PY=${PY:-$REPO/.venv/bin/python}
KEY=${KEY:-$HOME/.ssh/id_ed25519.pub}

ubuntu() {
  local d=$LAB/ubuntu-target img=$LAB/downloads/ubuntu-24.04-server-cloudimg-amd64.img
  [ -e "$d/ubuntu-target.vmx" ] && { echo "đã có $d — bỏ qua"; return; }
  mkdir -p "$d"
  # Ổ đĩa: qcow2 → nới 25 GB → VMDK, rồi để vdiskmanager chuẩn hóa thành ổ cấp phát động.
  qemu-img convert -f qcow2 -O qcow2 "$img" "$d/tmp.qcow2"
  qemu-img resize -q "$d/tmp.qcow2" 25G
  qemu-img convert -f qcow2 -O vmdk -o subformat=monolithicSparse "$d/tmp.qcow2" "$d/tmp.vmdk"
  vmware-vdiskmanager -r "$d/tmp.vmdk" -t 0 "$d/ubuntu-target.vmdk" >/dev/null
  rm -f "$d/tmp.qcow2" "$d/tmp.vmdk"
  # Seed cloud-init (NoCloud).
  sed "s|__SSH_KEY__|$(cat "$KEY")|" "$HERE/ubuntu/user-data.tmpl" > "$d/user-data"
  printf 'instance-id: nmap-lab-ubuntu-01\nlocal-hostname: ubuntu-target\n' > "$d/meta-data"
  cp "$REPO/lab/ubuntu/netplan-hostonly.yaml" "$d/network-config"
  "$PY" "$HERE/make-seed.py" "$d/seed.iso" "$d/user-data" "$d/meta-data" "$d/network-config"
  cp "$HERE/ubuntu/ubuntu-target.vmx" "$d/ubuntu-target.vmx"
  echo "xong: $d/ubuntu-target.vmx"
}

# Đặt/thay một khóa trong file .vmx.
vmx_set() { local f=$1 k=$2 v=$3
  sed -i "/^${k//./\\.} *=/d" "$f"; printf '%s = "%s"\n' "$k" "$v" >> "$f"; }

kali() {
  local d=$LAB/kali
  if [ ! -d "$d" ]; then
    mkdir -p "$d.tmp"
    7z x -bd -y -o"$d.tmp" "$LAB/downloads/kali-linux-2026.3-vmware-amd64.7z" >/dev/null
    # Gói 7z có một thư mục con chứa .vmx; đưa nội dung lên $d.
    mv "$(dirname "$(find "$d.tmp" -name '*.vmx' | head -1)")" "$d"; rm -rf "$d.tmp"
  fi
  local f; f=$(find "$d" -maxdepth 1 -name '*.vmx' | head -1)
  sed -i '/^ethernet[0-9]\./d; /^sharedFolder/d; /^isolation\.tools\.hgfs/d' "$f"
  vmx_set "$f" displayName "nmap-kali"
  vmx_set "$f" memsize 4096
  vmx_set "$f" numvcpus 2
  for i in 0 1; do
    vmx_set "$f" ethernet$i.present TRUE
    vmx_set "$f" ethernet$i.virtualDev vmxnet3
    vmx_set "$f" ethernet$i.addressType static
  done
  vmx_set "$f" ethernet0.connectionType hostonly
  vmx_set "$f" ethernet0.address 00:50:56:3a:56:10
  vmx_set "$f" ethernet1.connectionType nat
  vmx_set "$f" ethernet1.address 00:50:56:3a:57:10
  vmx_set "$f" ethernet1.startConnected FALSE   # NAT chỉ bật khi cần (vulners ở T10/T13)
  # Shared folder: repo trên máy thật → /mnt/hgfs/Nmap trong Kali.
  vmx_set "$f" isolation.tools.hgfs.disable FALSE
  vmx_set "$f" sharedFolder.maxNum 1
  vmx_set "$f" sharedFolder0.present TRUE
  vmx_set "$f" sharedFolder0.enabled TRUE
  vmx_set "$f" sharedFolder0.readAccess TRUE
  vmx_set "$f" sharedFolder0.writeAccess TRUE
  vmx_set "$f" sharedFolder0.hostPath "$REPO"
  vmx_set "$f" sharedFolder0.guestName Nmap
  vmx_set "$f" sharedFolder0.expiration never
  echo "xong: $f"
}

case "${1:-all}" in
  ubuntu) ubuntu ;;
  kali) kali ;;
  all) ubuntu; kali ;;
  *) echo "usage: $0 ubuntu|kali|all" >&2; exit 2 ;;
esac
