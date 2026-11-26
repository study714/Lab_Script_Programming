#!/usr/bin/env bash
# Cấu hình Kali lần đầu (chạy bằng root trong Kali): sudo bash kali-setup.sh [PUBKEY_FILE]
#  - eth0 (Host-only vmnet1): IP tĩnh 192.168.56.10/24, không gateway
#  - Shared folder VMware → /mnt/hgfs/Nmap, symlink /media/sf_Nmap để giữ đường dẫn của kế hoạch
#  - Bật SSH, thêm khóa công khai của máy thật cho user kali, đặt mật khẩu kali/Abc@1234
#  - Múi giờ Asia/Ho_Chi_Minh (khớp ufw.log trên Ubuntu)
set -euo pipefail

if ! nmcli -t -f NAME con show | grep -qx hostonly; then
  nmcli con add type ethernet ifname eth0 con-name hostonly \
    ipv4.method manual ipv4.addresses 192.168.56.10/24 ipv4.never-default yes \
    ipv6.method disabled connection.autoconnect-priority 10
fi
nmcli con up hostonly

mkdir -p /mnt/hgfs
FSTAB_LINE='.host:/ /mnt/hgfs fuse.vmhgfs-fuse defaults,allow_other,nofail 0 0'
grep -qxF "$FSTAB_LINE" /etc/fstab || { sed -i '/vmhgfs-fuse/d' /etc/fstab; echo "$FSTAB_LINE" >> /etc/fstab; }
systemctl daemon-reload
mountpoint -q /mnt/hgfs || mount /mnt/hgfs
mkdir -p /media
ln -sfn /mnt/hgfs/Nmap /media/sf_Nmap

if [ -n "${1:-}" ]; then
  install -d -m 700 -o kali -g kali /home/kali/.ssh
  touch /home/kali/.ssh/authorized_keys
  grep -qxF "$(cat "$1")" /home/kali/.ssh/authorized_keys || cat "$1" >> /home/kali/.ssh/authorized_keys
  chown kali:kali /home/kali/.ssh/authorized_keys; chmod 600 /home/kali/.ssh/authorized_keys
fi
# Mật khẩu lab (chỉ dùng trong lab cô lập): kali / Abc@1234 — SSH cho cả mật khẩu lẫn khóa.
echo "kali:Abc@1234" | chpasswd
rm -f /etc/ssh/sshd_config.d/01-lab-keyonly.conf
systemctl enable --now ssh
systemctl reload ssh

# Cùng múi giờ với Ubuntu (ufw.log ghi +07:00) để header .nmap và log tường lửa so được trực tiếp.
timedatectl set-timezone Asia/Ho_Chi_Minh

ip -br a show eth0
ls /media/sf_Nmap/lab
