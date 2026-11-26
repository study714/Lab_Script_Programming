# Nghiên cứu Nmap và NSE trong dò quét lỗ hổng mạng
Mục tiêu: dựng lab 2 máy ảo có 7 cấu hình yếu biết trước (W1–W7), chạy 5 thực nghiệm Nmap/NSE, thu số liệu cho báo cáo.
Sơ đồ IP (Host-only `192.168.56.0/24`, cô lập): máy thật `.1` · Kali (máy quét) `.10` · Ubuntu Server 24.04 (mục tiêu) `.20`.
Kết quả quét đầy đủ ở `scans/`, số liệu tổng hợp ở `results/`, báo cáo HTML của TN5 ở `report/after.html`.
Chỉ quét các máy ảo của chính mình trong lab cô lập; mục đích học thuật và phòng thủ.

## Lab (VMware Workstation 25)
- Mạng: Host-only `vmnet1` = `192.168.56.0/24` (không DHCP), NAT `vmnet8` = `192.168.122.0/24`. Dựng VM bằng [lab/vm/make-vms.sh](lab/vm/make-vms.sh).
- Ubuntu mục tiêu `.20`: user `labuser` / `Abc@1234`, card Host-only `ens160`, NAT `ens192`.
- Kali `.10` (Kali 2026.3, Nmap 7.991): user `kali` / `Abc@1234`, **`IFACE=eth0`** (Host-only), NAT `eth1`; repo mount tại `/mnt/hgfs/Nmap` (= `/media/sf_Nmap`).
- **Cô lập:** card NAT của cả hai VM mặc định **ngắt** (`ethernet1.startConnected = "FALSE"`). Chỉ bật khi cần (kéo image trên Ubuntu; `vulners` ở T10/T13 trên Kali), rồi ngắt lại:
  `vmrun -T ws connectNamedDevice <file.vmx> ethernet1` / `vmrun -T ws disconnectNamedDevice <file.vmx> ethernet1`.
  Sau `revertToSnapshot`, kiểm tra lại vì snapshot có thể mang cấu hình card cũ.
