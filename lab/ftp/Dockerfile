FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends vsftpd \
 && rm -rf /var/lib/apt/lists/*
# Thư mục chroot rỗng bắt buộc của vsftpd; gốc ẩn danh không ghi được.
RUN mkdir -p /var/run/vsftpd/empty /srv/ftp/pub \
 && echo "Lab Nmap - tep cong khai cho kiem tra FTP an danh (W1)" > /srv/ftp/pub/readme.txt \
 && chown -R root:root /srv/ftp && chmod 555 /srv/ftp
# vsftpd chỉ chấp nhận file cấu hình thuộc root → COPY vào image, không mount.
ARG CONF=vsftpd.conf
COPY ${CONF} /etc/vsftpd.conf
CMD ["vsftpd", "/etc/vsftpd.conf"]
