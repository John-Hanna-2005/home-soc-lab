FROM docker.io/library/alpine:3.21
RUN apk add --no-cache openssh-server \
    && ssh-keygen -A \
    && adduser -D analyst \
    && echo "analyst:winter2026" | chpasswd
COPY sshd_config /etc/ssh/sshd_config
CMD ["sh", "-c", "mkdir -p /var/log/lab && exec /usr/sbin/sshd -D -E /var/log/lab/sshd.log"]
