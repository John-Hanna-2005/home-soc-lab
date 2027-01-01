FROM docker.io/library/alpine:3.21
RUN apk add --no-cache openssh-server \
    && ssh-keygen -A \
    && adduser -D analyst \
    && echo "analyst:winter2026" | chpasswd
COPY sshd_config /etc/ssh/sshd_config
# Log through syslog: it escapes newlines in usernames, and `sshd -E` doesn't.
CMD ["sh", "-c", "mkdir -p /var/log/lab && syslogd -s 0 -O /var/log/lab/sshd.log && exec /usr/sbin/sshd -D"]
