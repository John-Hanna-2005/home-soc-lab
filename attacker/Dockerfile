FROM docker.io/library/alpine:3.21
RUN apk add --no-cache curl openssh-client sshpass
COPY attack.sh /usr/local/bin/attack
ENTRYPOINT ["/usr/local/bin/attack"]
