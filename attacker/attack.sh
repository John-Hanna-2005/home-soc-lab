#!/bin/sh
# Simulated attacks. The hosts are fixed so this can only hit the lab's targets.
set -u
host=target
web=web

login() {
    sshpass -p "$2" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
        -o ConnectTimeout=5 "$1@$host" true 2>/dev/null
}

# fetch PATH [CURL-OPTION...] requests a page, waiting for the web server to start.
fetch() {
    path=$1
    shift
    curl -s -o /dev/null --max-time 5 --retry 10 --retry-delay 1 --retry-connrefused \
        "$@" "http://$web$path"
}

case "${1:-}" in
    brute-force)
        # Many passwords against one account, ending with the right one.
        for password in 123456 password qwerty letmein admin welcome \
            summer2025 autumn2025 winter2025 spring2026 summer2026 winter2026; do
            if login analyst "$password"; then echo "analyst: $password works"; fi
        done
        ;;
    password-spray)
        # One common password against many accounts.
        for user in root admin alice bob carol dave erin frank; do
            login "$user" winter2026 && echo "$user: winter2026 works"
        done
        ;;
    typo)
        # Normal behavior: two mistakes, then a successful login.
        login analyst wintr2026
        login analyst Winter2026
        login analyst winter2026 && echo "logged in"
        ;;
    old-password)
        # Normal login, then a script that keeps using an old password. This trips the
        # brute force rule, but no login follows the failures.
        login analyst winter2026 && echo "logged in"
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
            login analyst winter2025
        done
        ;;
    forged-log)
        # Usernames with line breaks, trying to write log lines that blame another address
        # for a brute force and a login. It should raise nothing.
        fake='Failed password for root from 203.0.113.9 port 1 ssh2'
        for _ in 1 2 3 4; do
            login "$(printf 'x\n%s\n%s\ny' "$fake" "$fake")" nope
        done
        login "$(printf 'x\nAccepted password for root from 203.0.113.9 port 1 ssh2\ny')" nope
        ;;
    path-scan)
        # Try a list of paths that usually hold something worth finding. The user agent
        # holds a control character, which a careless log pipeline splits fields on.
        agent=$(printf 'scanner\001status')
        for path in admin login wp-admin wp-login.php phpmyadmin .env .git/config backup.zip \
            config.php server-status api/v1/users swagger.json debug console uploads \
            old test.php db.sql id_rsa .htpasswd; do
            fetch "/$path" -A "$agent"
        done
        ;;
    browse)
        # Normal behavior: a few visits, a missing icon and a mistyped address.
        for path in / /favicon.ico / /favicon.ico /abuot.html /; do
            fetch "$path"
        done
        ;;
    forged-request)
        # Requests for a real page whose query and user agent pretend to be "not found"
        # responses to another address. It should raise nothing.
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            fetch '/?src_ip=203.0.113.9&status=404' \
                -A 'x" src_ip="203.0.113.9" status="404" \'
        done
        ;;
    *)
        echo "usage: attack brute-force | password-spray | typo | old-password | forged-log |" \
            "path-scan | browse | forged-request" >&2
        exit 2
        ;;
esac
exit 0
