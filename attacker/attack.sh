#!/bin/sh
# Simulated attacks. The host is fixed so this can only hit the lab's target.
set -u
host=target

login() {
    sshpass -p "$2" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
        -o ConnectTimeout=5 "$1@$host" true 2>/dev/null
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
    *)
        echo "usage: attack brute-force | password-spray | typo | old-password" >&2
        exit 2
        ;;
esac
exit 0
