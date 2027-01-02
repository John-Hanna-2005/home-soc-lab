# Home SOC Lab

[![CI](https://github.com/John-Hanna-2005/home-soc-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/John-Hanna-2005/home-soc-lab/actions/workflows/ci.yml)

A small security operations lab that runs on one machine. It simulates attacks against an SSH server and a web server, collects the logs and runs [Sigma](https://sigmahq.io/) detections mapped to [MITRE ATT&CK](https://attack.mitre.org/).

CI starts the whole lab on every change, runs each attack and checks that the right alert fires. It also checks that normal behavior raises no alert.

```
attacker --+--> target (sshd) --> log file --+--> Vector --> Loki <-- soclab detect
           |                                 |                ^
           +--> web (nginx) ----> log file --+                +------ Grafana
```

## Run it

Needs Docker with Compose, and Python 3.11 or newer.

```bash
docker compose up -d --build target web collector loki grafana
pip install -e .

docker compose run --rm attacker brute-force
docker compose run --rm attacker path-scan
soclab detect
```

```
[HIGH] SSH Brute Force (T1110.001) src_ip=172.19.0.4 count=11
[MEDIUM] Web Path Scanning (T1595.003) src_ip=172.19.0.4 count=20
[CRITICAL] SSH Login After Brute Force (T1110.001, T1078) src_ip=172.19.0.4 user=analyst count=11
```

Browse the logs in Grafana at http://127.0.0.1:3000 under **Explore**, with the query `{job="sshd"}` or `{job="nginx"}`. To stop the lab and delete its data, run `docker compose --profile attack down -v`.

## Detections

| Rule | ATT&CK | Fires when one address, within 5 minutes | Try it with |
| --- | --- | --- | --- |
| SSH Brute Force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | fails to log in 10 or more times | `attacker brute-force` |
| SSH Password Spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | fails to log in to 5 or more accounts | `attacker password-spray` |
| SSH Login After Brute Force (critical) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/) | fails to log in 10 or more times, then logs in | `attacker brute-force` |
| Web Path Scanning | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | gets 15 or more "404 Not Found" responses | `attacker path-scan` |

`attacker typo` makes two mistakes and then logs in. It should raise nothing. `attacker old-password` logs in and then keeps failing, so it raises the brute force alert but not the critical one. `attacker forged-log` puts fake log lines in its usernames and should raise nothing.

`attacker browse` visits a few pages, with a missing icon and a mistyped address, and should raise nothing. `attacker forged-request` asks for a real page with a query and user agent that imitate "not found" responses to another address. It should raise nothing too.

The rules are in `rules/`. `soclab queries` shows the Loki queries each one turns into.

### Ordered detections

"Failures, then a login" is a Sigma `temporal_ordered` correlation. The Loki backend only converts unordered `temporal` correlations, which would also fire when the login came first. So `soclab detect` checks the order itself:

1. It fetches the successful logins from the last 5 minutes.
2. For each one, it runs the brute force query as of the time of that login, and alerts if the same address matches. `count` is the number of failures in the 5 minutes up to the login.

It accepts only this shape of ordered rule (a correlation followed by an event, with the same grouping and timespan) and refuses to load any other. Grafana and other Sigma tools don't get a single query for this rule.

## Safety

- The targets aren't published to your network. They and the attacker share a network with no route to the internet.
- The attacker script can only reach the hosts named `target` and `web`.
- Grafana and Loki have no login. They listen on 127.0.0.1 only.

## Notes on parsing

- **Usernames are attacker input.** Someone can try to log in as `x from 1.2.3.4 port 1 ssh2` to fake the address in the log. The parser reads the address from the end of the line, and a test covers this.
- **Usernames can contain line breaks.** When `sshd` logs to its own file (`-E`), they are written as they are, so one login attempt could forge whole log lines and blame another address. The target logs through syslog, which escapes them, and the parser drops lines without the syslog header.
- **Paths and user agents are attacker input.** nginx writes each request as JSON with these values escaped, and Vector quotes them again, so they can't add fields to a request or change its address or status. The address is the one that connected, never a header such as `X-Forwarded-For`.
- **A long header must not hide a request.** nginx joins repeated headers, and Vector skips lines over 100 KB, so nginx logs only the first 1,024 bytes of the user agent.
- **Test with real logs.** An early version of the parser missed every failed login because of line endings, while its tests passed on cleaned-up lines. The attack tests exist to catch that kind of gap.

## Limitations

- Path scanning is found only by "404 Not Found" responses. A scan that stays under 15 of them in any 5 minutes, or a server that answers unknown paths with another status, raises nothing.
- The web server speaks plain HTTP, and its error log isn't collected.
- Only the first 1,024 bytes of a user agent are kept.
- Counting by address misses an attack spread over many addresses.
- `soclab detect` checks the last 5 minutes when you run it. Nothing runs on a schedule yet.
- The order of events comes from when Vector read each line, not from the timestamp in the log line, which is only to the second. If Vector is stopped and catches up later, old events look recent.
- Someone with a shell on the target can write their own lines to syslog, so the alerts can't be trusted about what happens after a break-in.
- A login from one address after failures from another isn't connected to them.
- With 5,000 or more successful logins in 5 minutes, the ordered check reports that it couldn't finish (exit code 2).

## Tests

```bash
pip install -e ".[dev]"
pytest          # rules and command line
tests/e2e.sh    # full lab, needs Docker
```

## License

MIT
