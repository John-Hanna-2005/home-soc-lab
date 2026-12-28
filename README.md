# Home SOC Lab

[![CI](https://github.com/John-Hanna-2005/home-soc-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/John-Hanna-2005/home-soc-lab/actions/workflows/ci.yml)

A small security operations lab that runs on one machine. It simulates attacks against a weak server, collects the logs and runs [Sigma](https://sigmahq.io/) detections mapped to [MITRE ATT&CK](https://attack.mitre.org/).

CI starts the whole lab on every change, runs each attack and checks that the right alert fires. It also checks that normal behavior raises no alert.

```
attacker --> target (sshd) --> log file --> Vector --> Loki <-- soclab detect
                                                        ^
                                                        +------ Grafana
```

## Run it

Needs Docker with Compose, and Python 3.11 or newer.

```bash
docker compose up -d --build target collector loki grafana
pip install -e .

docker compose run --rm attacker brute-force
soclab detect
```

```
[HIGH] SSH Brute Force (T1110.001) src_ip=172.18.0.3 count=11
```

Browse the logs in Grafana at http://127.0.0.1:3000 under **Explore**, with the query `{job="sshd"}`. To stop the lab and delete its data, run `docker compose --profile attack down -v`.

## Detections

| Rule | ATT&CK | Fires when one address, within 5 minutes | Try it with |
| --- | --- | --- | --- |
| SSH Brute Force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | fails to log in 10 or more times | `attacker brute-force` |
| SSH Password Spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | fails to log in to 5 or more accounts | `attacker password-spray` |

`attacker typo` makes two mistakes and then logs in. It should raise nothing.

The rules are in `rules/`. `soclab queries` shows the Loki query each one turns into.

## Safety

- The target is weak on purpose, so it isn't published to your network. It and the attacker share a network with no route to the internet.
- The attacker script can only reach the host named `target`.
- Grafana and Loki have no login. They listen on 127.0.0.1 only.

## Notes on parsing

- **Usernames are attacker input.** Someone can try to log in as `x from 1.2.3.4 port 1 ssh2` to fake the address in the log. The parser reads the address from the end of the line, and a test covers this.
- **`sshd` writes `\r\n` line endings** when it logs to a file. An early version of the parser missed every failed login because of that, while its tests passed on cleaned-up lines. The attack tests exist to catch that kind of gap.

## Limitations

- SSH is the only log source so far.
- Counting by address misses an attack spread over many addresses.
- `soclab detect` checks the last 5 minutes when you run it. Nothing runs on a schedule yet.

## Tests

```bash
pip install -e ".[dev]"
pytest          # rules and command line
tests/e2e.sh    # full lab, needs Docker
```

## License

MIT
