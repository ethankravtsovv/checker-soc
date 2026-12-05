# Checker

Checker is a SOC response-readiness attack launcher written in Bash. It is a
course project for **Cyberium Academy**, program NX220 (SOC Analyst).

A SOC manager fires controlled attacks at a lab network. Each attack is logged.
The SOC team's job is to detect and respond to them. Checker is the launcher
side of that drill.

## Authorised use only

This tool launches real attacks. It must only ever point at a lab network you
own or have written permission to test. Checker enforces this: you set the lab
subnet at startup, confirm it, and the script refuses any target outside it.
It was built and tested against a local Docker lab (Metasploitable 2 and an
SSH target).

## What it does

1. **Set the lab subnet.** You type the lab network in CIDR form. This is the
   only network the script will attack.
2. **Confirm.** A red warning banner. You must type `YES` to continue.
3. **Discover hosts.** An Nmap ping sweep lists every live host, once.
4. **Pick an attack and a target.** Six attacks, each its own function. The
   target menu is paged and searchable, so a large network stays usable.
5. **Launch.** The attack runs under a timeout, with a spinner. The result is
   shown, kept for the session, and logged.
6. **Review.** A session menu lets you re-view any past result, run another
   attack, or quit.

## The six attacks

| # | Attack | Tool | What it sends |
| --- | --- | --- | --- |
| 1 | Service scan | Nmap | Open ports and service versions on one host |
| 2 | SYN flood | Hping3 | A bounded SYN flood to port 80 |
| 3 | SSH credential attack | Hydra | A tiny SSH user and password list |
| 4 | Port sweep | Masscan | A fast sweep of ports 1-1024 |
| 5 | TCP port scan | Metasploit | The auxiliary TCP port scanner |
| 6 | ARP poison | Arpspoof | A brief gateway ARP poison |

## Design notes

- **Safety gate.** `ip_in_lab` turns the written "lab only" rule into an
  enforced check. Any target outside the chosen subnet is refused.
- **Nothing runs loose.** Every attack runs under a timeout. Metasploit gets a
  longer ceiling because the framework is slow to load.
- **Structured log.** Every run is appended to `/var/log/checker.log` as
  pipe-separated fields: timestamp, operator, attack, target. Easy to parse in
  a SIEM.
- **Usable at scale.** The target menu pages ten hosts at a time and supports
  substring search, random pick, or a typed IP.

## Usage

Run it as root. Logging to `/var/log` and the raw-socket tools need it.

```sh
sudo ./checker.sh
```

At startup, type your lab subnet (for example a Docker bridge
`172.17.0.0/24`), type `YES` to confirm, then pick attacks from the menu.

## Dependencies

On Kali or Debian:

```sh
sudo apt install -y nmap hping3 hydra masscan metasploit-framework dsniff
```

(`dsniff` provides `arpspoof`.)

## License

MIT. See [LICENSE](LICENSE).
