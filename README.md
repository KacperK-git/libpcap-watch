# libpcap-watch

[![tests](https://github.com/KacperK-git/libpcap-watch/actions/workflows/tests.yml/badge.svg)](https://github.com/KacperK-git/libpcap-watch/actions/workflows/tests.yml)

A real-time Network Intrusion Prevention System (IPS) for Linux. libpcap-watch captures suspicious TCP packets with a kernel-level BPF filter, evaluates their headers against configurable detection rules, and blocks attackers with nftables sets.

> [!WARNING]
> **Check the default rules before you enable the service. They can ban your visitors, and you.** `rules.json` is strict and contains many trap ports, for example for FTP, RDP, VNC, databases and Docker. A single packet to one of them means a 90 day ban.
> * Remove the ports of every service that can be reached from outside. Otherwise its first visitor is banned. [Step 3 of the installation](#3-review-and-try-the-rules) shows how to find and test them.
> * Your own connections count too, even successful logins: 15 connections to port 22 or 2222 (SSH) within 5 minutes mean a 1 hour ban.
> * If your own IP address is static, add it to `whitelist_ips`, so that you cannot lock yourself out. If it changes, `rescue_ports` can help.
> * Updates can add trap ports to `rules.json`. Check the rules again before you restart the service.

---

## Key Features

* **Kernel-Side Filtering:** A BPF filter only passes half-open SYNs and illegal TCP flag combinations (NULL, FIN, XMAS, SYN-FIN) to user space. Established traffic is never processed by Python. IPv4 and IPv6 are both covered.
* **Dedicated nftables Table:** Bans live in the sets `pcap_banned_v4` and `pcap_banned_v6` of the separate table `inet pcap_watch`, with a kernel timer for every ban. Other firewall rules (UFW, Docker, Fail2ban) are not touched.
* **Threat Detection:**
    * **Stealth & Evasion Scans:** Nmap NULL, FIN, XMAS, and SYN-FIN packets.
    * **Port Scans:** Fast and slow sweeps across many distinct ports.
    * **Connection Floods:** Unusually many connection attempts to SSH, web, mail or VPN ports.
    * **Honeypot Traps:** Long-term bans for touching the ports of legacy, admin, database, IoT, AI or industrial services.
* **Protection Against False Bans:** The host itself, its gateways, its DNS servers and well-known public resolvers are never banned. Replies to connections opened by the host or its containers always pass, even from a banned address. Optional rescue ports let you in from an address that is banned already.
* **Made for Small Servers:** About 30 MB of memory with 25,000 bans. Constant effort per packet, a fixed upper limit of tracked addresses, and at most 100 bans per minute, so that a flood of forged packets cannot fill the firewall.
* **Persistent Bans & Audit Log:** Active bans and the history are stored in SQLite. Bans are restored in one step after a restart or reboot, before the network is needed.
* **Self-Repair:** The firewall table is rebuilt if another tool removes it. If the capture stops working, the daemon exits with an error so that systemd restarts it.
* **Management CLI:** `libpcap-manage.py` lists, tests, repairs and removes bans, and provides metrics for monitoring.

### Limitations

* Only TCP is analyzed. Bans block all traffic of an address.
* It counts connection attempts, not failed logins. For login-based protection, combine it with tools such as Fail2ban or CrowdSec.
* The sender of a single packet can be forged. The addresses listed above are protected against that, but somebody could still get another address banned.
* IPv6 bans apply to single addresses, so an attacker who owns a whole prefix can switch to another one.
* If several interfaces are monitored and only one of them fails, the log shows a warning and the capture continues on the others.

---

## Architecture & Workflow

```text
            [ Ingress Traffic ]
                     │
                     ▼
┌──────────────────────────────────────────┐
│ Kernel BPF Filter (Raw Socket Layer)     │
│ Only passes SYN or Flag Anomaly packets  │
└────────────────────┬─────────────────────┘
                     │
                     ▼
┌──────────────────────────────────────────┐
│ Python Engine (libpcap-watch.py)         │
│ Evaluates packet vs. rules.json          │
└────────────────────┬─────────────────────┘
                     │
             Threshold Reached?
                     │
         ┌───────────┴───────────┐
         ▼ (Yes)                 ▼ (No)
┌──────────────────────┐  ┌──────────────────────┐
│ Add to SQLite Ban DB │  │ Remember Hit in      │
│ & nftables Set       │  │ Memory               │
└──────────────────────┘  └──────────────────────┘
```

---

## Prerequisites & Installation

### System Requirements

* **Linux** with nftables and iproute2. Per-IP traffic statistics need nftables 0.9.5 and kernel 5.7 or newer. Older systems get the same protection without them.
* **Python 3.9+** and **libpcap**
* **systemd** to run it as a service
* **Root privileges** for packet capture and firewall changes

It is in use on Debian 12 (kernel 6.1, nftables 1.0.6, Python 3.11). The automated tests run on Debian 12 and 13 and on Ubuntu 22.04, 24.04 and 26.04. The badge at the top shows the current result.

### 1. Install Dependencies

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y git nftables iproute2 libpcap0.8 python3

# Fedora, RHEL or Rocky Linux (not tested)
sudo dnf install -y git nftables iproute libpcap python3
```

### 2. Download

```bash
sudo git clone https://github.com/KacperK-git/libpcap-watch.git /usr/local/libpcap-watch
cd /usr/local/libpcap-watch
```

### 3. Review and Try the Rules

The default rules do not know your server. Before you enable the service, compare them with what runs on it:

```bash
sudo ./libpcap-watch.py --check-config
```

This warns about every trap port that a running service uses. It cannot see services that are stopped at the moment, or ports that are forwarded to another machine, so look for those in `rules.json` yourself. To change the rules, make [your own copy](#detection-rules-rulesjson).

Then watch for a while what would be banned. Nothing is blocked yet:

```bash
sudo ./libpcap-watch.py --dry-run
```

Use your server as usual during that time, for example over SSH. If your own address or a known visitor appears in an `ALERT` line, adjust the rules.

---

## Systemd Service Deployment

```bash
sudo cp systemd/libpcap-watch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now libpcap-watch
```

*Note: Update WorkingDirectory and ExecStart if you installed the repository in a location other than /usr/local/libpcap-watch.*

Verify that it is working:

```bash
sudo ./libpcap-manage.py ping
sudo journalctl -u libpcap-watch -f
```

---

## Configuration

Settings are read when the daemon starts. After a change, check them and restart the service:

```bash
sudo ./libpcap-watch.py --check-config && sudo systemctl restart libpcap-watch
```

The daemon does not start with an invalid configuration or invalid rules. The log lists every mistake. A trap port that a running service uses only causes a warning, so read the output of the check.

### System Settings (`libpcap-config.json`)

This file is optional and ignored by git, so updates never touch it. Create it next to the scripts with only the settings you want to change. These are all settings with their defaults:

```json
{
  "interfaces": [],
  "destination_ips": [],
  "filter_all_destinations": false,
  "whitelist_ips": [
    "127.0.0.0/8", "::1/128",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "fc00::/7", "fe80::/10"
  ],
  "rescue_ports": [],
  "rules_file": "rules.json",
  "db_path": "libpcap-watch.db",
  "history_db_path": "libpcap-watch-history.db",
  "history_db_enable": true,
  "unban_check_interval": 60,
  "memory_prune_interval": 900,
  "poll_interval": 1
}
```

* `interfaces`: Interfaces to monitor. Empty: the interface of the default route.
* `destination_ips`: Only packets to these addresses are analyzed. Empty: all addresses of the monitored interfaces, including ones that are added later.
* `filter_all_destinations`: Analyze packets to any destination, for example on a router.
* `whitelist_ips`: Addresses and networks that are never banned. **Your list replaces the default list**, so repeat the entries above that you want to keep. Existing bans of whitelisted addresses are lifted at the next start.
* `rescue_ports`: Ports at which every banned address still gets 5 attempts to connect, and then 6 per hour, for example `["51820/udp", "22/tcp"]`. Without a fixed address, this is your way back in if your provider gives you one that is banned already: connect to the server, then run `sudo ./libpcap-manage.py unban <your address>`. Use the ports on which your server really listens, and SSH only if it accepts nothing but keys. Empty: turned off.
* `rules_file`, `db_path`, `history_db_path`: Relative paths start at the folder of the configuration file.
* `history_db_enable`: Record all bans and unbans for the `history` command and the statistics.
* `unban_check_interval`: Seconds between checks for expired bans, a damaged firewall table and changed addresses.
* `memory_prune_interval`: Seconds between cleanups of inactive addresses in memory.
* `poll_interval`: Longest wait for the next packet in seconds, which also affects how fast the daemon stops (0.1 to 5).

### Detection Rules (`rules.json`)

To use your own rules without conflicts during updates, copy the file and point to the copy. Files ending in `.local.json` are ignored by git:

```bash
sudo cp rules.json rules.local.json
echo '{"rules_file": "rules.local.json"}' | sudo tee libpcap-config.json
```

Some of the default trap ports belong to services that are often offered on purpose. Remove those you use from your copy, for example 21 and 990 (FTP), 3389 (RDP), 5060 (SIP), 5601 (Kibana), 5672 (RabbitMQ), 5900 to 5909 (VNC), 6443 (Kubernetes), 7777 (game servers), 9000 (Portainer, MinIO) or 10000 (Webmin).

#### Example Rule Structure
```json
[
  {
    "type": "port_scan",
    "threshold": 5,
    "window": 15,
    "ban_duration": 7776000,
    "description": "Fast Port Scan (5+ distinct ports hit within 15s)"
  },
  {
    "type": "port_rate",
    "ports": [22, 2222],
    "threshold": 15,
    "window": 300,
    "ban_duration": 3600,
    "description": "SSH Brute Force Attempt (15+ connections in 5m)"
  }
]
```

* `threshold`: The ban is issued when this number is reached.
* `window`: Period in seconds in which hits are counted.
* `ban_duration`: Length of the ban in seconds, or `0` for a permanent ban.
* `ports`: Required for `port_rate` and `honeypot_port`.

#### Rule Types
* `stealth_anomaly`: Counts packets with illegal TCP flag combinations (no flags, FIN only, XMAS, SYN-FIN).
* `port_scan`: Counts the distinct destination ports accessed by one address. Ports with a running service do not count, because mail programs, for example, use many of them at once.
* `port_rate`: Counts connection attempts to the given ports. The automatic repetitions of an attempt that gets no answer are not counted again.
* `honeypot_port`: Counts connection attempts to trap ports. With a threshold of 1, a single packet leads to a ban. The log shows a warning if a service of this host uses a trap port.

---

## Usage

### Command-Line Arguments

* `--check-config`: Check the configuration and rules, then exit.
* `--dry-run`: Only report what would be banned. Neither the firewall nor the databases are changed, so it can run beside the service.
* `--silent`: Reduce the output to alerts, errors and important events.
* `--interface <iface>`: Interface to monitor (can be repeated).
* `--dest-ip <ip>`: Destination address to monitor (can be repeated).
* `--all-destinations`: Analyze packets to any destination.
* `--config <path>`: Use another configuration file (default: `libpcap-config.json`).

---

## Management CLI (libpcap-manage.py)

All commands return `0` on success, `1` if they found a problem or failed, and `2` for invalid arguments. With a configuration file in another place, put `--config <path>` in front of the command.

```bash
# Active bans, remaining time and growth over the last 24 hours
sudo ./libpcap-manage.py list

# Dropped packets in total and per address, counted since the daemon was started
sudo ./libpcap-manage.py stats --top 10

# Is this address banned, in the database and in the kernel?
sudo ./libpcap-manage.py test 192.0.2.45

# Remove a ban. This also works for addresses that are only blocked in the kernel
sudo ./libpcap-manage.py unban 192.0.2.45

# Compare the database with the firewall, and repair differences
sudo ./libpcap-manage.py sync
sudo ./libpcap-manage.py sync --repair

# Bans and unbans of the last hours
sudo ./libpcap-manage.py history --hours 6
```

### Monitoring

`ping` only succeeds if packets are really being captured and processed. Otherwise it prints the reason and returns `1`:
```bash
./libpcap-manage.py ping
```

`json` prints metrics for tools like Zabbix, Prometheus or Grafana. The rates are averages per hour over the last 24 hours. All values come from the databases, use `sync` to check the firewall itself:
```bash
./libpcap-manage.py json
```
```json
{"active_bans": 24804, "ipv4_bans": 24804, "ipv6_bans": 0, "persistent_bans": 0, "ban_rate_24h": 11.38, "unban_rate_24h": 12.25, "net_growth_rate": -0.88, "total_historical_bans": 59956}
```

#### Zabbix

[`zabbix/libpcap-watch-zabbix-7.0.yaml`](zabbix/libpcap-watch-zabbix-7.0.yaml) is a template for Zabbix 7.0 and newer with all metrics, two graphs and alerts for a stopped service, missing metrics, no new bans, unusually many new bans and a sharp drop of active bans. The limits can be changed with macros. The host needs Zabbix agent 2.

```bash
echo 'UserParameter=libpcap.metrics.json,/usr/local/libpcap-watch/libpcap-manage.py json' | sudo tee /etc/zabbix/zabbix_agent2.d/libpcap-watch.conf
sudo systemctl restart zabbix-agent2
sudo -u zabbix zabbix_agent2 -t libpcap.metrics.json   # Should print the metrics
```

Then import the template in Zabbix and link it to the host.

---

## Updating

```bash
cd /usr/local/libpcap-watch
sudo git pull
sudo ./libpcap-watch.py --check-config
```

An update can add trap ports to `rules.json`. If the check reports a mistake or warns about a port you use, change the rules first. Then restart the service:

```bash
sudo systemctl restart libpcap-watch
```

Existing bans stay active during the restart, and databases of older versions keep working. If `git pull` has changed `systemd/libpcap-watch.service`, copy it again as described under [Systemd Service Deployment](#systemd-service-deployment).

**Going back to a version from before December 2026** needs one extra step, because old versions cannot take over the new firewall table: stop the service, run `sudo nft delete table inet pcap_watch`, then start the old version.

---

## Tests

```bash
sudo python3 tests/test_libpcap_watch.py
```

The tests use real nftables rules and real packets, but only in a temporary network namespace. The firewall, the service and the databases of the host are not touched, so they can also be run on a live server before an update.

---

## License

This project is licensed under the MIT License. See the LICENSE file for details.
