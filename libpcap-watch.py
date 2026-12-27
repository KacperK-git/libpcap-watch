#!/usr/bin/env python3
"""
libpcap-watch - Network-level intrusion prevention system (IPS).
Captures inbound TCP SYN packets using Scapy/BPF, evaluates IDS rules,
and dynamically bans offending IPs using nftables sets.
"""

import os
import sys
import json
import math
import time
import socket
import sqlite3
import signal
import queue
import argparse
import subprocess
import threading
from datetime import datetime, timezone
from dataclasses import dataclass
from scapy.all import sniff, IP, IPv6, TCP
from collections import OrderedDict, deque
import ipaddress


def timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass
class CaptureConfig:
    interfaces: list[str]
    destination_ips: list[str]
    filter_all_destinations: bool = False


def get_default_interface() -> str:
    """Find the network interface associated with the default route. IPv6 is only used without an IPv4 route."""
    try:
        for family in ("-4", "-6"):
            parts = subprocess.run(["ip", family, "route", "show", "default"], capture_output=True, text=True).stdout.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except OSError as e:
        raise RuntimeError(f"Could not determine default interface: {e}") from e
    raise RuntimeError("Could not determine default interface")


def get_addresses(interface: str = None) -> list[str]:
    """Return the IPv4 and IPv6 addresses of an interface, or of the whole host."""
    command = ["ip", "-o", "addr", "show"] + (["dev", interface] if interface else [])
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        raise RuntimeError(f"Could not determine addresses of {interface or 'this host'}: {e}") from e
    lines = [line.split() for line in result.stdout.splitlines()]
    return [fields[3].split("/")[0] for fields in lines if len(fields) > 3 and fields[2] in ("inet", "inet6")]


def get_protected_ips() -> set[str]:
    """
    Addresses that must never be banned, because a single packet with a forged source would be enough:
    this host itself, its gateways, its DNS servers and well-known public resolvers (also used for DoH).
    """
    protected = {
        "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",  # Cloudflare
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",  # Google
        "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",             # Quad9
    }
    try:
        protected.update(get_addresses())
        for family in ("-4", "-6"):
            route = subprocess.run(["ip", family, "route", "show", "default"], capture_output=True, text=True).stdout.split()
            protected.update(route[i + 1] for i, word in enumerate(route[:-1]) if word == "via")
    except (OSError, RuntimeError) as e:
        print(f"[{timestamp()}] WARNING: Could not determine own addresses: {e}", file=sys.stderr)

    # With systemd-resolved, resolv.conf only names a local stub. The second file has the real servers.
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            with open(path) as f:
                protected.update(line.split()[1] for line in f if line.startswith("nameserver") and len(line.split()) > 1)
        except OSError:
            pass
    return protected


def build_bpf_filter(config: CaptureConfig) -> str:
    """
    Construct a kernel-level BPF filter that only lets suspicious TCP flag combinations through.

    The tcp[] accessor of libpcap never matches IPv6. There the flags are read from their fixed position
    instead: 13 bytes into the TCP header, which follows the 40 bytes of the IPv6 header. TCP behind IPv6
    extension headers is not covered, neither normal clients nor common scanners send that.
    """
    def attack_vectors(flags: str) -> str:
        return " or ".join((
            f"({flags} & (tcp-syn|tcp-ack) == tcp-syn)",  # Standard Half-Open SYN (SYN set, ACK not set)
            f"({flags} == 0)",                            # NULL Scan (-sN: Zero flags set)
            f"({flags} == 1)",                            # FIN Scan (-sF: Only FIN set without ACK)
            f"({flags} == 41)",                           # XMAS Scan (-sX: FIN 1 + PSH 8 + URG 32)
            f"({flags} & 3 == 3)",                        # SYN-FIN Anomaly (SYN 2 + FIN 1)
        ))

    attack_filter = f"(ip and ({attack_vectors('tcp[tcpflags]')})) or (ip6 and ip6[6] == 6 and ({attack_vectors('ip6[53]')}))"

    if config.filter_all_destinations or not config.destination_ips:
        return attack_filter

    destinations = " or ".join(f"dst host {ip}" for ip in config.destination_ips)
    return f"({attack_filter}) and ({destinations})"


class ConfigError(Exception):
    """The configuration or the rules contain mistakes."""

    def __init__(self, path: str, problems: list[str]):
        super().__init__(f"{path} is not valid:" + "".join(f"\n  - {problem}" for problem in problems))


def load_json(path: str):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(path, [str(e)]) from e


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_text(value) -> bool:
    return isinstance(value, str) and value != ""


def is_network(value) -> bool:
    try:
        return is_text(value) and bool(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return False


def find_config_problems(config) -> list[str]:
    """Check the user's settings. A mistake must not silently disable something like the whitelist."""
    if not isinstance(config, dict):
        return ["the file must contain a JSON object"]

    settings = {
        "poll_interval": (is_number, "a number of seconds"),
        "unban_check_interval": (lambda v: is_number(v) and v > 0, "a number of seconds above 0"),
        "memory_prune_interval": (is_number, "a number of seconds"),
        "filter_all_destinations": (lambda v: isinstance(v, bool), "true or false"),
        "history_db_enable": (lambda v: isinstance(v, bool), "true or false"),
        "rules_file": (is_text, "a file path"),
        "db_path": (is_text, "a file path"),
        "history_db_path": (is_text, "a file path"),
    }
    lists = {
        "interfaces": (is_text, "an interface name"),
        "destination_ips": (lambda v: is_network(v) and "/" not in v, "an IP address"),
        "whitelist_ips": (is_network, "an IP address or network"),
    }
    problems = []
    for key, value in config.items():
        if key in settings:
            is_valid, expected = settings[key]
            if not is_valid(value):
                problems.append(f"'{key}' must be {expected}, not {json.dumps(value)}")
        elif key in lists:
            is_valid, expected = lists[key]
            if not isinstance(value, list):
                problems.append(f"'{key}' must be a list, not {json.dumps(value)}")
            else:
                problems += [f"'{key}': {json.dumps(v)} is not {expected}" for v in value if not is_valid(v)]
        else:
            print(f"[{timestamp()}] WARNING: Unknown setting '{key}' in the config file is ignored.", file=sys.stderr)
    return problems


def load_config(config_path: str = None) -> dict:
    """Load the given config file, or the one in the working directory or next to this script if there is one."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    default_config = {
        "poll_interval": 1,
        "unban_check_interval": 60,
        "memory_prune_interval": 900,
        "interfaces": [],
        "destination_ips": [],
        "filter_all_destinations": False,
        "history_db_enable": True,
        "whitelist_ips": [
            "127.0.0.0/8",    # Localhost IPv4
            "::1/128",        # Localhost IPv6
            "10.0.0.0/8",     # Private Class A
            "172.16.0.0/12",  # Private Class B
            "192.168.0.0/16", # Private Class C
            "fc00::/7",       # Private IPv6
            "fe80::/10"       # Link-local IPv6
        ],
        "rules_file": os.path.join(script_dir, "rules.json"),
        "db_path": os.path.join(script_dir, "libpcap-watch.db"),
        "history_db_path": os.path.join(script_dir, "libpcap-watch-history.db"),
    }

    if config_path is None:
        candidates = ("libpcap-config.json", os.path.join(script_dir, "libpcap-config.json"))
        config_path = next((path for path in candidates if os.path.isfile(path)), None)
        if config_path is None:
            print(f"[{timestamp()}] No config file found, using defaults.")
            return default_config

    user_config = load_json(config_path)
    problems = find_config_problems(user_config)
    if problems:
        raise ConfigError(config_path, problems)

    config = {**default_config, **user_config}
    folder = os.path.dirname(os.path.abspath(config_path))
    for key in ("rules_file", "db_path", "history_db_path"):
        config[key] = os.path.join(folder, config[key])  # Relative paths start at the config file
    if "rules_file" in user_config and not os.path.isfile(config["rules_file"]):
        raise ConfigError(config_path, [f"'rules_file' {config['rules_file']} does not exist"])
    return config


def start_ping_listener(socket_path: str, stop_event: threading.Event, get_status):
    """Starts a non-blocking background thread to reply to libpcap-manage ping requests with get_status()."""
    if os.path.exists(socket_path):
        try:
            os.unlink(socket_path)
        except OSError:
            pass

    def listener():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)  # Allow timeout to check stop_event
            s.bind(socket_path)
            s.listen(5)
            os.chmod(socket_path, 0o666)
            while not stop_event.is_set():
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
                except OSError:
                    stop_event.wait(1)
                    continue
                try:
                    with conn:
                        conn.settimeout(1.0)  # A silent client must not block the others
                        if conn.recv(1024) == b"ping":
                            conn.sendall(get_status().encode())
                except OSError:
                    pass  # The client hung up or stayed silent
        # Clean up socket file on thread exit
        if os.path.exists(socket_path):
            try:
                os.unlink(socket_path)
            except OSError:
                pass

    t = threading.Thread(target=listener, name="IPC-Listener", daemon=True)
    t.start()
    return t


class NoopDecisionLogger:
    def log_ban(self, ip, rule_desc, duration, timestamp): pass

    def log_unban(self, ip, timestamp, reason="ban expired"): pass

    def shutdown(self): pass


class DecisionLogger:
    """Thread-safe async logger that writes ban/unban events to a separate history DB."""

    def __init__(self, db_path: str, dry_run: bool = False):
        self.db_path = db_path
        self.dry_run = dry_run
        self.queue: queue.Queue = queue.Queue()
        self._stop = False
        self._worker = threading.Thread(target=self._writer_loop, daemon=True)
        self._worker.start()

    def _init_db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                action TEXT CHECK(action IN ('ban', 'unban')) NOT NULL,
                rule_desc TEXT NOT NULL,
                duration INTEGER NOT NULL,
                timestamp REAL NOT NULL
            )
        """)
        conn.commit()
        return conn

    def _writer_loop(self):
        if not self.dry_run:
            conn = self._init_db()
        while not self._stop:
            try:
                event = self.queue.get(timeout=1)
                if event is None:
                    break
                action, ip, rule_desc, duration, ts = event
                if self.dry_run:
                    dt_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
                    print(f"[SIMULATE History] {action.upper()} {ip} - {rule_desc} ({duration}s) at {dt_str}")
                else:
                    try:
                        conn.execute(
                            "INSERT INTO decisions (ip, action, rule_desc, duration, timestamp) VALUES (?, ?, ?, ?, ?)",
                            (ip, action, rule_desc, duration, ts)
                        )
                        conn.commit()
                    except Exception as e:
                        print(f"[{timestamp()}] ERROR writing decision log: {e}", file=sys.stderr)
            except queue.Empty:
                continue
        if not self.dry_run:
            conn.close()

    def log_ban(self, ip: str, rule_desc: str, duration: int, timestamp: float):
        self.queue.put(("ban", ip, rule_desc, duration, timestamp))

    def log_unban(self, ip: str, timestamp: float, reason: str = "ban expired"):
        self.queue.put(("unban", ip, reason, 0, timestamp))

    def shutdown(self):
        self.queue.put(None)
        self._worker.join(timeout=5)


class NftablesManager:
    """
    Manages an isolated, negative-priority 'inet' table in nftables.
    Hooks at priority -10 (before UFW at priority 0) to guarantee instant packet drops.
    Replies to connections opened by this host or its containers always pass, so a ban can never cut off
    a service they depend on (such as DNS). Banned hosts still cannot open connections themselves.
    """

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run

    @staticmethod
    def _nft(script: str) -> str:
        """Run a script as a single nft transaction. Returns the error message, or '' on success."""
        try:
            result = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True)
        except OSError as e:
            return str(e)
        if result.returncode == 0:
            return ""
        # nft echoes the whole failing line, which can hold thousands of IPs. The first line has the reason.
        return (result.stderr.strip() or "unknown nft error").splitlines()[0]

    @staticmethod
    def _set_name(ip: str) -> str:
        return "pcap_banned_v6" if ":" in ip else "pcap_banned_v4"

    @staticmethod
    def _timeout(seconds: float) -> str:
        """Kernel timer for a set element. nft rejects very large second counts, so days are split off."""
        if math.isinf(seconds):
            return ""
        seconds = max(1, math.ceil(seconds))
        return f" timeout {seconds // 86400}d{seconds % 86400}s"

    def rebuild(self, bans: list[tuple[str, float]]) -> bool:
        """
        Replace the whole table with the given (ip, unban_time) bans in one atomic transaction.
        Protection never lapses, and entries left behind by crashes or older versions are cleaned up.
        """
        if self.dry_run:
            print("[SIMULATE] Initializing zero-trust inet table 'pcap_watch' at priority -10")
            return True

        now = time.time()
        members = {"pcap_banned_v4": [], "pcap_banned_v6": []}
        for ip, unban_time in bans:
            try:
                ipaddress.ip_address(ip)  # A single invalid entry would make nft reject the whole transaction
            except ValueError:
                print(f"[{timestamp()}] WARNING: Skipping invalid IP in ban database: {ip!r}", file=sys.stderr)
                continue
            members[self._set_name(ip)].append(ip + self._timeout(unban_time - now))
        elements = "".join(f"add element inet pcap_watch {name} {{ {', '.join(ips)} }}\n"
                           for name, ips in members.items() if ips)

        # Per-IP counters need nftables 0.9.5+ and kernel 5.7+. Older systems get the same sets without them.
        for counter in ("counter;", ""):
            error = self._nft(f"""
            add table inet pcap_watch
            delete table inet pcap_watch
            table inet pcap_watch {{
                set pcap_banned_v4 {{ type ipv4_addr; flags timeout; {counter} }}
                set pcap_banned_v6 {{ type ipv6_addr; flags timeout; {counter} }}

                chain input_guard {{
                    type filter hook input priority -10; policy accept;
                    ct state established,related ct direction reply accept
                    ip saddr @pcap_banned_v4 counter drop
                    ip6 saddr @pcap_banned_v6 counter drop
                }}
                chain forward_guard {{
                    type filter hook forward priority -10; policy accept;
                    ct state established,related ct direction reply accept
                    ip saddr @pcap_banned_v4 counter drop
                    ip6 saddr @pcap_banned_v6 counter drop
                }}
            }}
            {elements}""")
            if not error:
                count = sum(len(ips) for ips in members.values())
                print(f"[{timestamp()}] Nftables zero-trust inet table 'pcap_watch' initialized at priority -10 "
                      f"with {count} active bans.")
                return True

        print(f"[{timestamp()}] CRITICAL: Failed to initialize nftables: {error}", file=sys.stderr)
        return False

    def is_intact(self) -> bool:
        """Check that the drop rules still exist. Tools running 'nft flush ruleset' remove them."""
        result = subprocess.run(["nft", "list", "chain", "inet", "pcap_watch", "input_guard"],
                                capture_output=True, text=True)
        return result.returncode == 0 and "@pcap_banned_v4" in result.stdout

    def ban_ip(self, ip: str, duration: int = 0) -> bool:
        set_name = self._set_name(ip)
        timeout = self._timeout(duration if duration > 0 else math.inf)

        if self.dry_run:
            print(f"[SIMULATE] nft add element inet pcap_watch {set_name} {{ {ip}{timeout} }}")
            return True

        print(f"[{timestamp()}] BANNING IP: {ip} -> inet pcap_watch set '{set_name}' "
              f"{f'for {duration}s' if duration > 0 else 'permanently'}")
        # Re-adding an IP does not reset its timer on older kernels, so any previous entry is replaced
        error = self._nft(f"""
        add element inet pcap_watch {set_name} {{ {ip} }}
        delete element inet pcap_watch {set_name} {{ {ip} }}
        add element inet pcap_watch {set_name} {{ {ip}{timeout} }}
        """)
        if error:
            print(f"[{timestamp()}] ERROR: nft ban failed: {error}", file=sys.stderr)
        return not error

    def unban_ips(self, ips: list[str]) -> bool:
        if self.dry_run:
            print(f"[SIMULATE] nft delete elements from inet pcap_watch: {', '.join(ips)}")
            return True

        script = ""
        for ip in ips:
            print(f"[{timestamp()}] UNBANNING IP: {ip} from inet pcap_watch set '{self._set_name(ip)}'")
            # The kernel timer usually removed the IP already. Adding it first keeps the delete from failing.
            script += (f"add element inet pcap_watch {self._set_name(ip)} {{ {ip} }}\n"
                       f"delete element inet pcap_watch {self._set_name(ip)} {{ {ip} }}\n")
        error = self._nft(script)
        if error:
            print(f"[{timestamp()}] ERROR: nft unban failed: {error}", file=sys.stderr)
        return not error


class InMemoryHitTracker:
    """
    In-memory hit tracking with O(1) updates and bounded memory.
    Each rule only keeps what it needs for its decision: the last 'threshold' hit times,
    or for port scans the last hit time of every distinct port.
    """

    MAX_TRACKED_IPS = 50_000

    def __init__(self):
        # ip -> [time of last hit, {rule_id: hits}], the longest inactive IP first
        self.hits = OrderedDict()

    def add_hit(self, ip: str, rule_id: int, rule: dict, port: int, ts: float) -> int:
        """Record a hit. Returns the number of hits (for port scans: distinct ports) within the rule's window."""
        entry = self.hits.setdefault(ip, [ts, {}])
        entry[0] = ts
        self.hits.move_to_end(ip)
        if len(self.hits) > self.MAX_TRACKED_IPS:
            self.hits.popitem(last=False)

        rules, cutoff = entry[1], ts - rule["window"]
        if rule.get("type") == "port_scan":
            ports = rules.setdefault(rule_id, {})
            ports.pop(port, None)  # Re-inserting keeps the dict ordered by time
            ports[port] = ts
            while ports and next(iter(ports.values())) <= cutoff:
                del ports[next(iter(ports))]
            return len(ports)

        if rule_id not in rules:
            rules[rule_id] = deque(maxlen=int(rule["threshold"]))
        times = rules[rule_id]
        times.append(ts)
        while times and times[0] <= cutoff:
            times.popleft()
        return len(times)

    def forget(self, ip: str):
        """Drop all hits of an IP."""
        self.hits.pop(ip, None)

    def prune_expired(self, max_window: float):
        """Background maintenance task: drops IPs that have been inactive for longer than any rule looks back."""
        cutoff = time.time() - max_window
        while self.hits and next(iter(self.hits.values()))[0] <= cutoff:
            self.hits.popitem(last=False)


class Database:
    """SQLite backend for tracking active bans. Hit tracking has been moved to memory."""

    def __init__(self, db_path: str, dry_run: bool = False):
        self.dry_run = dry_run
        if dry_run:
            self.conn = sqlite3.connect(":memory:")
        else:
            os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
            self.conn = sqlite3.connect(db_path)
        self._init_schema()

    def _init_schema(self):
        # Optimize SQLite to run almost entirely in RAM while retaining disk durability
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")  # Safe in WAL mode, massive I/O boost
        self.conn.execute("PRAGMA temp_store=MEMORY")   # Keep temporary indices/tables in RAM
        self.conn.execute("PRAGMA cache_size=-32000")   # Allocate ~32MB of RAM for database cache

        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS bans (
                ip TEXT PRIMARY KEY,
                unban_time REAL,
                rule_desc TEXT
            )
        """)
        self.conn.commit()

    def close(self):
        self.conn.close()

    def get_ban(self, ip: str):
        """Return the active ban for an IP. Expired rows are ignored so a returning attacker is banned again."""
        cur = self.conn.execute("SELECT unban_time, rule_desc FROM bans WHERE ip = ? AND unban_time > ?",
                                (ip, time.time()))
        return cur.fetchone()

    def add_ban(self, ip: str, unban_time: float, rule_desc: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO bans (ip, unban_time, rule_desc) VALUES (?, ?, ?)",
            (ip, unban_time, rule_desc),
        )
        self.conn.commit()

    def try_remove_ban(self, ip: str, unban_time: float) -> bool:
        """Remove a ban, unless it was replaced by a newer one in the meantime."""
        cur = self.conn.execute("DELETE FROM bans WHERE ip = ? AND unban_time = ?", (ip, unban_time))
        self.conn.commit()
        return cur.rowcount > 0

    def get_expired_bans(self, now: float):
        cur = self.conn.execute("SELECT ip, unban_time FROM bans WHERE unban_time <= ?", (now,))
        return cur.fetchall()

    def get_active_bans(self):
        now = time.time()
        cur = self.conn.execute("SELECT ip, unban_time FROM bans WHERE unban_time > ?", (now,))
        return cur.fetchall()


def find_rule_problems(rules) -> list[str]:
    if not isinstance(rules, list):
        return ["the file must contain a list of rules"]

    fields = {
        "threshold": (lambda v: is_number(v) and v >= 1 and float(v).is_integer(), "a whole number of 1 or more"),
        "window": (lambda v: is_number(v) and v > 0, "a number of seconds above 0"),
        "ban_duration": (is_number, "a number of seconds, or 0 for a permanent ban"),
        "description": (is_text, "a text"),
    }
    port_list = (lambda v: isinstance(v, list) and v and all(isinstance(p, int) and 0 <= p <= 65535 for p in v),
                 "a list of port numbers")
    types = {"stealth_anomaly": {}, "port_scan": {}, "port_rate": {"ports": port_list}, "honeypot_port": {"ports": port_list}}

    problems = []
    for number, rule in enumerate(rules, start=1):
        if not isinstance(rule, dict):
            problems.append(f"rule {number} must be a JSON object")
            continue
        name = f"rule {number}" + (f" ({rule['description']})" if is_text(rule.get("description")) else "")
        if rule.get("type") not in types:
            problems.append(f"{name}: 'type' must be one of {', '.join(types)}")
        for field, (is_valid, expected) in {**fields, **types.get(rule.get("type"), {})}.items():
            if field not in rule:
                problems.append(f"{name}: '{field}' is missing")
            elif not is_valid(rule[field]):
                problems.append(f"{name}: '{field}' must be {expected}, not {json.dumps(rule[field])}")
    return problems


class NetworkRuleEngine:
    """Evaluates network packet metadata against IDS rules."""

    def __init__(self, rules_file: str):
        self.rules_file = rules_file
        self.rules = []

    def load(self):
        if not os.path.isfile(self.rules_file):
            print(f"[{timestamp()}] rules file not found - using built-in default IDS rules.")
            self.rules = [
                {
                    "type": "stealth_anomaly",
                    "threshold": 1,
                    "window": 60,
                    "ban_duration": 86400,
                    "description": "Nmap Stealth Scan / Flag Anomaly (NULL, FIN, XMAS, SYN-FIN)",
                },
                {
                    "type": "port_scan",
                    "threshold": 10,
                    "window": 10,
                    "ban_duration": 3600,
                    "description": "Port Scan Detected (10+ distinct ports in 10s)",
                },
                {
                    "type": "honeypot_port",
                    "ports": [23, 2323, 445, 3389],
                    "threshold": 1,
                    "window": 60,
                    "ban_duration": 86400,
                    "description": "Honeypot Port Trap (Instant Ban)",
                }
            ]
        else:
            self.rules = load_json(self.rules_file)
            problems = find_rule_problems(self.rules)
            if problems:
                raise ConfigError(self.rules_file, problems)

        return len(self.rules)

    def evaluate(self, dport: int, scan_type: str) -> list[tuple[int, dict]]:
        """Return (rule_index, rule_dict) for every rule matching this packet's profile."""
        matches = []
        for idx, rule in enumerate(self.rules):
            rtype = rule.get("type")

            if rtype == "stealth_anomaly" and scan_type == "stealth_anomaly":
                matches.append((idx, rule))

            elif rtype == "port_scan" and scan_type == "syn_scan":
                matches.append((idx, rule))

            elif rtype == "port_rate" and dport in rule.get("ports", []):
                matches.append((idx, rule))

            elif rtype == "honeypot_port" and dport in rule.get("ports", []):
                matches.append((idx, rule))

        return matches

    def max_window(self) -> int:
        if not self.rules:
            return 3600
        return max(r.get("window", 3600) for r in self.rules)


class PacketSniffer(threading.Thread):
    """Background thread running Scapy capture. Pushes events to a Queue to prevent blocking."""

    def __init__(self, config: CaptureConfig, packet_queue: queue.Queue, stop_event: threading.Event):
        super().__init__(name="Capture", daemon=True)
        self.config = config
        self.packet_queue = packet_queue
        self.stop_event = stop_event
        self.bpf_filter = build_bpf_filter(config)
        self.dropped = 0
        # The capture is tied to these exact interfaces. One that is created again under the same name gets a new index.
        self.interface_ids = {index for index, name in socket.if_nameindex() if name in config.interfaces}

    def lost_interfaces(self) -> bool:
        """Check if every captured interface is gone. Scapy before 2.5 keeps waiting in that case instead of ending."""
        return bool(self.interface_ids) and not self.interface_ids & {index for index, _ in socket.if_nameindex()}

    def _packet_callback(self, packet):
        if self.stop_event.is_set():
            return

        src_ip = None
        if IP in packet:
            src_ip = packet[IP].src
        elif IPv6 in packet:
            src_ip = packet[IPv6].src

        if src_ip and TCP in packet:
            tcp_layer = packet[TCP]
            dport = tcp_layer.dport

            # PERFORMANCE HACK: Because the BPF filter ONLY lets through clean SYNs
            # or illegal stealth scan flag combinations, we can classify instantly:
            # In Scapy, integer flag value 0x02 (2) represents a pure SYN packet.
            # Anything else that passed the kernel is by definition a stealth anomaly!

            # Keep only the six classic flags. ECE, CWR and AE are set on the SYN of legitimate clients
            # that negotiate ECN (RFC 3168) or Accurate ECN (RFC 9768)
            clean_flags = int(tcp_layer.flags) & 0x3F
            scan_type = "syn_scan" if clean_flags == 0x02 else "stealth_anomaly"

            # Push non-blocking tuple: (source_ip, destination_port, scan_type, timestamp)
            try:
                self.packet_queue.put_nowait((src_ip, dport, scan_type, time.time()))
            except queue.Full:
                self.dropped += 1
                if self.dropped % 10000 == 1:
                    print(f"[{timestamp()}] WARNING: Packet queue is full, {self.dropped} packets skipped so far.",
                          file=sys.stderr)

    def run(self):
        print(f"[{timestamp()}] Starting Scapy capture on interfaces: {self.config.interfaces}")
        print(f"[{timestamp()}] BPF Filter: {self.bpf_filter}")

        # stop_filter evaluates on every packet; when True, sniff() exits cleanly
        sniff(
            iface=self.config.interfaces,
            filter=self.bpf_filter,
            prn=self._packet_callback,
            store=False,
            stop_filter=lambda _: self.stop_event.is_set()
        )


class NetWatch:
    def __init__(self, args: argparse.Namespace):
        self.dry_run = args.dry_run
        self.silent = args.silent
        self._shutdown_event = threading.Event()
        self.packet_queue: queue.Queue = queue.Queue(maxsize=10000)

        self.args = args
        self.config = config = load_config(args.config)
        # Longest wait for a packet, which also limits how soon a shutdown or a dead worker is noticed
        self.poll_interval = min(max(config["poll_interval"], 0.1), 5)
        self.unban_check_interval = config["unban_check_interval"]
        self.memory_prune_interval = config["memory_prune_interval"]

        # strict=False allows parsing "192.168.1.5/24" seamlessly into "192.168.1.0/24"
        self.whitelist_networks = [ipaddress.ip_network(net, strict=False) for net in config["whitelist_ips"]]

        self.protected_ips = get_protected_ips()

        # Initialize engines
        self.nft = NftablesManager(dry_run=self.dry_run)
        self.ban_lock = threading.Lock()  # Keeps database and firewall changes of both threads in step
        self.repair_needed = False
        self.db_path = config["db_path"]
        self.db = Database(self.db_path, dry_run=self.dry_run)
        self.hit_tracker = InMemoryHitTracker()

        self.rules_engine = NetworkRuleEngine(config["rules_file"])

        if config["history_db_enable"] and not self.dry_run:
            self.decision_log = DecisionLogger(config["history_db_path"], dry_run=False)
        else:
            self.decision_log = NoopDecisionLogger()

        # Health state, reported by 'libpcap-manage ping'
        self.workers: list[threading.Thread] = []
        self.sniffer = None
        self.last_loop = time.monotonic()

    def _resolve_capture_config(self, interfaces: list[str] = None) -> CaptureConfig:
        """Determine what to capture. Raises RuntimeError while the network is not ready."""
        args, config = self.args, self.config
        interfaces = interfaces or args.interface or config["interfaces"] or [get_default_interface()]

        if args.all_destinations or config["filter_all_destinations"]:
            return CaptureConfig(interfaces, [], filter_all_destinations=True)

        dest_ips = args.dest_ip or config["destination_ips"]
        if not dest_ips:
            # Every address of every monitored interface. Link-local IPv6 is not reachable from the internet.
            dest_ips = sorted({ip for name in interfaces for ip in get_addresses(name) if not ip.startswith("fe80:")})
            if not dest_ips:
                raise RuntimeError(f"No IP address found on {', '.join(interfaces)}")
        return CaptureConfig(interfaces, dest_ips)

    def _wait_for_network(self):
        """Return the capture config, or None on shutdown. At boot the service can start before the network is up."""
        problem = None
        while not self._shutdown_event.is_set():
            try:
                return self._resolve_capture_config()
            except RuntimeError as e:
                if str(e) != problem:
                    problem = str(e)
                    self._log(f"Waiting for the network: {problem}", force=True)
                self._shutdown_event.wait(5)
        return None

    def _start_capture(self, capture_config: CaptureConfig):
        """Start the Scapy capture thread. A running one is replaced, it ends with its next packet."""
        if self.sniffer:
            self.sniffer.stop_event.set()
            self.workers.remove(self.sniffer)
        self.protected_ips = get_protected_ips()  # Own addresses may only be known now
        self.sniffer = PacketSniffer(capture_config, self.packet_queue, threading.Event())
        self.sniffer.start()
        self.workers.append(self.sniffer)

    def _follow_address_changes(self):
        """Addresses can appear or change later, for example IPv6 often arrives after IPv4 at boot."""
        try:
            capture_config = self._resolve_capture_config(self.sniffer.config.interfaces)
        except RuntimeError:
            return  # The interface has no address right now
        if capture_config != self.sniffer.config:
            self._log("Addresses of this host have changed, restarting the capture.", force=True)
            self._start_capture(capture_config)

    def _dead_workers(self) -> list[str]:
        return [worker.name for worker in self.workers if not worker.is_alive()]

    def health(self) -> str:
        """Returns 'pong!' only if packets are really being captured and processed, otherwise the problem."""
        dead = self._dead_workers()
        if dead:
            return f"thread stopped working: {', '.join(dead)}"
        if not self.sniffer:
            return "waiting for the network, bans are enforced but nothing is detected yet"
        if time.monotonic() - self.last_loop > 30:
            return "packet processing is stalled"
        return "pong!"

    def _log(self, msg: str, force: bool = False):
        if not self.silent or force:
            print(f"[{timestamp()}] {msg}")

    def _is_whitelisted(self, ip_str: str) -> bool:
        """Evaluate if an IP is protected or inside any of the configured whitelist subnets."""
        if ip_str in self.protected_ips:
            return True
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for network in self.whitelist_networks:
                if ip_obj in network:
                    return True
        except ValueError:
            pass
        return False

    def _handle_matches(self, ip: str, dport: int, matched: list[tuple[int, dict]], event_time: float):
        # Packets of banned IPs still reach the sniffer, because it sees them before nftables does
        if self._is_whitelisted(ip) or self.db.get_ban(ip):
            return

        for rule_idx, rule in matched:
            count = self.hit_tracker.add_hit(ip, rule_idx, rule, dport, event_time)
            if count < rule["threshold"]:
                continue

            ban_duration = rule["ban_duration"]
            unban_time = event_time + ban_duration if ban_duration > 0 else float("inf")

            self._log(f"ALERT: IP {ip} triggered rule '{rule['description']}' (Hits: {count}/{rule['threshold']})",
                      force=True)
            with self.ban_lock:
                self.db.add_ban(ip, unban_time, rule["description"])
                if not self.nft.ban_ip(ip, ban_duration):
                    self.repair_needed = True  # The unban thread rebuilds the firewall from the database
            self.decision_log.log_ban(ip, rule["description"], ban_duration, event_time)
            self.hit_tracker.forget(ip)  # After an unban, counting starts from zero again
            return

    def _release_whitelisted(self):
        """Lift bans of IPs that were whitelisted after they had been banned."""
        for ip, unban_time in self.db.get_active_bans():
            if self._is_whitelisted(ip) and self.db.try_remove_ban(ip, unban_time):
                self._log(f"Lifting ban of whitelisted IP {ip}", force=True)
                self.decision_log.log_unban(ip, time.time(), "whitelisted")

    def _maintain_bans(self, db: Database):
        """Repair the firewall if it no longer matches the database, then remove expired bans."""
        with self.ban_lock:
            if self.repair_needed or not self.nft.is_intact():
                print(f"[{timestamp()}] WARNING: Firewall table is missing or incomplete, rebuilding it.", file=sys.stderr)
                self.repair_needed = not self.nft.rebuild(db.get_active_bans())

            expired = db.get_expired_bans(time.time())
            if expired and self.nft.unban_ips([ip for ip, _ in expired]):
                for ip, expired_time in expired:
                    if db.try_remove_ban(ip, expired_time):
                        self.decision_log.log_unban(ip, time.time())

    def _unban_loop(self):
        unban_db = Database(self.db_path, dry_run=self.dry_run)
        try:
            while not self._shutdown_event.wait(self.unban_check_interval):
                if self.dry_run:
                    continue
                try:
                    self._maintain_bans(unban_db)
                except Exception as e:  # A single failure (e.g. a locked database) must not end this thread
                    print(f"[{timestamp()}] ERROR in ban maintenance: {e}", file=sys.stderr)
        finally:
            unban_db.close()

    def run(self) -> int:
        """Run until shutdown. Returns the process exit code."""
        if not self.dry_run and os.geteuid() != 0:
            print("libpcap-watch must be run as root to capture packets and manage nftables. Use --dry-run to test.",
                  file=sys.stderr)
            return 1

        # Existing bans need neither rules nor network, so they are enforced first
        if not self.dry_run:
            self._release_whitelisted()
            if not self.nft.rebuild(self.db.get_active_bans()):
                return 1

        num_rules = self.rules_engine.load()
        self._log(f"Loaded {num_rules} intrusion detection rules.", force=True)

        def handle_shutdown(signum, frame):
            self._shutdown_event.set()
            self._log("Shutdown signal received. Stopping gracefully.", force=True)

        signal.signal(signal.SIGTERM, handle_shutdown)
        signal.signal(signal.SIGINT, handle_shutdown)

        # Start unban thread
        unban_thread = threading.Thread(target=self._unban_loop, name="Unban", daemon=True)
        unban_thread.start()
        self.workers.append(unban_thread)

        # Start IPC Ping Listener. A dry run must not take over the socket of a running service.
        if not self.dry_run:
            socket_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "libpcap-watch.sock")
            start_ping_listener(socket_path, self._shutdown_event, self.health)

        try:
            capture_config = self._wait_for_network()
            if capture_config is None:
                return 0
            self.last_loop = time.monotonic()
            self._start_capture(capture_config)
            self._log("libpcap-watch engine active and processing packet queue...", force=True)
            return self._process_packets()
        finally:
            self._log("Shutting down workers...", force=True)
            self._shutdown_event.set()
            if self.sniffer:
                self.sniffer.stop_event.set()
            for worker in self.workers:
                worker.join(timeout=5)
            self.db.close()
            self.decision_log.shutdown()
            self._log("Shutdown complete.", force=True)

    def _process_packets(self) -> int:
        """Evaluate captured packets until shutdown (returns 0) or until a worker thread dies (returns 1)."""
        last_cleanup = last_address_check = time.time()
        max_window = self.rules_engine.max_window()

        while not self._shutdown_event.is_set():
            self.last_loop = time.monotonic()

            # Without its workers the daemon would look alive but protect nothing, so let systemd restart it
            dead = self._dead_workers()
            if dead and not self._shutdown_event.is_set():
                print(f"[{timestamp()}] CRITICAL: Exiting, thread stopped working: {', '.join(dead)}", file=sys.stderr)
                return 1

            try:
                # Pull packet event from queue: NOW EXPECTING 4 VALUES!
                src_ip, dport, scan_type, ts = self.packet_queue.get(timeout=self.poll_interval)

                matched = self.rules_engine.evaluate(dport, scan_type)
                if matched:
                    self._handle_matches(src_ip, dport, matched, ts)

            except queue.Empty:
                pass
            except Exception as e:
                print(f"[{timestamp()}] ERROR in packet processing loop: {e}", file=sys.stderr)

            # Periodically prune expired hit histories from memory to prevent RAM bloat
            if time.time() - last_cleanup > self.memory_prune_interval:
                self.hit_tracker.prune_expired(max_window)
                last_cleanup = time.time()

            if time.time() - last_address_check > self.unban_check_interval:
                if self.sniffer.lost_interfaces():
                    print(f"[{timestamp()}] CRITICAL: Exiting, the monitored interface has disappeared.", file=sys.stderr)
                    return 1
                self._follow_address_changes()
                last_address_check = time.time()
        return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="libpcap-watch - Network-level IPS")
    parser.add_argument("--dry-run", action="store_true", help="Simulate actions without touching nftables or SQLite")
    parser.add_argument("--silent", action="store_true", help="Suppress output except for alerts and errors")
    parser.add_argument("--config", help="Path to JSON configuration file (default: libpcap-config.json)")
    parser.add_argument("--check-config", action="store_true", help="Check the configuration and rules, then exit")
    parser.add_argument("--interface", action="append", help="Interface to monitor (can be repeated)")
    parser.add_argument("--dest-ip", action="append", help="Destination IP to monitor (can be repeated)")
    parser.add_argument("--all-destinations", action="store_true", help="Do not restrict destination IP")
    args = parser.parse_args()

    # systemd connects stdout to a pipe, where Python would otherwise hold log lines back until 8 KB are collected
    sys.stdout.reconfigure(line_buffering=True)

    try:
        if args.check_config:
            engine = NetworkRuleEngine(load_config(args.config)["rules_file"])
            print(f"Configuration is valid, {engine.load()} rules found.")
            sys.exit(0)
        sys.exit(NetWatch(args).run())
    except ConfigError as e:
        print(f"[{timestamp()}] CRITICAL: {e}", file=sys.stderr)
        sys.exit(1)
