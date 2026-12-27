#!/usr/bin/env python3
"""
libpcap-manage - advanced management for libpcap-watch bans.
Commands:
  list             List active network bans (next to expire first)
  sync             Compare database vs nftables sets, optionally repair
  stats            Show total network bans and dropped traffic statistics
  test <IP>        Check if an IP is currently banned at Layer 4
  unban <IP>       Remove a ban from the working DB and kernel sets
  history          Show network rule hits from the last N hours (default 3)
  ping             Verify that libpcap-watch is capturing and processing packets
  json             Print metrics as JSON
Exit codes: 0 = success, 1 = a problem was found or the command failed, 2 = invalid arguments
"""

import os
import sys
import math
import shutil
import signal
import socket
import sqlite3
import subprocess
import time
import argparse
import ipaddress
from datetime import datetime, timezone
import json

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(SCRIPT_DIR, "libpcap-watch.db")
HISTORY_DB_PATH = os.path.join(SCRIPT_DIR, "libpcap-watch-history.db")
SOCKET_PATH = os.path.join(SCRIPT_DIR, "libpcap-watch.sock")
NFT = shutil.which("nft") or "/usr/sbin/nft"  # /usr/sbin is often missing from PATH
SET_NAMES = ("pcap_banned_v4", "pcap_banned_v6")


class FirewallError(Exception):
    """nftables could not be read or changed."""


class TableMissingError(FirewallError):
    """The firewall table of libpcap-watch does not exist, so nothing is being blocked."""


def use_config(path):
    """Take the database paths from the daemon's config file, if there is one."""
    global DB_PATH, HISTORY_DB_PATH
    if not os.path.exists(path):
        return
    try:
        with open(path) as f:
            config = json.load(f)
        folder = os.path.dirname(os.path.abspath(path))  # Base for relative paths, absolute ones stay as they are
        DB_PATH = os.path.join(folder, config.get("db_path", DB_PATH))
        HISTORY_DB_PATH = os.path.join(folder, config.get("history_db_path", HISTORY_DB_PATH))
    except (OSError, ValueError, AttributeError, TypeError) as e:
        print(f"⚠️  Ignoring config file {path}: {e}", file=sys.stderr)


def format_duration(seconds):
    if seconds < 0:
        return "expired"
    if seconds == float("inf") or seconds == 0:
        return "permanent"
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    secs = int(seconds % 60)
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    if secs > 0 or not parts:
        parts.append(f"{secs}s")
    return " ".join(parts)


def run_nft(*args, script=None):
    """Run nft and return its output. Raises FirewallError instead of hiding a failure."""
    try:
        result = subprocess.run([NFT, *args], input=script, capture_output=True, text=True,
                                env={**os.environ, "LC_ALL": "C"})
    except OSError as e:
        raise FirewallError(f"cannot run nft: {e}")
    if result.returncode != 0:
        # nft repeats the whole failing command, which can hold thousands of IPs. The first line has the reason.
        reason = (result.stderr.strip() or "unknown nft error").splitlines()[0]
        raise (TableMissingError if "No such file or directory" in reason else FirewallError)(reason)
    return result.stdout


def read_firewall():
    """
    Return ({ip: (packets, bytes)}, (packets, bytes)): the banned IPs with their own counters, and everything
    the drop rules have blocked. Counters stay at zero on systems without per-IP counter support.
    """
    try:
        blocks = json.loads(run_nft("-j", "list", "table", "inet", "pcap_watch"))["nftables"]
    except (ValueError, KeyError) as e:
        raise FirewallError(f"unexpected nft output: {e}")

    def read_counter(holder):
        counter = holder.get("counter") or {}
        return counter.get("packets", 0), counter.get("bytes", 0)

    bans, dropped = {}, []
    for block in blocks:
        if block.get("set", {}).get("name") in SET_NAMES:
            for item in block["set"].get("elem", []):
                # Entries are plain strings, or wrapped in "elem" if they have a timer or a counter
                elem = item["elem"] if isinstance(item, dict) else {"val": item}
                bans[elem["val"]] = read_counter(elem)
        dropped += [read_counter(statement) for statement in block.get("rule", {}).get("expr", [])]
    return bans, (sum(packets for packets, _ in dropped), sum(size for _, size in dropped))


def element_command(action, elements):
    """Build nft commands for {ip: options}, one per set, so that any number of IPs is a single transaction."""
    script = ""
    for name in SET_NAMES:
        members = [ip + options for ip, options in elements.items() if (":" in ip) == (name == "pcap_banned_v6")]
        if members:
            script += f"{action} element inet pcap_watch {name} {{ {', '.join(members)} }}\n"
    return script


def unban_ips(ips):
    """Remove IPs from the kernel sets. Adding them first keeps the delete from failing for IPs that are not there."""
    elements = dict.fromkeys(ips, "")
    run_nft("-f", "-", script=element_command("add", elements) + element_command("delete", elements))


def get_active_bans(conn):
    """Return list of (ip, unban_time, rule_desc) for active network bans."""
    now = time.time()
    cur = conn.execute(
        "SELECT ip, unban_time, rule_desc FROM bans WHERE unban_time > ? ORDER BY unban_time ASC",
        (now,)
    )
    return cur.fetchall()


def cmd_json(conn):
    """Outputs raw JSON metrics for passive metrics polling."""
    metrics = {
        "active_bans": 0,
        "ipv4_bans": 0,
        "ipv6_bans": 0,
        "persistent_bans": 0,
        "ban_rate_24h": 0.0,
        "unban_rate_24h": 0.0,
        "net_growth_rate": 0.0,
        "total_historical_bans": 0
    }

    try:
        # 1. Fetch current database cache metrics
        bans = get_active_bans(conn)
        metrics["active_bans"] = len(bans)
        metrics["ipv4_bans"] = sum(1 for row in bans if ":" not in row[0])
        metrics["ipv6_bans"] = sum(1 for row in bans if ":" in row[0])
        metrics["persistent_bans"] = sum(1 for row in bans if row[1] == float("inf"))

        # 2. Fetch historical log metrics
        if os.path.exists(HISTORY_DB_PATH):
            with sqlite3.connect(HISTORY_DB_PATH) as h_conn:
                now_ts = time.time()
                day_ago = now_ts - 86400

                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND timestamp >= ?",
                    (day_ago,)
                )
                bans_per_hour = cur.fetchone()[0] / 24.0

                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'unban' AND timestamp >= ?",
                    (day_ago,)
                )
                unbans_per_hour = cur.fetchone()[0] / 24.0

                cur = h_conn.execute("SELECT COUNT(*) FROM decisions WHERE action = 'ban'")
                total_hist = cur.fetchone()[0]

                metrics["ban_rate_24h"] = round(bans_per_hour, 2)
                metrics["unban_rate_24h"] = round(unbans_per_hour, 2)
                metrics["net_growth_rate"] = round(bans_per_hour - unbans_per_hour, 2)
                metrics["total_historical_bans"] = total_hist

        # 3. Output strictly valid JSON
        print(json.dumps(metrics))

    except Exception as e:
        # Fallback to an error JSON
        print(json.dumps({"error": str(e)}))
        return 1


def cmd_list(conn):
    bans = get_active_bans(conn)
    line_width = 50

    if bans:
        ip_col = 20
        reason_col = 50
        remaining_col = 20
        header = f"{'IP':<{ip_col}} {'Remaining':<{remaining_col}} {'Network Detection Rule':<{reason_col}}"
        line_width = len(header)
        print(header)
        print("-" * line_width)

        now = time.time()
        for ip, unban_time, rule_desc in bans:
            remaining = unban_time - now if unban_time != float("inf") else float("inf")
            remaining_str = format_duration(remaining)
            if len(rule_desc) > reason_col - 2:
                rule_desc = rule_desc[:reason_col - 5] + "..."
            print(f"{ip:<{ip_col}} {remaining_str:<{remaining_col}} {rule_desc:<{reason_col}}")
    else:
        print("No active network bans currently in the working database.")

    ipv4_count = sum(1 for row in bans if ":" not in row[0])
    ipv6_count = sum(1 for row in bans if ":" in row[0])
    perm_count = sum(1 for row in bans if row[1] == float("inf"))

    bans_per_hour_24h = 0.0
    unbans_per_hour_24h = 0.0
    total_historical_bans = 0

    if os.path.exists(HISTORY_DB_PATH):
        try:
            with sqlite3.connect(HISTORY_DB_PATH) as h_conn:
                now_ts = time.time()
                day_ago = now_ts - 86400

                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND timestamp >= ?",
                    (day_ago,)
                )
                bans_per_hour_24h = cur.fetchone()[0] / 24.0

                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'unban' AND timestamp >= ?",
                    (day_ago,)
                )
                unbans_per_hour_24h = cur.fetchone()[0] / 24.0

                cur = h_conn.execute("SELECT COUNT(*) FROM decisions WHERE action = 'ban'")
                total_historical_bans = cur.fetchone()[0]
        except Exception:
            pass

    growth_rate = bans_per_hour_24h - unbans_per_hour_24h
    if growth_rate >= 20.0: trend_str = "▲▲▲"
    elif growth_rate >= 10.0: trend_str = "▴▴▴"
    elif growth_rate <= -20.0: trend_str = "▼▼▼"
    elif growth_rate <= -10.0: trend_str = "▾▾▾"
    else: trend_str = "---"

    print("-" * line_width)
    print("\n📊 Metrics:")
    print(f"  • All active bans:        {len(bans)}")
    print(f"  • IPv4 bans:              {ipv4_count}")
    print(f"  • IPv6 bans:              {ipv6_count}")
    print(f"  • Persistent bans:        {perm_count}")
    print(f"  • Ban Rate:               {bans_per_hour_24h:.2f}  /h (last 24 h)")
    print(f"  • Unban Rate:             {unbans_per_hour_24h:.2f}  /h (last 24 h)")
    print(f"  • Net Growth Rate:        {growth_rate:+.2f} /h (   {trend_str}   )")
    print(f"  • All bans ever issued:   {total_historical_bans}\n")
    print("-" * line_width)
    print()


def cmd_sync(conn, repair=False):
    """Check consistency between working memory cache DB and kernel nftables sets."""
    # The daemon writes to the database first, so reading it last keeps a brand-new ban from looking like an orphan
    kernel_ips = set(read_firewall()[0])
    db_bans = dict(conn.execute("SELECT ip, unban_time FROM bans"))
    now = time.time()

    missing_in_nft = sorted(ip for ip, unban_time in db_bans.items() if unban_time > now and ip not in kernel_ips)
    orphan_in_nft = sorted(kernel_ips - set(db_bans))  # Expired rows still count, the daemon removes those itself

    if not missing_in_nft and not orphan_in_nft:
        print(f"✅ Cache Database and kernel nftables sets are completely synchronized ({len(kernel_ips)} bans).")
        return 0

    if missing_in_nft:
        print(f"⚠️  IPs tracked in database cache but dropped out of kernel firewall ({len(missing_in_nft)}):")
        for ip in missing_in_nft:
            print(f"   {ip}")
        if repair:
            print("Injecting missing rules into kernel routing tree...")
            timers = {}
            for ip in missing_in_nft:
                remaining = db_bans[ip] - time.time()
                if remaining == float("inf"):
                    timers[ip] = ""
                else:  # nft rejects very large second counts, so days are split off
                    seconds = max(1, math.ceil(remaining))
                    timers[ip] = f" timeout {seconds // 86400}d{seconds % 86400}s"
            run_nft("-f", "-", script=element_command("add", timers))
            for ip in missing_in_nft:
                print(f"   ➕ Remounted {ip} (Remaining: {format_duration(db_bans[ip] - time.time())})")

    if orphan_in_nft:
        print(f"⚠️  Orphan blocks inside kernel sets missing from tracking database ({len(orphan_in_nft)}):")
        for ip in orphan_in_nft:
            print(f"   {ip}")
        if repair:
            print("Flushing orphan definitions out of firewall tables...")
            unban_ips(orphan_in_nft)
            for ip in orphan_in_nft:
                print(f"   🗑️  Evicted {ip}")

    if not repair:
        print("Execute with --repair to automatically fix.")
        return 1
    return 0


def cmd_stats(conn, top_n=10):
    bans = get_active_bans(conn)
    print(f"Active tracking elements in database cache: {len(bans)}")

    kernel_bans, (total_packets, total_bytes) = read_firewall()
    all_counters = {ip: counter for ip, counter in kernel_bans.items() if counter[0]}
    print(f"Active bans in the kernel firewall:         {len(kernel_bans)}")
    print(f"Total dropped attack packets: {total_packets}")
    print(f"Total network bandwidth saved: {total_bytes} bytes")
    print("Traffic is counted since libpcap-watch was last started.")

    if all_counters:
        print(f"\nTop {top_n} Attack Vectors by Bandwidth Footprint:")
        print(f"   {'Target IP':<20} {'Packets Dropped':<18} {'Bytes Shunted':<15}")
        print("   " + "-" * 55)
        sorted_by_bytes = sorted(all_counters.items(), key=lambda x: x[1][1], reverse=True)[:top_n]
        for ip, (pkt, byt) in sorted_by_bytes:
            print(f"   {ip:<20} {pkt:<18} {byt:<15}")

        print(f"\nTop {top_n} Attack Vectors by Packet Flood Intensity:")
        print(f"   {'Target IP':<20} {'Packets Dropped':<18} {'Bytes Shunted':<15}")
        print("   " + "-" * 55)
        sorted_by_packets = sorted(all_counters.items(), key=lambda x: x[1][0], reverse=True)[:top_n]
        for ip, (pkt, byt) in sorted_by_packets:
            print(f"   {ip:<20} {pkt:<18} {byt:<15}")


def cmd_test(conn, ip):
    now = time.time()
    cur = conn.execute("SELECT unban_time, rule_desc FROM bans WHERE ip = ? AND unban_time > ?",
                       (ip, now))
    row = cur.fetchone()
    if row:
        unban_time, reason = row
        remaining = unban_time - now if unban_time != float("inf") else float("inf")
        print(f"📋 Cache Tracking State: BANNED")
        print(f"   IDS Signature Trigger: {reason}")
        print(f"   Time Remaining:        {format_duration(remaining)}")
    else:
        print("📋 Cache Tracking State: Neutral (Clean or Expired)")

    kernel_bans, _ = read_firewall()
    if ip in kernel_bans:
        pkt, byt = kernel_bans[ip]
        print(f"🔒 Kernel Set Engine:   BLOCKED ({pkt} packets, {byt} bytes dropped at ingress)")
    else:
        print(f"🔓 Kernel Set Engine:   PASSING TRAFFIC")


def cmd_unban(conn, ip):
    try:
        in_kernel = ip in read_firewall()[0]
    except TableMissingError:  # Nothing is blocked, but the database would restore the ban later
        in_kernel = False
    in_database = conn.execute("DELETE FROM bans WHERE ip = ?", (ip,)).rowcount > 0
    if not in_kernel and not in_database:
        print(f"❌ Target IP {ip} is not marked as banned inside the working engine.")
        return 1
    try:
        if in_kernel:
            unban_ips([ip])
    except FirewallError:
        conn.rollback()  # Still blocked by the kernel, so the database has to keep the ban
        raise
    conn.commit()
    log_manual_unban(ip)
    if in_kernel:
        print(f"✅ IP {ip} unblocked successfully (kernel structure entry evicted).")
    else:
        print(f"✅ Evicted IP from local engine cache. It was not blocked by the kernel firewall.")
    return 0


def log_manual_unban(ip):
    if not os.path.exists(HISTORY_DB_PATH):  # History is disabled
        return
    try:
        with sqlite3.connect(HISTORY_DB_PATH) as h_conn:
            h_conn.execute("INSERT INTO decisions (ip, action, rule_desc, duration, timestamp) VALUES (?, 'unban', ?, 0, ?)",
                           (ip, "manual unban", time.time()))
    except sqlite3.Error as e:
        print(f"⚠️  Could not add the unban to the history: {e}", file=sys.stderr)


def cmd_history(hours=3.0):
    if not os.path.exists(HISTORY_DB_PATH):
        print(f"❌ Historical log repository database not found at {HISTORY_DB_PATH}.")
        return 1

    conn = sqlite3.connect(HISTORY_DB_PATH)
    now = time.time()
    cutoff_timestamp = now - (hours * 3600)

    try:
        cur = conn.execute(
            "SELECT ip, action, rule_desc, duration, timestamp FROM decisions WHERE timestamp >= ? ORDER BY timestamp DESC",
            (cutoff_timestamp,)
        )
        rows = cur.fetchall()
    except sqlite3.OperationalError as e:
        print(f"❌ Error extracting telemetry from historical table structures: {e}")
        return 1
    finally:
        conn.close()

    if not rows:
        print(f"No firewall telemetry logs recorded within the last {hours} hour analysis window.")
        return

    print(f"Network Telemetry Logs (Last {hours} Hours, Newest First. Count: {len(rows)}):")
    print(f"{'Event Timestamp':<22} {'Target Source IP':<20} {'Action':<8} {'Assigned Dur':<14} {'IDS Signature'}")
    print("-" * 95)
    for ip, action, rule_desc, duration, ts in rows:
        time_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        dur_str = format_duration(duration) if action == "ban" else "-"
        desc = rule_desc
        if len(desc) > 30:
            desc = desc[:27] + "..."
        print(f"{time_str:<22} {ip:<20} {action.upper():<8} {dur_str:<14} {desc}")


def cmd_ping():
    if not os.path.exists(SOCKET_PATH):
        print("❌ IPC communication socket missing. Is the core libpcap-watch process running?")
        return 1
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5.0)
            client.connect(SOCKET_PATH)
            client.sendall(b"ping")
            response = client.recv(1024).decode("utf-8").strip()
    except socket.timeout:
        print("❌ Interface communication timeout. The packet handler loop may be starved or blocked.")
        return 1
    except OSError as e:
        print(f"❌ Failed to reach socket handle payload context: {e}")
        return 1
    if response != "pong!":
        print(f"⚠️  libpcap-watch is running, but not working: {response or 'no answer'}")
        return 1
    print("🏓 pong! (Core sniffing engine is active and processing packets via BPF loop)")
    return 0


def ip_argument(text):
    try:
        return str(ipaddress.ip_address(text))  # Same spelling as in the database, which matters for IPv6
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a valid IP address")


def main():
    parser = argparse.ArgumentParser(description="Manage libpcap-watch network engine states")
    parser.add_argument("--config", default=os.path.join(SCRIPT_DIR, "libpcap-config.json"),
                        help="Path to the daemon's JSON configuration file")
    sub = parser.add_subparsers(dest="command", help="Command execution vector")

    sub.add_parser("list", help="List active network engine bans (next to expire first)")

    sync_parser = sub.add_parser("sync", help="Check memory cache DB vs engine netfilter consistency")
    sync_parser.add_argument("--repair", action="store_true", help="Repair any localized sync breaks")

    stats_parser = sub.add_parser("stats", help="Show system wide shunted traffic telemetry metrics")
    stats_parser.add_argument("--top", type=int, default=10, help="Analysis truncation threshold (default: 10)")

    test_parser = sub.add_parser("test", help="Check tracking attributes for a target IP")
    test_parser.add_argument("ip", type=ip_argument, help="Target string representation IP")

    unban_parser = sub.add_parser("unban", help="Force clear an engine block restriction")
    unban_parser.add_argument("ip", type=ip_argument, help="Target string representation IP")

    hist_parser = sub.add_parser("history", help="Extract raw telemetry from historical log engines")
    hist_parser.add_argument("--hours", type=float, default=3.0, help="Telemetry time parsing constraint (default: 3)")

    sub.add_parser("ping", help="Verify that packets are being captured and processed")
    sub.add_parser("json", help="Dump raw JSON metrics")

    args = parser.parse_args()

    # End quietly when piped into a command like 'head', but never interrupt a command that changes something
    if args.command not in ("ping", "unban") and not getattr(args, "repair", False):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)

    if args.command == "ping":
        sys.exit(cmd_ping())

    use_config(args.config)

    if not os.path.exists(DB_PATH):
        print(f"Working database cache file missing at {DB_PATH}. Ensure the core daemon is deployed.")
        sys.exit(1)

    if args.command in ("sync", "unban", "test", "stats") and os.geteuid() != 0:
        print("Elevated network access required for kernel netfilter operations. Execute via sudo.")
        sys.exit(1)

    conn = sqlite3.connect(DB_PATH)
    result = 0

    try:
        if args.command == "list" or args.command is None:
            result = cmd_list(conn)
        elif args.command == "sync":
            result = cmd_sync(conn, repair=args.repair)
        elif args.command == "stats":
            result = cmd_stats(conn, top_n=args.top)
        elif args.command == "test":
            result = cmd_test(conn, args.ip)
        elif args.command == "unban":
            result = cmd_unban(conn, args.ip)
        elif args.command == "history":
            result = cmd_history(hours=args.hours)
        elif args.command == "json":
            result = cmd_json(conn)
    except TableMissingError:
        print("❌ The firewall table is missing, so no ban is being enforced. A running libpcap-watch restores it "
              "within a minute. Otherwise start the service.")
        result = 1
    except FirewallError as e:
        print(f"❌ nftables error: {e}")
        result = 1
    finally:
        conn.close()
    sys.exit(result or 0)


if __name__ == "__main__":
    main()
