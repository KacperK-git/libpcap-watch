#!/usr/bin/env python3
"""
Tests for libpcap-watch and its management CLI:

    sudo python3 tests/test_libpcap_watch.py

They use real nftables, but only inside a throwaway network namespace that the script creates for itself,
so the live firewall, service and databases are never touched. The whole daemon is also tested with real packets
on a virtual network cable. Single groups can be started by name, also side by side: ... DaemonTest
"""
import argparse, contextlib, ctypes, ctypes.util, fcntl, importlib.util, io, itertools, json, math, os, queue, random, shutil, signal, socket
import sqlite3, struct, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    for folder in (HERE, os.path.dirname(HERE)):
        path = os.path.join(folder, name)
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location(name[:-3].replace("-", "_"), path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            return module
    sys.exit(f"{name} not found next to this test")


W = load("libpcap-watch.py")
MANAGE = os.path.join(os.path.dirname(W.__file__), "libpcap-manage.py")
YEAR = 365 * 86400
LEGACY_TABLE = """
add table inet pcap_watch
add set inet pcap_watch pcap_banned_v4 { type ipv4_addr; flags timeout; }
add set inet pcap_watch pcap_banned_v6 { type ipv6_addr; flags timeout; }
add chain inet pcap_watch input_guard { type filter hook input priority -10; policy accept; }
add chain inet pcap_watch forward_guard { type filter hook forward priority -10; policy accept; }
add rule inet pcap_watch input_guard ip saddr @pcap_banned_v4 counter drop
add rule inet pcap_watch forward_guard ip saddr @pcap_banned_v4 counter drop
"""


def tcp_packet(source, target, flags, port=23, sport=40000, sequence=1):
    """A packet as the capture receives it: IP header and TCP header"""
    tcp = struct.pack("!HHIIHHHH", sport, port, sequence, 0, (5 << 12) | flags, 64240, 0, 0)
    if ":" in target:
        return struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + socket.inet_pton(socket.AF_INET6, source) + socket.inet_pton(socket.AF_INET6, target) + tcp
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + socket.inet_aton(source) + socket.inet_aton(target) + tcp


def nft(script):
    subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True, capture_output=True)


def write_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f)


def kernel(version=4):
    """{ip: seconds of its kernel timer, or None if permanent}"""
    r = subprocess.run(["nft", "-j", "list", "set", "inet", "pcap_watch", f"pcap_banned_v{version}"],
                       capture_output=True, text=True)
    if r.returncode:
        return {}
    items = [e for b in json.loads(r.stdout)["nftables"] for e in b.get("set", {}).get("elem", [])]
    items = [e["elem"] if isinstance(e, dict) else {"val": e} for e in items]
    return {e["val"]: e.get("timeout") for e in items}


def ip(*args, pid=None):
    subprocess.run((["nsenter", "-t", str(pid), "-n"] if pid else []) + ["ip", *args], check=True, capture_output=True)


def add_host(test, name, network):
    """Connect a second machine (a namespace of its own) by virtual cable. This side is .1, the other side .2"""
    host = subprocess.Popen(["unshare", "-n", "sleep", "60"])
    test.addCleanup(host.wait)
    test.addCleanup(host.kill)
    while os.readlink(f"/proc/{host.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
        time.sleep(0.01)
    ip("link", "add", name, "type", "veth", "peer", "name", "uplink")
    test.addCleanup(lambda: subprocess.run(["ip", "link", "del", name], capture_output=True))
    ip("link", "set", "uplink", "netns", str(host.pid))
    ip("addr", "add", f"{network}.1/24", "dev", name)
    ip("link", "set", name, "up")
    ip("addr", "add", f"{network}.2/24", "dev", "uplink", pid=host.pid)
    ip("link", "set", "uplink", "up", pid=host.pid)
    ip("route", "add", "default", "via", f"{network}.1", pid=host.pid)
    return host.pid


def wait_for(condition, seconds=10):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


class FirewallTest(unittest.TestCase):
    def setUp(self):
        subprocess.run(["nft", "flush", "ruleset"], check=True)
        self.log = io.StringIO()
        for redirect in (contextlib.redirect_stdout(self.log), contextlib.redirect_stderr(self.log)):
            redirect.__enter__()
            self.addCleanup(redirect.__exit__, None, None, None)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        rules = [{"type": "honeypot_port", "ports": [23], "threshold": 1, "window": 60, "ban_duration": 3600, "description": "trap"},
                 {"type": "honeypot_port", "ports": [24], "threshold": 1, "window": 60, "ban_duration": 0, "description": "forever"},
                 {"type": "port_rate", "ports": [22], "threshold": 10, "window": 60, "ban_duration": 3600, "description": "ssh"},
                 {"type": "port_scan", "threshold": 5, "window": 15, "ban_duration": 3600, "description": "scan"},
                 {"type": "stealth_anomaly", "threshold": 1, "window": 60, "ban_duration": 3600, "description": "stealth"}]
        config = {"interfaces": ["lo"], "destination_ips": ["203.0.113.5"], "unban_check_interval": 0.1,
                  "rescue_ports": ["22/tcp", "2222/tcp", "51820/udp"]}
        for key, name in (("db_path", "a.db"), ("history_db_path", "h.db"), ("rules_file", "r.json")):
            config[key] = os.path.join(self.tmp.name, name)
        write_json(config["rules_file"], rules)
        write_json(self.tmp.name + "/c.json", config)
        self.watch = W.NetWatch(argparse.Namespace(dry_run=False, silent=False, config=self.tmp.name + "/c.json",
                                                   interface=None, dest_ip=None, all_destinations=False))
        self.watch.rules_engine.load()
        self.connections = itertools.count()
        self.addCleanup(self.watch.decision_log.shutdown)
        self.db = self.watch.db
        self.addCleanup(self.db.close)

    def history(self, query):
        self.watch.decision_log.shutdown()
        with contextlib.closing(sqlite3.connect(self.tmp.name + "/h.db")) as history:
            return history.execute(query).fetchall()

    def hit(self, ip, port=23, scan_type="syn_scan", connection=None):
        """One packet. It belongs to a new connection attempt, unless another one is given."""
        self.watch._handle_matches(ip, port, connection or (next(self.connections), port, 1),
                                   self.watch.rules_engine.evaluate(port, scan_type), time.time())

    def banned(self, ip):
        in_database, in_kernel = self.db.get_ban(ip) is not None, ip in kernel()
        self.assertEqual(in_database, in_kernel)
        return in_kernel

    def test_restore_cleans_up_table_of_older_version(self):
        now = time.time()
        self.db.add_ban("198.51.100.1", now + 500, "timed")
        self.db.add_ban("198.51.100.2", math.inf, "permanent")
        self.db.add_ban("198.51.100.3", now - 5, "expired")
        self.db.add_ban("2001:db8::1", now + 500, "v6")
        nft(LEGACY_TABLE + "add element inet pcap_watch pcap_banned_v4 { 198.51.100.1, 198.51.100.3, 198.51.100.99 }")
        self.assertIsNone(kernel()["198.51.100.1"])  # The old bug: a timed ban without a kernel timer
        self.assertTrue(self.watch.nft.rebuild(self.db.get_active_bans()))
        bans = kernel()
        self.assertEqual(set(bans), {"198.51.100.1", "198.51.100.2"})
        self.assertAlmostEqual(bans["198.51.100.1"], 500, delta=2)
        self.assertIsNone(bans["198.51.100.2"])
        self.assertEqual(set(kernel(6)), {"2001:db8::1"})

    def test_restore_survives_unusual_rows(self):
        rows = [("198.51.100.1", time.time() + 10 * YEAR), ("not-an-ip", math.inf), ("198.51.100.2", time.time() + 0.01)]
        self.assertTrue(self.watch.nft.rebuild(rows))
        self.assertAlmostEqual(kernel()["198.51.100.1"], 10 * YEAR, delta=2)

    def test_restore_of_25000_bans_is_fast(self):
        rows = [(f"100.{64 + (i >> 16)}.{i >> 8 & 255}.{i & 255}", time.time() + 7776000) for i in range(25000)]
        started = time.time()
        self.assertTrue(self.watch.nft.rebuild(rows))
        self.assertLess(time.time() - started, 10)
        self.assertEqual(len(kernel()), 25000)

    def test_older_nft_without_counters(self):
        real = W.NftablesManager._nft
        with mock.patch.object(W.NftablesManager, "_nft", staticmethod(lambda s: "syntax error" if "counter;" in s else real(s))):
            self.assertTrue(self.watch.nft.rebuild([("198.51.100.1", math.inf)]))
        self.assertIn("198.51.100.1", kernel())

    def test_nft_unavailable(self):
        with mock.patch.object(W.subprocess, "run", side_effect=FileNotFoundError("nft")):
            self.assertFalse(self.watch.nft.rebuild([]))
            self.assertFalse(self.watch.nft.ban_ip("198.51.100.1", 60))

    def test_ban_replaces_leftover_entry(self):
        self.watch.nft.rebuild([])
        nft("add element inet pcap_watch pcap_banned_v4 { 198.51.100.1 timeout 2s, 198.51.100.2 }")
        self.hit("198.51.100.1"), self.hit("198.51.100.2"), self.hit("198.51.100.3", 24)
        self.assertEqual(kernel(), {"198.51.100.1": 3600, "198.51.100.2": 3600, "198.51.100.3": None})

    def test_expired_row_does_not_block_new_ban(self):
        self.watch.nft.rebuild([])
        self.db.add_ban("198.51.100.1", time.time() - 5, "old")
        self.hit("198.51.100.1")
        self.assertIn("198.51.100.1", kernel())
        self.assertGreater(self.db.get_ban("198.51.100.1")[0], time.time() + 3000)

    def test_recovers_when_another_tool_flushes_the_ruleset(self):
        self.watch.nft.rebuild([])
        self.hit("198.51.100.1")
        subprocess.run(["nft", "flush", "ruleset"], check=True)
        self.hit("198.51.100.2")  # Fails in the kernel, must be retried
        self.assertTrue(self.watch.repair_needed)
        self.watch._maintain_bans(self.db)
        self.assertEqual(set(kernel()), {"198.51.100.1", "198.51.100.2"})
        self.assertFalse(self.watch.repair_needed)
        subprocess.run(["nft", "flush", "ruleset"], check=True)
        self.watch._maintain_bans(self.db)  # Noticed without any new ban
        self.assertEqual(set(kernel()), {"198.51.100.1", "198.51.100.2"})
        nft("flush chain inet pcap_watch input_guard")  # The sets still exist, but nothing uses them
        self.assertTrue(self.watch.nft.is_intact())
        self.watch.nft.last_full_check -= 3601
        self.assertFalse(self.watch.nft.is_intact())

    def test_healthy_table_is_left_alone(self):
        self.watch.nft.rebuild([])
        with mock.patch.object(W.NftablesManager, "rebuild") as rebuild:
            self.watch._maintain_bans(self.db)
        rebuild.assert_not_called()

    def test_expiry(self):
        self.watch.nft.rebuild([])
        nft("add element inet pcap_watch pcap_banned_v4 { 198.51.100.1 }")  # .2 is already gone from the kernel
        for ip in ("198.51.100.1", "198.51.100.2", "2001:db8::1"):
            self.db.add_ban(ip, time.time() - 1, "old")
        self.hit("198.51.100.3")
        self.watch._maintain_bans(self.db)
        self.assertEqual(set(kernel()), {"198.51.100.3"})
        self.assertEqual(self.db.get_expired_bans(time.time()), [])
        rows = self.history("SELECT action, COUNT(*) FROM decisions GROUP BY action")
        self.assertEqual(dict(rows), {"ban": 1, "unban": 3})

    def test_expiry_of_many_bans_is_fast(self):
        self.watch.nft.rebuild([])
        started = time.time()
        self.assertTrue(self.watch.nft.unban_ips([f"100.64.{i >> 8}.{i & 255}" for i in range(5000)]))
        self.assertLess(time.time() - started, 10)

    def test_failed_expiry_keeps_the_row_for_the_next_try(self):
        self.watch.nft.rebuild([])
        self.db.add_ban("198.51.100.1", time.time() - 1, "old")
        with mock.patch.object(W.NftablesManager, "_nft", staticmethod(lambda s: "busy")):
            self.watch._maintain_bans(self.db)
        self.assertEqual(len(self.db.get_expired_bans(time.time())), 1)

    def test_unban_thread_survives_errors(self):
        self.watch.nft.rebuild([])
        self.db.add_ban("198.51.100.1", time.time() - 1, "old")
        real, calls = W.Database.get_expired_bans, []

        def flaky(db, now):
            calls.append(1)
            if len(calls) == 1:
                raise sqlite3.OperationalError("database is locked")
            return real(db, now)

        with mock.patch.object(W.Database, "get_expired_bans", flaky):
            thread = threading.Thread(target=self.watch._unban_loop, daemon=True)
            thread.start()
            time.sleep(1)
            self.assertTrue(thread.is_alive())
            self.watch._shutdown_event.set()
            thread.join(5)
        self.assertEqual(self.db.get_expired_bans(time.time()), [])

    def test_new_ban_during_expiry_is_not_lost(self):
        """The IP comes back at the exact moment its old ban is being removed."""
        self.watch.nft.rebuild([])
        self.db.add_ban("198.51.100.1", time.time() - 1, "old")
        real, removing = W.NftablesManager.unban_ips, threading.Event()

        def slow(nft_manager, ips):
            removing.set()
            time.sleep(0.5)
            return real(nft_manager, ips)

        def maintain():
            db = W.Database(self.watch.db_path)
            self.watch._maintain_bans(db)
            db.close()

        with mock.patch.object(W.NftablesManager, "unban_ips", slow):
            thread = threading.Thread(target=maintain)
            thread.start()
            removing.wait(5)
            self.hit("198.51.100.1")
            thread.join(5)
        self.assertIsNotNone(self.db.get_ban("198.51.100.1"))
        self.assertIn("198.51.100.1", kernel())

    def test_replies_pass_but_banned_hosts_cannot_connect(self):
        loopback_up()
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("0.0.0.0", 0))
        server.listen(5)

        def connect(source, target):
            with socket.socket() as client:
                client.settimeout(1)
                client.bind((source, 0))
                return client.connect_ex((target, server.getsockname()[1])) == 0
        nft(LEGACY_TABLE + "add element inet pcap_watch pcap_banned_v4 { 127.0.0.2 }")
        self.assertFalse(connect("127.0.0.1", "127.0.0.2"))  # The old problem: this server loses the banned service
        self.watch.nft.rebuild([("127.0.0.2", time.time() + 600)])
        self.assertTrue(connect("127.0.0.1", "127.0.0.2"))
        self.assertFalse(connect("127.0.0.2", "127.0.0.1"))
        self.assertTrue(connect("127.0.0.3", "127.0.0.1"))
        listing = subprocess.run(["nft", "list", "set", "inet", "pcap_watch", "pcap_banned_v4"], capture_output=True, text=True).stdout
        self.assertRegex(listing, r"127\.0\.0\.2 .*counter packets [1-9]")

    def test_containers_keep_their_dns_server(self):
        """container 10.9.1.2 <-> this namespace (forwarding) <-> DNS server 10.9.2.2, over TCP 443 (DoH) and UDP 53"""
        if not shutil.which("ip") or not shutil.which("nsenter"):
            self.skipTest("needs iproute2 and nsenter")
        with open("/proc/sys/net/ipv4/ip_forward", "w") as f:  # Applies to this namespace only
            f.write("1")
        hosts = {"container": add_host(self, "test1", "10.9.1"), "dns": add_host(self, "test2", "10.9.2")}
        serve = ("import socket, threading\nt = socket.socket(); t.bind(('', 443)); t.listen(9)\n"
                 "threading.Thread(target=lambda: [t.accept()[0].sendall(b'ok') for _ in iter(int, 1)], daemon=True).start()\n"
                 "u = socket.socket(type=socket.SOCK_DGRAM); u.bind(('', 53))\nprint('up', flush=True)\n"
                 "while True: u.sendto(b'ok', u.recvfrom(99)[1])")
        for pid in hosts.values():
            server = subprocess.Popen(["nsenter", "-t", str(pid), "-n", sys.executable, "-c", serve], stdout=subprocess.PIPE)
            self.addCleanup(server.stdout.close)
            self.addCleanup(server.wait)
            self.addCleanup(server.kill)
            server.stdout.readline()

        def reach(source, target):
            ask = (f"import socket\nfor kind, port in ((socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 53)):\n"
                   f"    s = socket.socket(type=kind); s.settimeout(1)\n"
                   f"    try: s.connect(('{target}', port)); s.send(b'q'); print(s.recv(9).decode())\n"
                   f"    except OSError: print('blocked')")
            return subprocess.run(["nsenter", "-t", str(hosts[source]), "-n", sys.executable, "-c", ask], capture_output=True, text=True).stdout.split()
        self.assertEqual(reach("container", "10.9.2.2"), ["ok", "ok"])
        nft(LEGACY_TABLE + "add element inet pcap_watch pcap_banned_v4 { 10.9.2.2 }")
        self.assertEqual(reach("container", "10.9.2.2"), ["blocked", "blocked"])  # The old problem
        self.watch.nft.rebuild([("10.9.2.2", time.time() + 600)])
        self.assertEqual(reach("container", "10.9.2.2"), ["ok", "ok"])
        self.assertEqual(reach("dns", "10.9.1.2"), ["blocked", "blocked"])
        self.assertLessEqual({"10.9.1.1", "10.9.2.1"}, W.get_protected_ips())

    def test_important_addresses_are_never_banned(self):
        self.watch.nft.rebuild([])
        self.watch.protected_ips.add("203.0.113.5")  # Stands for this server's own address
        for ip in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "203.0.113.5", "10.1.1.7"):
            self.hit(ip)
            self.hit(ip, 80, "stealth_anomaly")
        self.assertEqual((kernel(), kernel(6), self.db.get_active_bans()), ({}, {}, []))

    def sniffer(self, size=0):
        return W.PacketSniffer(W.CaptureConfig(["lo"], ["203.0.113.5"]), queue.Queue(size), threading.Event(), self.watch.ignored)

    def test_packets_are_read_correctly(self):
        sniffer = self.sniffer()
        for source, target in (("198.51.100.1", "203.0.113.5"), ("2001:db8::1", "2001:db8::5")):
            sniffer._handle_packet(tcp_packet(source, target, 0x002, 443, 51000, 77))
            self.assertEqual(sniffer.packet_queue.get_nowait()[:4], (source, 443, "syn_scan", (51000, 443, 77)))
        options = tcp_packet("198.51.100.1", "203.0.113.5", 0x002, 443, 51000, 77)
        options = b"\x4f" + options[1:20] + b"\x01" * 40 + options[20:]  # The longest possible IP header
        sniffer._handle_packet(options[:W.SNAPLEN])
        self.assertEqual(sniffer.packet_queue.get_nowait()[:4], ("198.51.100.1", 443, "syn_scan", (51000, 443, 77)))

    def test_broken_packets(self):
        sniffer = self.sniffer()
        ipv4, ipv6 = tcp_packet("198.51.100.1", "203.0.113.5", 0x002), tcp_packet("2001:db8::1", "2001:db8::5", 0x002)
        for packet in (ipv4, ipv6, *(bytes([start]) + ipv4[1:] for start in range(0x40, 0x45))):  # 0x40: header length 0
            for length in range(1, len(packet) - 6):  # Ends before the flags. Must not crash the capture
                sniffer._handle_packet(packet[:length])
        self.assertTrue(sniffer.packet_queue.empty())
        # 'nmap -f' hides the flags by splitting the packet after the ports. The network card fills the gap with zeros
        sniffer._handle_packet(ipv4[:28] + bytes(18))
        self.assertEqual(sniffer.packet_queue.get_nowait()[:3], ("198.51.100.1", 23, "stealth_anomaly"))

    def test_only_real_anomalies_are_stealth_scans(self):
        sniffer = self.sniffer()

        def classify(flags):
            sniffer._handle_packet(tcp_packet("198.51.100.1", "203.0.113.5", flags, 443))
            return None if sniffer.packet_queue.empty() else sniffer.packet_queue.get_nowait()[2]
        for flags in (0x002, 0x0C2, 0x1C2):  # Plain SYN, classic ECN, Accurate ECN
            self.assertEqual(classify(flags), "syn_scan", hex(flags))
        for flags in (0x000, 0x001, 0x029, 0x003, 0x02A):  # NULL, FIN, XMAS, SYN-FIN, SYN+PSH+URG
            self.assertEqual(classify(flags), "stealth_anomaly", hex(flags))
        for flags in (0x010, 0x012, 0x018, 0x011, 0x004, 0x014, 0x052):  # A normal connection. Counts as nothing, even if the filter fails
            self.assertIsNone(classify(flags), hex(flags))

    def test_no_capture_without_the_filter(self):
        sniffer = self.sniffer()
        with mock.patch.object(ctypes.util, "find_library", return_value=None), mock.patch.object(W.socket, "socket") as opened:
            sniffer.run()
        opened.assert_not_called()
        self.assertIn("CRITICAL: Cannot capture packets: libpcap is not installed", self.log.getvalue())
        with self.assertRaisesRegex(W.CaptureError, "rejects the packet filter"):
            W.compile_filter("dst host nonsense(")

    def test_full_queue_does_not_block_the_capture(self):
        sniffer = self.sniffer(size=1)
        for _ in range(3):
            sniffer._handle_packet(tcp_packet("198.51.100.1", "203.0.113.5", 0x002, 443))
        self.assertEqual(sniffer.dropped, 2)
        self.assertIn("queue is full", self.log.getvalue())

    def test_flood_from_a_banned_ip_is_skipped_early(self):
        self.watch.nft.rebuild([])
        self.hit("198.51.100.1"), self.hit("198.51.100.1")
        sniffer = self.sniffer()
        for source in ("198.51.100.1", "198.51.100.2"):
            sniffer._handle_packet(tcp_packet(source, "203.0.113.5", 0x002))
        self.assertEqual((sniffer.packet_queue.get_nowait()[0], sniffer.packet_queue.empty()), ("198.51.100.2", True))
        self.watch.ignored["198.51.100.1"] = time.monotonic() - 1  # Only for a few seconds
        sniffer._handle_packet(tcp_packet("198.51.100.1", "203.0.113.5", 0x002))
        self.assertEqual(sniffer.packet_queue.get_nowait()[0], "198.51.100.1")
        self.watch.ignored.update((str(i), 0) for i in range(20000))
        self.hit("198.51.100.1")
        self.assertEqual(list(self.watch.ignored), ["198.51.100.1"])  # Does not grow forever

    def test_repeated_syn_is_one_attempt(self):
        """A connection on a bad line. The kernel of the client sends the same SYN again and again"""
        self.watch.nft.rebuild([])
        for attempt in range(9):
            for _ in range(6):
                self.hit("198.51.100.1", 22, connection=(50000 + attempt, 22, attempt))
        self.assertFalse(self.banned("198.51.100.1"))
        self.hit("198.51.100.1", 22)
        self.assertTrue(self.banned("198.51.100.1"))

    def test_using_real_services_is_no_port_scan(self):
        self.watch.nft.rebuild([])
        self.watch.rules_engine.service_ports = {25, 143, 465, 587, 993, 995}
        for port in (25, 143, 465, 587, 993, 995, 1, 2, 3, 4):
            self.hit("198.51.100.1", port)
        self.assertFalse(self.banned("198.51.100.1"))
        self.hit("198.51.100.1", 5)
        self.assertTrue(self.banned("198.51.100.1"))

    def test_service_ports(self):
        loopback_up()
        for address, port in (("0.0.0.0", 23), ("127.0.0.1", 24), ("0.0.0.0", 8080)):
            server = socket.socket()
            self.addCleanup(server.close)
            server.bind((address, port))
            server.listen()
        for _ in range(2):
            self.watch.rules_engine.update_service_ports()
        self.assertEqual(self.watch.rules_engine.service_ports, {23, 8080})
        self.assertEqual(self.log.getvalue().count("WARNING: A service of this host uses trap port"), 1)
        self.assertIn("uses trap port 23", self.log.getvalue())

    def test_forged_flood_is_limited(self):
        self.watch.nft.rebuild([])
        with mock.patch.object(W.NftablesManager, "ban_ip", return_value=True):
            for i in range(300):
                self.hit(f"198.51.{i >> 8}.{i & 255}")
            self.assertEqual(len(self.db.get_active_bans()), 100)
            self.assertEqual(self.log.getvalue().count("New bans are paused"), 1)
            for _ in range(95):  # Somebody who goes on meanwhile cannot fill the memory
                self.hit("203.0.113.99", 22)
            self.assertEqual(len(self.watch.hit_tracker.hits["203.0.113.99"][1][2]), 5)
            self.watch.recent_bans = W.deque((t - 60 for t in self.watch.recent_bans), maxlen=100)  # A minute later
            self.hit("198.51.100.1")
        self.assertIsNotNone(self.db.get_ban("198.51.100.1"))

    def test_corrected_clock_does_not_pause_bans(self):
        self.watch.nft.rebuild([])
        with mock.patch.object(W.NftablesManager, "ban_ip", return_value=True), mock.patch.object(W.NetWatch, "MAX_BANS_PER_MINUTE", 3):
            self.watch.recent_bans = W.deque(maxlen=3)
            for i in range(3):
                self.hit(f"198.51.100.{i}")
            self.watch.recent_bans = W.deque((t - 61 for t in self.watch.recent_bans), maxlen=3)
            with mock.patch.object(W.time, "time", return_value=time.time() - 1800):
                self.hit("198.51.100.9")
        self.assertIn("198.51.100.9", [ip for ip, _ in self.db.get_active_bans()])

    def test_full_disk_does_not_stop_the_protection(self):
        self.watch.nft.rebuild([])
        with mock.patch.object(W.Database, "add_ban", side_effect=sqlite3.OperationalError("database or disk is full")):
            self.hit("198.51.100.1")
        self.assertEqual(kernel(), {"198.51.100.1": 3600})

    def test_rescue_ports(self):
        """owner 10.9.2.2 <-> this host, which forwards ports 2222 and 8080 to other ports of container 10.9.1.2, as Docker does"""
        with open("/proc/sys/net/ipv4/ip_forward", "w") as f:  # Applies to this namespace only
            f.write("1")
        container, owner = add_host(self, "test1", "10.9.1"), add_host(self, "test2", "10.9.2")
        nft("add table ip nat\nadd chain ip nat pre { type nat hook prerouting priority -100; }\n"
            "add rule ip nat pre tcp dport 2222 dnat to 10.9.1.2:80\nadd rule ip nat pre tcp dport 8080 dnat to 10.9.1.2:22")
        serve = ("import socket, threading\ndef echo(c):\n    while True: c.sendall(c.recv(9) or exit())\n"
                 "def tcp(port):\n    s = socket.socket(); s.bind(('', port)); s.listen(99)\n"
                 "    while True: threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()\n"
                 "def udp(port):\n    s = socket.socket(type=socket.SOCK_DGRAM); s.bind(('', port))\n    while True: s.sendto(*s.recvfrom(9))\n"
                 "for f, port in ((tcp, 22), (tcp, 80), (udp, 53), (udp, 51820)): threading.Thread(target=f, args=(port,)).start()\nprint('up', flush=True)")
        for prefix in ([], ["nsenter", "-t", str(container), "-n"]):
            server = subprocess.Popen(prefix + [sys.executable, "-c", serve], stdout=subprocess.PIPE)
            self.addCleanup(server.stdout.close), self.addCleanup(server.wait), self.addCleanup(server.kill)
            server.stdout.readline()

        def reach(port, kind="STREAM"):  # Ten round trips, so also packets of an established connection have to pass
            ask = (f"import socket\ns = socket.socket(type=socket.SOCK_{kind}); s.settimeout(0.7)\ntry:\n    s.connect(('10.9.2.1', {port}))\n"
                   f"    for _ in range(10): s.send(b'q'); s.recv(9)\n    print('ok')\nexcept OSError: print('blocked')")
            return subprocess.run(["nsenter", "-t", str(owner), "-n", sys.executable, "-c", ask], capture_output=True, text=True).stdout.strip()
        services = ((22, "STREAM"), (2222, "STREAM"), (51820, "DGRAM"), (80, "STREAM"), (8080, "STREAM"), (53, "DGRAM"))
        self.assertEqual([reach(*service) for service in services], ["ok"] * 6)
        bans = [("10.9.2.2", time.time() + 600), ("2001:db8::1", math.inf)]
        self.assertTrue(W.NftablesManager().rebuild(bans))
        self.assertEqual([reach(*service) for service in services], ["blocked"] * 6)
        self.assertTrue(self.watch.nft.rebuild(bans))
        self.assertEqual([reach(*service) for service in services], ["ok"] * 3 + ["blocked"] * 3)
        self.assertEqual([reach(22) for _ in range(4)], ["ok", "ok", "blocked", "blocked"])  # 5 attempts in total
        self.assertTrue(self.watch.nft.is_intact())

    def test_unban_sticks(self):
        self.watch.nft.rebuild([])
        for _ in range(30):  # Keeps trying while banned
            self.hit("198.51.100.1", 22)
        self.assertTrue(self.banned("198.51.100.1"))
        nft("delete element inet pcap_watch pcap_banned_v4 { 198.51.100.1 }")  # What the management CLI does
        self.db.conn.execute("DELETE FROM bans")
        for _ in range(9):
            self.hit("198.51.100.1", 22)
        self.assertFalse(self.banned("198.51.100.1"))
        self.hit("198.51.100.1", 22)
        self.assertTrue(self.banned("198.51.100.1"))

    def test_newly_whitelisted_ip_is_released(self):
        for ip in ("198.51.100.1", "198.51.100.2", "1.1.1.1"):
            self.db.add_ban(ip, time.time() + 600, "old")
        self.db.add_ban("198.51.100.3", math.inf, "permanent")
        self.watch.whitelist_networks += [W.ipaddress.ip_network("198.51.100.1/32"), W.ipaddress.ip_network("198.51.100.3/32")]
        self.watch._release_whitelisted()
        self.assertEqual([r[0] for r in self.db.get_active_bans()], ["198.51.100.2"])
        rows = self.history("SELECT action, rule_desc FROM decisions")
        self.assertEqual(rows, [("unban", "whitelisted")] * 3)

    def test_health_tells_what_is_wrong(self):
        self.assertIn("waiting for the network", self.watch.health())
        self.watch.sniffer = "running"
        self.assertEqual(self.watch.health(), "pong!")
        self.watch.last_loop -= 60
        self.assertIn("stalled", self.watch.health())
        self.watch.workers.append(threading.Thread(name="Unban"))  # Not running
        self.assertIn("Unban", self.watch.health())
        self.assertEqual(self.watch._process_packets(), 1)

    def test_error_in_regular_checks_does_not_end_the_daemon(self):
        self.watch.nft.rebuild([])
        self.watch.sniffer, calls = self.sniffer(), []

        def fail():
            calls.append(1)
            if len(calls) == 3:
                self.watch._shutdown_event.set()
            raise ValueError("unexpected output of a program")
        self.watch.poll_interval = 0.1
        self.watch.packet_queue.put(("198.51.100.1", 23, "syn_scan", (1, 23, 1), time.time()))
        with mock.patch.object(W, "get_service_ports", fail):
            self.assertEqual(self.watch._process_packets(), 0)
        self.assertEqual(len(calls), 3)
        self.assertTrue(self.banned("198.51.100.1"))

    def test_port_scan_counts_distinct_ports(self):
        self.watch.nft.rebuild([])
        for port in (80, 443, 80, 443, 8080, 8443, 80, 443):
            self.hit("198.51.100.1", port)
        self.assertFalse(self.banned("198.51.100.1"))
        self.hit("198.51.100.1", 9090)
        self.assertTrue(self.banned("198.51.100.1"))

    def test_tracker_decides_exactly_like_a_full_log(self):
        """Compare with a slow reference that remembers every hit."""
        rng = random.Random(1)
        for kind in ("port_scan", "port_rate"):
            for _ in range(300):
                rule = {"type": kind, "threshold": rng.randint(1, 8), "window": rng.randint(1, 20)}
                tracker, log, now = W.InMemoryHitTracker(), [], 1000.0
                for _ in range(60):
                    now += rng.choice((0, 0.1, 1, 5))
                    port = rng.randint(1, 10)
                    log.append((now, port))
                    recent = [p for t, p in log if t > now - rule["window"]]
                    expected = len(set(recent)) if kind == "port_scan" else len(recent)
                    count = tracker.add_hit("a", 0, rule["window"], port if kind == "port_scan" else len(log), now)
                    self.assertEqual(count, expected)

    def test_tracker_memory_is_bounded(self):
        tracker, limit = W.InMemoryHitTracker(), W.InMemoryHitTracker.MAX_TRACKED_IPS
        now = time.time()
        for i in range(limit + 1000):
            tracker.add_hit(str(i), 0, 60, 443, now)
            tracker.add_hit("0", 0, 60, 443, now)  # An active IP must survive the flood
        self.assertEqual(len(tracker.hits), limit)
        self.assertIn("0", tracker.hits)
        for i in range(100000):  # 100 per second. Only those of the last minute are kept
            tracker.add_hit("0", 0, 60, i, now - 1000 + i / 100)
        self.assertEqual(len(tracker.hits["0"][1][0]), 6000)
        tracker.add_hit("late", 0, 60, 443, now + 500)
        tracker.prune_expired(-400)  # As if 400 seconds had passed
        self.assertEqual(list(tracker.hits), ["late"])


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(os.path.realpath(self.tmp.name), "libpcap-config.json")

    def load(self, config):
        write_json(self.path, config)
        with contextlib.redirect_stderr(io.StringIO()) as self.warnings:
            return W.load_config(self.path)

    def problems(self, config):
        with self.assertRaises(W.ConfigError) as caught:
            self.load(config)
        return str(caught.exception)

    def test_valid_config(self):
        config = self.load({"whitelist_ips": ["203.0.113.7", "2001:db8::/32", "192.168.1.5/24"], "db_path": "data/bans.db",
                            "history_db_path": "/var/lib/x.db", "poll_interval": 0, "destination_ips": ["203.0.113.5"],
                            "rescue_ports": ["22/tcp", "51820/udp"]})
        self.assertEqual(config["db_path"], os.path.dirname(self.path) + "/data/bans.db")
        self.assertEqual(config["history_db_path"], "/var/lib/x.db")
        self.assertEqual(config["unban_check_interval"], 60)
        self.assertEqual(self.warnings.getvalue(), "")

    def test_all_mistakes_are_listed(self):
        report = self.problems({"whitelist_ips": ["203.0.113.7", "10.0.0.0/33", 5], "interfaces": "ens3", "unban_check_interval": 0,
                                "history_db_enable": "yes", "destination_ips": ["10.0.0.0/8"], "db_path": "",
                                "rescue_ports": [22, "22", "0/tcp", "70000/udp", "22/tcp; drop", "443/tcp"]})
        for part in ("'whitelist_ips': \"10.0.0.0/33\"", "'whitelist_ips': 5", "'interfaces' must be a list", "'unban_check_interval'",
                     "'history_db_enable' must be true or false", "'destination_ips': \"10.0.0.0/8\"", "'db_path'", "'rescue_ports': 22 is not",
                     "'rescue_ports': \"22\"", "'rescue_ports': \"0/tcp\"", "'rescue_ports': \"70000/udp\"", "'rescue_ports': \"22/tcp; drop\""):
            self.assertIn(part, report)
        self.assertNotIn("443/tcp", report)
        self.assertNotIn("203.0.113.7", report)

    def test_broken_or_missing_files(self):
        self.assertIn("must contain a JSON object", self.problems([]))
        self.assertIn("does not exist", self.problems({"rules_file": "nowhere.json"}))
        with open(self.path, "w") as f:
            f.write('{"whitelist_ips": ["203.0.113.7"],}')
        with self.assertRaises(W.ConfigError):
            W.load_config(self.path)
        with self.assertRaises(W.ConfigError):
            W.load_config(self.path + ".missing")

    def test_misspelled_setting_is_mentioned(self):
        self.load({"whitelist_ip": ["203.0.113.7"]})
        self.assertIn("Unknown setting 'whitelist_ip'", self.warnings.getvalue())

    def test_rules(self):
        good = {"type": "port_rate", "ports": [22], "threshold": 10, "window": 60, "ban_duration": 3600, "description": "ssh"}
        self.assertEqual(W.find_rule_problems([good, {**good, "type": "port_scan"}, {**good, "threshold": 5.0, "ban_duration": 0}]), [])
        for change, expected in (({"type": "port_scna"}, "'type' must be one of"), ({"threshold": 0}, "'threshold'"),
                                 ({"threshold": math.inf}, "'threshold'"), ({"threshold": "5"}, "'threshold'"), ({"window": 0}, "'window'"),
                                 ({"ban_duration": "3600"}, "'ban_duration'"), ({"ports": 22}, "'ports'"), ({"ports": [70000]}, "'ports'"),
                                 ({"ports": []}, "'ports'"), ({"description": None}, "'description'")):
            found = W.find_rule_problems([good, {**good, **change}])
            self.assertEqual(len(found), 1, change)
            self.assertIn("rule 2", found[0])
            self.assertIn(expected, found[0])
        self.assertEqual(len(W.find_rule_problems([{}, "x"])), 6)

    def test_command_line_check(self):
        shutil.copy(W.__file__, self.tmp.name + "/libpcap-watch.py")
        check = lambda *args: subprocess.run([sys.executable, self.tmp.name + "/libpcap-watch.py", "--check-config", *args], cwd="/",
                                             capture_output=True, text=True)
        write_json(self.tmp.name + "/rules.json", [{"type": "port_scan", "threshold": 5, "window": 15, "ban_duration": 60, "description": "x"}])
        write_json(self.path, {})
        self.assertEqual((check().returncode, check().stdout), (0, "Configuration is valid, 1 rules found.\n"))
        write_json(self.path, {"whitelist_ips": "10.0.0.0/8"})
        self.assertEqual(check().returncode, 1)
        self.assertIn("'whitelist_ips' must be a list", check().stderr)

    def test_packet_filter(self):
        """Compile the filter and run it on handmade packets."""
        pcap = ctypes.CDLL(ctypes.util.find_library("pcap"))
        program = type("Program", (ctypes.Structure,), {"_fields_": [("len", ctypes.c_uint), ("code", ctypes.c_char_p)]})
        header = type("Header", (ctypes.Structure,), {"_fields_": [("sec", ctypes.c_long), ("usec", ctypes.c_long),
                                                                   ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]})

        def matches(config, target, flags):
            code = W.compile_filter(W.build_bpf_filter(config))
            packet = tcp_packet("2001:db8::99" if ":" in target else "198.51.100.99", target, flags)
            return pcap.pcap_offline_filter(ctypes.byref(program(len(code) // 8, code)), ctypes.byref(header(0, 0, len(packet), len(packet))), packet) != 0

        own = W.CaptureConfig(["x"], ["203.0.113.5", "2001:db8::5"])
        for address, other in (("203.0.113.5", "203.0.113.6"), ("2001:db8::5", "2001:db8::6")):
            for flags in (0x002, 0x0C2, 0x1C2, 0x000, 0x001, 0x029, 0x003):
                self.assertTrue(matches(own, address, flags), (address, hex(flags)))
                self.assertFalse(matches(own, other, flags), (other, hex(flags)))
                self.assertTrue(matches(W.CaptureConfig(["x"], [], True), other, flags))
            for flags in (0x010, 0x012, 0x018, 0x011, 0x004, 0x014):  # ACK, SYN-ACK, PSH-ACK, FIN-ACK, RST, RST-ACK
                self.assertFalse(matches(own, address, flags), (address, hex(flags)))


def loopback_up():
    with socket.socket() as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", 0x41))


class ManageTest(unittest.TestCase):
    """Runs the management CLI as its own process against a real firewall table."""

    def setUp(self):
        subprocess.run(["nft", "flush", "ruleset"], check=True)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = self.tmp.name + "/"
        shutil.copy(MANAGE, self.app + "libpcap-manage.py")
        self.db = W.Database(self.app + "libpcap-watch.db")
        self.addCleanup(self.db.close)
        history = W.DecisionLogger(self.app + "libpcap-watch-history.db")
        history.log_ban("198.51.100.1", "trap", 600, time.time())
        history.shutdown()

    def ban(self, *ips, seconds=600.0):
        for address in ips:
            self.db.add_ban(address, time.time() + seconds, "trap")
        with contextlib.redirect_stdout(io.StringIO()):
            W.NftablesManager().rebuild(self.db.get_active_bans())

    def manage(self, *args, expect=0, **env):
        r = subprocess.run([sys.executable, self.app + "libpcap-manage.py", *args], capture_output=True, text=True,
                           env={**os.environ, **env})
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(r.returncode, expect, r.stdout + r.stderr)
        return r.stdout + r.stderr

    def in_database(self, address):
        return self.db.conn.execute("SELECT 1 FROM bans WHERE ip = ?", (address,)).fetchone() is not None

    def test_sync_reports_and_repairs(self):
        self.ban("198.51.100.1", "2001:db8::1")
        self.assertIn("completely synchronized (2 bans)", self.manage("sync"))
        now = time.time()
        self.db.add_ban("198.51.100.2", now + 600, "lost")
        self.db.add_ban("198.51.100.3", math.inf, "lost, permanent")
        self.db.add_ban("198.51.100.4", now + 10 * YEAR, "lost, very long")
        self.db.add_ban("198.51.100.5", now - 1, "expired, the daemon will remove it")
        nft("add element inet pcap_watch pcap_banned_v4 { 198.51.100.5, 198.51.100.99 }")
        report = self.manage("sync", expect=1)
        self.assertIn("dropped out of kernel firewall (3)", report)
        self.assertIn("missing from tracking database (1)", report)
        self.assertEqual(len(kernel()), 3)  # Only looked so far
        self.manage("sync", "--repair")
        bans = kernel()
        self.assertEqual(set(bans), {f"198.51.100.{i}" for i in range(1, 6)})
        self.assertAlmostEqual(bans["198.51.100.2"], 600, delta=3)
        self.assertIsNone(bans["198.51.100.3"])
        self.assertAlmostEqual(bans["198.51.100.4"], 10 * YEAR, delta=3)
        self.manage("sync")

    def test_sync_repairs_thousands_at_once(self):
        self.ban("198.51.100.1")
        self.db.conn.executemany("INSERT INTO bans VALUES (?, ?, 'x')", [(f"100.64.{i >> 8}.{i & 255}", time.time() + 900) for i in range(5000)])
        self.db.conn.commit()
        started = time.time()
        self.manage("sync", "--repair")
        self.assertLess(time.time() - started, 10)
        self.assertEqual(len(kernel()), 5001)

    def test_stats_show_real_traffic(self):
        loopback_up()
        self.ban("127.0.0.2", "127.0.0.3")
        for _ in range(3):
            with socket.socket() as client:
                client.settimeout(0.1)
                client.bind(("127.0.0.2", 0))
                client.connect_ex(("127.0.0.1", 80))
        report = self.manage("stats")
        self.assertRegex(report, r"dropped attack packets: [1-9]")
        self.assertRegex(report, r"127\.0\.0\.2 +[1-9]")
        self.assertNotIn("127.0.0.3", report)  # Banned, but sent nothing
        self.assertRegex(self.manage("test", "127.0.0.2"), r"BLOCKED \([1-9]")

    def test_works_with_table_of_older_version(self):
        nft(LEGACY_TABLE + "add element inet pcap_watch pcap_banned_v4 { 198.51.100.1, 198.51.100.2 timeout 60s }")
        self.assertIn("kernel firewall:         2", self.manage("stats"))
        self.assertIn("BLOCKED", self.manage("test", "198.51.100.1"))
        self.manage("unban", "198.51.100.1")
        self.assertEqual(set(kernel()), {"198.51.100.2"})

    def test_test_command(self):
        self.ban("198.51.100.1", "2001:db8::1")
        self.assertIn("BLOCKED", self.manage("test", "198.51.100.1"))
        self.assertIn("BLOCKED", self.manage("test", "2001:0DB8:0::1"))  # Another spelling of the same address
        self.assertIn("PASSING", self.manage("test", "198.51.100.2"))
        self.assertIn("not a valid IP", self.manage("test", "198.51.100", expect=2))

    def test_unban(self):
        self.ban("198.51.100.1", "198.51.100.2")
        self.manage("unban", "198.51.100.1")
        self.assertEqual((set(kernel()), self.in_database("198.51.100.1")), ({"198.51.100.2"}, False))
        history = sqlite3.connect(self.app + "libpcap-watch-history.db")
        self.addCleanup(history.close)
        self.assertEqual(history.execute("SELECT ip, action, rule_desc FROM decisions ORDER BY id DESC").fetchone(),
                         ("198.51.100.1", "unban", "manual unban"))
        self.assertIn("manual unban", self.manage("history"))
        self.assertIn("not marked as banned", self.manage("unban", "198.51.100.1", expect=1))
        nft("add element inet pcap_watch pcap_banned_v4 { 198.51.100.99 }")  # Unknown to the database
        self.manage("unban", "198.51.100.99")
        self.assertEqual(set(kernel()), {"198.51.100.2"})

    def test_failed_unban_keeps_the_ban_everywhere(self):
        self.ban("198.51.100.1")
        with open(self.app + "nft", "w") as f:  # Can read, but not change
            f.write(f"#!/bin/sh\ncase \"$1\" in -f) echo 'Error: Device or resource busy' >&2; exit 1;; esac\nexec {shutil.which('nft')} \"$@\"\n")
        os.chmod(self.app + "nft", 0o755)
        self.assertIn("busy", self.manage("unban", "198.51.100.1", expect=1, PATH=self.app + ":" + os.environ["PATH"]))
        self.assertTrue(self.in_database("198.51.100.1"))
        self.assertIn("198.51.100.1", kernel())

    def test_missing_table_is_not_reported_as_fine(self):
        self.ban("198.51.100.1")
        nft("delete table inet pcap_watch")
        for command in (["sync"], ["sync", "--repair"], ["stats"], ["test", "198.51.100.1"]):
            report = self.manage(*command, expect=1)
            self.assertIn("table is missing", report)
            self.assertNotIn("PASSING", report)
        self.manage("unban", "198.51.100.1")  # Otherwise the next start would restore the ban
        self.assertFalse(self.in_database("198.51.100.1"))

    def test_nft_problems_are_reported(self):
        self.ban("198.51.100.1")
        if os.path.exists("/usr/sbin/nft"):  # The usual place is tried even if it is not in PATH
            self.manage("sync", PATH="/nowhere")
        with open(self.app + "nft", "w") as f:
            f.write("#!/bin/sh\necho 'Error: Operation not permitted' >&2; exit 1\n")
        os.chmod(self.app + "nft", 0o755)
        self.assertIn("not permitted", self.manage("sync", expect=1, PATH=self.app + ":" + os.environ["PATH"]))

    def test_database_paths_from_config(self):
        os.mkdir(self.app + "data")
        other = W.Database(self.app + "data/other.db")
        other.add_ban("198.51.100.77", time.time() + 600, "x")
        other.close()
        write_json(self.app + "libpcap-config.json", {"db_path": "data/other.db", "history_db_path": self.app + "none.db"})
        self.assertIn("198.51.100.77", self.manage("list"))
        self.manage("history", expect=1)
        self.assertNotIn("198.51.100.77", self.manage("--config", self.app + "missing.json", "list"))
        with open(self.app + "libpcap-config.json", "w") as f:
            f.write("{broken")
        self.assertIn("Ignoring config file", self.manage("list"))

    def test_json(self):
        self.ban("198.51.100.1", "2001:db8::1")
        metrics = json.loads(self.manage("json").splitlines()[0])
        self.assertEqual((metrics["active_bans"], metrics["ipv4_bans"], metrics["ipv6_bans"], metrics["total_historical_bans"]), (2, 1, 1, 1))

    def test_output_can_be_cut_off(self):
        self.db.conn.executemany("INSERT INTO bans VALUES (?, ?, 'x')", [(f"100.64.{i >> 8}.{i & 255}", time.time() + 900) for i in range(5000)])
        self.db.conn.commit()
        r = subprocess.run(f"{sys.executable} {self.app}libpcap-manage.py list | head -1", shell=True, capture_output=True, text=True)
        self.assertEqual(r.stderr, "")

    def test_ping_exit_codes(self):
        self.assertIn("socket missing", self.manage("ping", expect=1))
        stop, status = threading.Event(), ["pong!"]
        thread = W.start_ping_listener(self.app + "libpcap-watch.sock", stop, lambda: status[0])
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        wait_for(lambda: ping(self.app + "libpcap-watch.sock") == "pong!")
        self.assertIn("pong!", self.manage("ping"))
        status[0] = "waiting for the network"
        self.assertIn("not working: waiting for the network", self.manage("ping", expect=1))


class PingListenerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path, self.stop, self.status = self.tmp.name + "/s", threading.Event(), "pong!"
        self.thread = W.start_ping_listener(self.path, self.stop, lambda: self.status)
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.stop.set)
        wait_for(lambda: os.path.exists(self.path) and os.stat(self.path).st_mode & 0o777 == 0o666)

    def test_reports_the_real_status(self):
        self.assertEqual(ping(self.path), "pong!")
        self.status = "waiting for the network"
        self.assertEqual(ping(self.path), "waiting for the network")

    def test_silent_client_does_not_block_others(self):
        with socket.socket(socket.AF_UNIX) as idle:
            idle.connect(self.path)
            self.assertEqual(ping(self.path), "pong!")

    def test_survives_clients_that_hang_up(self):
        for _ in range(50):
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(self.path)
                client.sendall(b"ping")
        self.assertTrue(wait_for(lambda: ping(self.path) == "pong!"))  # The burst may fill the socket's backlog briefly


def ping(path, timeout=5):
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(timeout)
            client.connect(path)
            client.sendall(b"ping")
            return client.recv(1024).decode()
    except OSError as e:
        return type(e).__name__


@unittest.skipUnless(shutil.which("ip") and shutil.which("nsenter"), "needs iproute2 and nsenter")
class DaemonTest(unittest.TestCase):
    """Runs the real program as its own process, the way systemd does, and sends it real packets."""

    def setUp(self):
        subprocess.run(["nft", "flush", "ruleset"], check=True)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = self.tmp.name + "/"
        self.socket = self.app + "libpcap-watch.sock"
        shutil.copy(W.__file__, self.app + "libpcap-watch.py")
        write_json(self.app + "rules.json", [
            {"type": "honeypot_port", "ports": [23], "threshold": 1, "window": 60, "ban_duration": 3600, "description": "trap"},
            {"type": "port_scan", "threshold": 5, "window": 15, "ban_duration": 3600, "description": "scan"}])
        write_json(self.app + "libpcap-config.json", {"whitelist_ips": ["127.0.0.0/8"], "unban_check_interval": 1})
        db = W.Database(self.app + "libpcap-watch.db")
        db.add_ban("198.51.100.1", time.time() + 600, "old ban")
        db.close()

    def start(self, *args):
        log = open(f"{self.app}log{len(args)}", "w+")
        self.addCleanup(log.close)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"}
        daemon = subprocess.Popen([sys.executable, "libpcap-watch.py", *args], cwd=self.app, env=env, stdout=log, stderr=log)
        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.kill)
        daemon.log = lambda: os.pread(log.fileno(), 1 << 20, 0).decode()
        return daemon

    def connect(self, pid, source, ports, target="10.9.3.1"):
        """Try to connect to every port. Returns the ports that answered."""
        family = "AF_INET6" if ":" in target else "AF_INET"
        code = (f"import socket\nfor port in {ports}:\n    s = socket.socket(socket.{family}); s.settimeout(0.3)\n"
                f"    s.bind(('{source}', 0))\n    print(port if s.connect_ex(('{target}', port)) == 0 else ''); s.close()")
        r = subprocess.run(["nsenter", "-t", str(pid), "-n", sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [int(port) for port in r.stdout.split()]

    def attack(self, daemon, pid, source, target):
        """Hit a trap port until the ban arrives, because a capture that was just restarted needs a moment."""
        def banned():
            self.connect(pid, source, [23], target)
            return source in kernel(6 if ":" in source else 4)
        self.assertTrue(wait_for(banned), daemon.log())

    def start_with_network(self):
        peer = add_host(self, "test3", "10.9.3")
        for address in ("10.9.3.3/24", "10.9.3.4/24"):
            ip("addr", "add", address, "dev", "uplink", pid=peer)
        ip("route", "add", "default", "via", "10.9.3.2")
        daemon = self.start()
        self.assertTrue(wait_for(lambda: ping(self.socket) == "pong!", 30), daemon.log())
        time.sleep(1)
        return daemon, peer

    def test_boot_capture_and_lost_interface(self):
        daemon = self.start()
        # Started before the network: old bans are enforced, and ping does not pretend that all is well
        self.assertTrue(wait_for(lambda: "198.51.100.1" in kernel(), 30), daemon.log())
        self.assertTrue(wait_for(lambda: "Waiting for the network" in daemon.log()), "log lines must not be held back")
        self.assertTrue(wait_for(lambda: ping(self.socket).startswith("waiting for the network")), ping(self.socket))

        # The network comes up: capture starts by itself
        peer = add_host(self, "test3", "10.9.3")
        for address in ("10.9.3.3/24", "10.9.3.4/24"):
            ip("addr", "add", address, "dev", "uplink", pid=peer)
        ip("route", "add", "default", "via", "10.9.3.2")
        self.assertTrue(wait_for(lambda: ping(self.socket) == "pong!", 20), daemon.log())
        time.sleep(1)

        self.connect(peer, "10.9.3.3", [23])
        self.connect(peer, "10.9.3.4", [80, 443, 80, 443])
        self.connect(peer, "10.9.3.2", [23])  # Our gateway, must stay reachable
        self.assertTrue(wait_for(lambda: "10.9.3.3" in kernel()), daemon.log())
        self.assertEqual(set(kernel()), {"198.51.100.1", "10.9.3.3"})
        self.connect(peer, "10.9.3.4", [8080, 8081, 8082])
        self.assertTrue(wait_for(lambda: "10.9.3.4" in kernel()), daemon.log())

        # The management CLI beside the running daemon
        shutil.copy(MANAGE, self.app + "libpcap-manage.py")
        manage = lambda *args: subprocess.run([sys.executable, self.app + "libpcap-manage.py", *args], capture_output=True).returncode
        self.assertEqual((manage("ping"), manage("sync"), manage("unban", "10.9.3.4")), (0, 0, 0))
        self.connect(peer, "10.9.3.4", [80, 443, 8080, 8081])  # One port short of a new ban
        time.sleep(1.5)
        self.assertEqual(set(kernel()), {"198.51.100.1", "10.9.3.3"})
        self.assertEqual(manage("sync"), 0)

        # The interface disappears: the daemon must exit with an error so that systemd restarts it
        ip("link", "del", "test3")
        self.assertTrue(wait_for(lambda: daemon.poll() is not None, 20), "still running without capture:\n" + daemon.log())
        self.assertEqual(daemon.returncode, 1, daemon.log())
        self.assertIn("CRITICAL: Exiting,", daemon.log())
        self.assertIn("10.9.3.3", kernel())  # Bans stay in force until the restart

    def test_addresses_added_later_are_monitored(self):
        ip("link", "set", "lo", "up")
        daemon, peer = self.start_with_network()
        self.assertNotIn("10.9.4.1", daemon.log())
        ip("addr", "add", "10.9.4.1/24", "dev", "test3")
        self.assertTrue(wait_for(lambda: "Addresses of this host have changed" in daemon.log()), daemon.log())
        self.attack(daemon, peer, "10.9.3.3", "10.9.4.1")
        self.attack(daemon, peer, "10.9.3.4", "10.9.3.1")  # The first address is still covered
        time.sleep(2.5)
        self.assertEqual(daemon.log().count("have changed"), 1)
        self.assertEqual(ping(self.socket), "pong!")

    def test_one_of_two_interfaces_fails(self):
        write_json(self.app + "libpcap-config.json", {"whitelist_ips": ["127.0.0.0/8"], "unban_check_interval": 1, "interfaces": ["test3", "test4"]})
        add_host(self, "test4", "10.9.4")
        daemon, peer = self.start_with_network()
        ip("link", "del", "test4")
        self.assertTrue(wait_for(lambda: "WARNING: Capture on test4 has ended" in daemon.log()), daemon.log())
        self.attack(daemon, peer, "10.9.3.3", "10.9.3.1")
        self.assertEqual(ping(self.socket), "pong!")

    def test_interface_that_is_created_again(self):
        """The old capture does not see packets of the new interface, even though the name and address are the same."""
        daemon, _ = self.start_with_network()
        ip("link", "del", "test3")
        add_host(self, "test3", "10.9.3")
        self.assertTrue(wait_for(lambda: daemon.poll() is not None, 20), "still running without capture:\n" + daemon.log())
        self.assertEqual(daemon.returncode, 1, daemon.log())

    @unittest.skipUnless(os.path.exists("/proc/net/if_inet6"), "needs IPv6")
    def test_ipv6_attacker_is_banned(self):
        daemon, peer = self.start_with_network()
        ip("addr", "add", "2001:db8:3::1/64", "dev", "test3", "nodad")  # Arrives after the start, as it does at boot
        for address in ("2001:db8:3::3/64", "2001:db8:3::4/64"):
            ip("addr", "add", address, "dev", "uplink", "nodad", pid=peer)
        self.assertTrue(wait_for(lambda: "Addresses of this host have changed" in daemon.log()), daemon.log())
        with socket.socket(socket.AF_INET6) as server:
            server.bind(("2001:db8:3::1", 8080))
            server.listen(9)
            reach = lambda source: self.connect(peer, source, [8080], "2001:db8:3::1")
            self.assertTrue(wait_for(lambda: reach("2001:db8:3::3") == [8080]), "IPv6 test network does not work")
            self.attack(daemon, peer, "2001:db8:3::3", "2001:db8:3::1")
            self.assertEqual((reach("2001:db8:3::3"), reach("2001:db8:3::4")), ([], [8080]))
        self.assertEqual(set(kernel(6)), {"2001:db8:3::3"})

    def test_mistakes_stop_the_start_but_not_the_bans(self):
        write_json(self.app + "rules.json", [{"type": "honeypot_port", "ports": [23], "threshold": 1, "window": 60}])
        daemon = self.start()
        self.assertEqual(daemon.wait(30), 1)
        self.assertIn("rule 1: 'ban_duration' is missing", daemon.log())
        self.assertNotIn("Traceback", daemon.log())
        self.assertIn("198.51.100.1", kernel())

    def test_stop_while_waiting_for_the_network(self):
        daemon = self.start()
        self.assertTrue(wait_for(lambda: "Waiting for the network" in daemon.log(), 30), daemon.log())
        daemon.send_signal(signal.SIGTERM)
        self.assertEqual(daemon.wait(10), 0, daemon.log())

    def test_dry_run_beside_the_service_and_clean_stop(self):
        add_host(self, "test3", "10.9.3")
        ip("route", "add", "default", "via", "10.9.3.2")
        service = self.start()
        self.assertTrue(wait_for(lambda: ping(self.socket) == "pong!", 30), service.log())
        dry_run = self.start("--dry-run")
        self.assertTrue(wait_for(lambda: "engine active" in dry_run.log(), 30), dry_run.log())
        dry_run.send_signal(signal.SIGTERM)
        self.assertEqual(dry_run.wait(20), 0, dry_run.log())
        self.assertEqual(ping(self.socket), "pong!")
        service.send_signal(signal.SIGTERM)
        self.assertEqual(service.wait(20), 0, service.log())
        self.assertNotIn("CRITICAL", service.log())
        self.assertIn("198.51.100.1", kernel())


def main():
    namespace = os.readlink("/proc/self/ns/net")
    parent = os.environ.get("LIBPCAP_WATCH_TEST_PARENT_NS")
    if parent is None:  # First start: run again inside a new, empty network namespace
        if os.geteuid() != 0:
            sys.exit("Run with sudo: sudo python3 " + sys.argv[0])
        os.environ["LIBPCAP_WATCH_TEST_PARENT_NS"] = namespace
        os.execvp("unshare", ["unshare", "-n", sys.executable, os.path.abspath(__file__)] + sys.argv[1:])
    tables = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True)
    if namespace == parent or tables.returncode or tables.stdout.strip():
        sys.exit("Refusing to run: not in an empty network namespace")
    print(f"Testing {W.__file__}")
    result = unittest.main(verbosity=2, exit=False).result
    # On GitHub everything needed is installed, so a skipped test would hide a problem
    sys.exit(not result.wasSuccessful() or bool(result.skipped and os.environ.get("CI")))


if __name__ == "__main__":
    main()
