import eventlet
eventlet.monkey_patch()

import os
import time
import json
from collections import defaultdict, deque

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, udp

from ml_model import predict_attack


class IntelligentFirewall(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(IntelligentFirewall, self).__init__(*args, **kwargs)

        self.mac_to_port = {}
        self.datapaths = {}

        self.blocked_ips = set()
        self.blocked_macs = set()
        self.ip_to_mac = {}

        self.block_times = {}
        self.block_datapath = {}
        self.blocked_attack_type = {}

        # A host is unblocked only after this many seconds with no
        # attack-rate traffic hitting its DROP rule. It is NOT unblocked
        # simply because 30 seconds passed since the first detection.
        self.unblock_after = 30

        # Last time flow statistics proved attack-rate traffic was still
        # arriving from the blocked host.
        self.last_attack_seen = {}

        # Last time ANY packet hit this host's DROP rules, including
        # pingall traffic. This prevents the host being unblocked in
        # the middle of a pingall test.
        self.last_blocked_activity = {}
        self.activity_quiet_after = 15

        # Previous DROP-rule packet counter, used to calculate the rate
        # of packets still being dropped while the host is blocked.
        self.blocked_flow_counts = {}
        self.blocked_flow_count_times = {}
        self.last_flow_stats_reply = {}
        self.last_extend_log = {}

        self.alert_done = set()

        # Juice Shop server and the Ubuntu Firefox viewer interface.
        # These must never be blocked as attackers; otherwise the
        # website itself disappears while it is loading.
        self.trusted_ips = {"10.0.0.5", "10.0.0.10"}
        self.last_dashboard_write = 0

        # flow stats for ML/dashboard
        self.flow_stats = defaultdict(lambda: {
            "start_time": time.time(),
            "fwd_packets": 0,
            "bwd_packets": 0,
            "fwd_bytes": 0,
            "bwd_bytes": 0,
            "fwd_pkt_lengths": [],
            "bwd_pkt_lengths": []
        })

        # packet windows for rate-based flood detection
        self.src_windows = defaultdict(lambda: deque())
        self.syn_windows = defaultdict(lambda: deque())

        # port scan tracking
        self.port_scan_tracker = defaultdict(set)
        self.port_scan_time = defaultdict(lambda: time.time())

        self.dashboard_data = {
            "top_talker": "-",
            "packets_per_sec": 0,
            "bytes_per_sec": 0,
            "last_attack": "None",
            "last_warning": "None",
            "alert_id": 0,
            "attack_log": [],
            "blocked_hosts": []
        }

        self.write_dashboard()
        self.monitor_thread = eventlet.spawn(self.unblock_monitor)

        print("Ryu Controller with attack-aware Auto-Unblock Started")

    def write_dashboard(self):
        # Write atomically so Flask never reads a half-written JSON file.
        tmp_file = "live_stats.json.tmp"
        with open(tmp_file, "w") as f:
            json.dump(self.dashboard_data, f, indent=2)
        os.replace(tmp_file, "live_stats.json")

    def touch_blocked_activity(self, ip=None, mac=None):
        """Record traffic involving a blocked host.

        Pingall often starts with ARP. Those ARP packets are stopped in
        packet_in and may never hit an IPv4 DROP flow, so flow-stat
        counters alone can look quiet and the monitor can unblock the
        attacker in the middle of pingall (for example h4 -> h2 starts
        succeeding while earlier rows were blocked). Touching activity
        here keeps isolation until pingall traffic really stops.
        """
        now = time.time()
        touched = False
        if ip in self.blocked_ips:
            self.last_blocked_activity[ip] = now
            touched = True
        if mac in self.blocked_macs:
            for blocked_ip, blocked_mac in self.ip_to_mac.items():
                if blocked_mac == mac and blocked_ip in self.blocked_ips:
                    self.last_blocked_activity[blocked_ip] = now
                    touched = True
        return touched

    # ------------------------------------------------------------
    # Block / unblock management
    # ------------------------------------------------------------

    def request_blocked_flow_stats(self, ip):
        """Ask the switch how many packets the DROP rule has caught."""
        datapath = self.block_datapath.get(ip)
        if datapath is None:
            return

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        # Check both directions: attacker -> others and others ->
        # attacker. Pingall traffic to the blocked host hits the
        # ipv4_dst DROP rule, so checking only ipv4_src would miss it
        # and could unblock the host during pingall.
        matches = [
            parser.OFPMatch(eth_type=0x0800, ipv4_src=ip),
            parser.OFPMatch(eth_type=0x0800, ipv4_dst=ip),
        ]
        mac = self.ip_to_mac.get(ip)
        if mac:
            matches.append(parser.OFPMatch(eth_src=mac))
            matches.append(parser.OFPMatch(eth_dst=mac))
        for match in matches:
            req = parser.OFPFlowStatsRequest(
                datapath,
                table_id=ofproto.OFPTT_ALL,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=match
            )
            datapath.send_msg(req)

    @staticmethod
    def _match_value(match, key):
        try:
            return match[key]
        except Exception:
            return getattr(match, key, None)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        now = time.time()

        for stat in ev.msg.body:
            if stat.priority != 100:
                continue

            src_ip = self._match_value(stat.match, "ipv4_src")
            dst_ip = self._match_value(stat.match, "ipv4_dst")
            src_mac = self._match_value(stat.match, "eth_src")
            dst_mac = self._match_value(stat.match, "eth_dst")

            if src_ip in self.blocked_ips:
                blocked_ip = src_ip
                direction = "src"
            elif dst_ip in self.blocked_ips:
                blocked_ip = dst_ip
                direction = "dst"
            elif src_mac in self.blocked_macs or dst_mac in self.blocked_macs:
                blocked_mac = src_mac if src_mac in self.blocked_macs else dst_mac
                blocked_ip = next(
                    (ip for ip, mac in self.ip_to_mac.items()
                     if mac == blocked_mac and ip in self.blocked_ips),
                    None,
                )
                if blocked_ip is None:
                    continue
                direction = "mac_src" if src_mac == blocked_mac else "mac_dst"
            else:
                continue

            count_key = (blocked_ip, direction)
            packet_count = stat.packet_count
            previous_count = self.blocked_flow_counts.get(count_key, 0)
            previous_time = self.blocked_flow_count_times.get(
                count_key, self.block_times.get(blocked_ip, now)
            )
            elapsed = max(now - previous_time, 0.001)
            dropped_delta = max(packet_count - previous_count, 0)
            dropped_rate = dropped_delta / elapsed

            self.blocked_flow_counts[count_key] = packet_count
            self.blocked_flow_count_times[count_key] = now
            self.last_flow_stats_reply[blocked_ip] = now

            if dropped_delta > 0:
                # Someone is still trying to communicate with/from the
                # blocked host, for example pingall is running. Keep
                # the DROP rules until that activity stops.
                self.last_blocked_activity[blocked_ip] = now

            # Only traffic FROM the attacker counts as attack evidence.
            if direction != "src":
                continue

            src_ip = blocked_ip

            attack_type = self.blocked_attack_type.get(src_ip, "")
            # Floods arrive at a high rate. A port scan can be slower,
            # so it gets a lower still-attacking threshold. Ordinary
            # low-rate traffic such as a ping does not keep extending
            # the block forever.
            still_attacking_rate = 2 if "Port" in attack_type else 30

            if dropped_rate >= still_attacking_rate:
                self.last_attack_seen[src_ip] = now

                # Avoid printing every two seconds during a long flood.
                if now - self.last_extend_log.get(src_ip, 0) >= 10:
                    self.last_extend_log[src_ip] = now
                    print(
                        f"[BLOCK EXTENDED] {src_ip} is still attacking "
                        f"({dropped_rate:.0f} dropped packets/sec); "
                        f"keeping it blocked"
                    )

    def delete_drop_flows(self, datapath, ip):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        matches = [
            parser.OFPMatch(eth_type=0x0800, ipv4_src=ip),
            parser.OFPMatch(eth_type=0x0800, ipv4_dst=ip),
        ]
        mac = self.ip_to_mac.get(ip)
        if mac:
            matches.append(parser.OFPMatch(eth_src=mac))
            matches.append(parser.OFPMatch(eth_dst=mac))

        for match in matches:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE,
                priority=100,
                match=match,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY
            )
            datapath.send_msg(mod)

    def unblock_host(self, ip):
        datapaths = set(self.datapaths.values())
        primary = self.block_datapath.get(ip)
        if primary is not None:
            datapaths.add(primary)
        for datapath in datapaths:
            self.delete_drop_flows(datapath, ip)

        self.blocked_ips.discard(ip)

        mac = self.ip_to_mac.get(ip)
        if mac:
            self.blocked_macs.discard(mac)

        self.block_times.pop(ip, None)
        self.block_datapath.pop(ip, None)
        self.blocked_attack_type.pop(ip, None)
        self.last_attack_seen.pop(ip, None)
        self.last_blocked_activity.pop(ip, None)
        for direction in ("src", "dst", "mac_src", "mac_dst"):
            self.blocked_flow_counts.pop((ip, direction), None)
            self.blocked_flow_count_times.pop((ip, direction), None)
        self.last_flow_stats_reply.pop(ip, None)
        self.last_extend_log.pop(ip, None)
        self.alert_done.discard(ip)
        self.port_scan_tracker.pop(ip, None)
        self.port_scan_time.pop(ip, None)
        self.src_windows.pop(ip, None)

        print(f"[AUTO-UNBLOCK] Host {ip} is now allowed again")

    def unblock_monitor(self):
        while True:
            eventlet.sleep(2)
            now = time.time()
            changed = False

            # While a host is blocked, its packets are dropped by the
            # switch and never reach packet_in. Flow statistics are
            # therefore the only reliable way to know whether the
            # attack is still running.
            for ip in list(self.blocked_ips):
                self.request_blocked_flow_stats(ip)

            for ip in list(self.blocked_ips):
                blocked_for = now - self.block_times.get(ip, now)
                quiet_for = now - self.last_attack_seen.get(ip, now)
                activity_quiet_for = now - self.last_blocked_activity.get(
                    ip, self.block_times.get(ip, now)
                )
                stats_age = now - self.last_flow_stats_reply.get(ip, 0)

                # Unblock only when:
                # 1. the minimum block time has passed, AND
                # 2. no attack-rate dropped traffic has been seen for
                #    the full quiet period, AND
                # 3. no pingall/other traffic has hit the DROP rules
                #    for activity_quiet_after seconds, so the host is
                #    never unblocked in the middle of pingall, AND
                # 4. we have recent flow stats proving that quiet state.
                if (
                    blocked_for >= self.unblock_after
                    and quiet_for >= self.unblock_after
                    and activity_quiet_for >= self.activity_quiet_after
                    and stats_age <= 10
                ):
                    self.unblock_host(ip)
                    changed = True

            if changed:
                self.dashboard_data["blocked_hosts"] = sorted(
                    list(self.blocked_ips)
                )
                if not self.blocked_ips:
                    self.dashboard_data["last_attack"] = "None"
                self.write_dashboard()

    # ------------------------------------------------------------
    # OpenFlow setup
    # ------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]
        self.add_flow(datapath, 0, match, actions)

        # If this switch connected/reconnected after a host was
        # blocked, reinstall that host's isolation rules here too.
        for ip in list(self.blocked_ips):
            self.install_drop_flows(datapath, ip)

    def add_flow(self, datapath, priority, match, actions,
                 idle_timeout=0, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout
        )
        datapath.send_msg(mod)

    def install_drop_flows(self, datapath, ip):
        """Fully isolate a blocked host in both directions."""
        parser = datapath.ofproto_parser

        # IMPORTANT: no hard_timeout here. A 30-second hard timeout was
        # the original bug: the switch removed the DROP rule after
        # 30 seconds even while the flood was still running. The
        # controller now deletes these rules itself, only after flow
        # statistics show the attack has stopped.
        matches = [
            # Attacker -> anyone
            parser.OFPMatch(eth_type=0x0800, ipv4_src=ip),
            # Anyone -> attacker. This is what stops h2/h3/h4 from
            # successfully pinging h1 while h1 is blocked.
            parser.OFPMatch(eth_type=0x0800, ipv4_dst=ip),
        ]

        mac = self.ip_to_mac.get(ip)
        if mac:
            # Also isolate at layer 2, covering ARP and any non-IP
            # traffic to/from the attacker.
            matches.append(parser.OFPMatch(eth_src=mac))
            matches.append(parser.OFPMatch(eth_dst=mac))

        for match in matches:
            self.add_flow(datapath, 100, match, [],
                          idle_timeout=0, hard_timeout=0)

    def block_host(self, datapath, ip, attack_type="Attack"):
        if ip in self.trusted_ips:
            return
        now = time.time()

        if ip in self.blocked_ips:
            # Already blocked: refresh the evidence timestamp instead
            # of installing duplicate rules.
            self.last_attack_seen[ip] = now
            return

        mac = self.ip_to_mac.get(ip)
        if mac:
            self.blocked_macs.add(mac)

        # Install isolation on every connected switch, not only the
        # switch that reported the attack. Otherwise another switch
        # can still forward traffic between the attacker and others.
        datapaths = set(self.datapaths.values())
        datapaths.add(datapath)
        for dp in datapaths:
            self.install_drop_flows(dp, ip)

        self.blocked_ips.add(ip)
        self.block_times[ip] = now
        self.block_datapath[ip] = datapath
        self.blocked_attack_type[ip] = attack_type
        self.last_attack_seen[ip] = now
        self.last_blocked_activity[ip] = now
        for direction in ("src", "dst", "mac_src", "mac_dst"):
            self.blocked_flow_counts[(ip, direction)] = 0
            self.blocked_flow_count_times[(ip, direction)] = now
        self.last_flow_stats_reply.pop(ip, None)

        self.dashboard_data["blocked_hosts"] = sorted(list(self.blocked_ips))
        self.write_dashboard()

    # ------------------------------------------------------------
    # Features and dashboard
    # ------------------------------------------------------------

    def extract_features(self, src_ip, dst_ip):
        stats = self.flow_stats[(src_ip, dst_ip)]
        now = time.time()

        flow_duration = max(now - stats["start_time"], 0.001)

        fwd_packets = stats["fwd_packets"]
        bwd_packets = stats["bwd_packets"]
        fwd_bytes = stats["fwd_bytes"]
        bwd_bytes = stats["bwd_bytes"]

        total_bytes = fwd_bytes + bwd_bytes
        flow_bytes_s = total_bytes / flow_duration
        flow_packets_s = (fwd_packets + bwd_packets) / flow_duration

        fwd_pkt_len_mean = (
            sum(stats["fwd_pkt_lengths"]) / len(stats["fwd_pkt_lengths"])
            if stats["fwd_pkt_lengths"] else 0
        )

        bwd_pkt_len_mean = (
            sum(stats["bwd_pkt_lengths"]) / len(stats["bwd_pkt_lengths"])
            if stats["bwd_pkt_lengths"] else 0
        )

        return [
            flow_duration,
            fwd_packets,
            bwd_packets,
            fwd_bytes,
            bwd_bytes,
            flow_bytes_s,
            flow_packets_s,
            fwd_pkt_len_mean,
            bwd_pkt_len_mean
        ]

    def packet_rate(self, src_ip):
        now = time.time()
        q = self.src_windows[src_ip]
        q.append(now)

        while q and now - q[0] > 1.0:
            q.popleft()

        return len(q)

    def syn_rate(self, src_ip):
        now = time.time()
        q = self.syn_windows[src_ip]
        q.append(now)
        while q and now - q[0] > 1.0:
            q.popleft()
        return len(q)

    def update_dashboard_stats(self, src_ip, pps, pkt_len):
        self.dashboard_data["top_talker"] = src_ip
        self.dashboard_data["packets_per_sec"] = pps
        self.dashboard_data["bytes_per_sec"] = pps * pkt_len
        # Writing JSON for every packet makes Juice Shop loading very
        # slow. Twice per second is plenty for the dashboard.
        now = time.time()
        if now - self.last_dashboard_write >= 0.5:
            self.last_dashboard_write = now
            self.write_dashboard()

    def log_attack(self, attack_type, src_ip, dst_ip, extra=""):
        line = f"{attack_type} | attacker={src_ip} | victim={dst_ip}"
        if extra:
            line += f" | {extra}"

        self.dashboard_data["last_attack"] = attack_type
        # New alert_id only on a new detection, so the dashboard beeps
        # again even if the same attack type repeats.
        self.dashboard_data["alert_id"] = time.time()
        self.dashboard_data["attack_log"].append(line)
        self.dashboard_data["blocked_hosts"] = sorted(list(self.blocked_ips))
        self.write_dashboard()

        with open("alerts.log", "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {line}\n")

    # ------------------------------------------------------------
    # Packet handling
    # ------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        self.datapaths[datapath.id] = datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        dpid = datapath.id
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        if eth.ethertype == 0x88cc:
            return

        dst = eth.dst
        src = eth.src

        if src in self.blocked_macs or dst in self.blocked_macs:
            self.touch_blocked_activity(mac=src)
            self.touch_blocked_activity(mac=dst)
            return

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        # ARP forwarding
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            self.ip_to_mac[arp_pkt.src_ip] = src

            if (
                src in self.blocked_macs
                or dst in self.blocked_macs
                or arp_pkt.src_ip in self.blocked_ips
                or arp_pkt.dst_ip in self.blocked_ips
            ):
                self.touch_blocked_activity(ip=arp_pkt.src_ip, mac=src)
                self.touch_blocked_activity(ip=arp_pkt.dst_ip, mac=dst)
                return

            out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
            actions = [parser.OFPActionOutput(out_port)]

            data = None
            if msg.buffer_id == ofproto.OFP_NO_BUFFER:
                data = msg.data

            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=data
            )
            datapath.send_msg(out)
            return

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is not None:
            src_ip = ip_pkt.src
            dst_ip = ip_pkt.dst
            proto = ip_pkt.proto

            self.ip_to_mac[src_ip] = src

            if src_ip in self.blocked_ips or dst_ip in self.blocked_ips:
                self.touch_blocked_activity(ip=src_ip, mac=src)
                self.touch_blocked_activity(ip=dst_ip, mac=dst)
                return

            pkt_len = len(msg.data)

            flow_key = (src_ip, dst_ip)
            self.flow_stats[flow_key]["fwd_packets"] += 1
            self.flow_stats[flow_key]["fwd_bytes"] += pkt_len
            self.flow_stats[flow_key]["fwd_pkt_lengths"].append(pkt_len)

            reverse_key = (dst_ip, src_ip)
            self.flow_stats[reverse_key]["bwd_packets"] += 1
            self.flow_stats[reverse_key]["bwd_bytes"] += pkt_len
            self.flow_stats[reverse_key]["bwd_pkt_lengths"].append(pkt_len)

            # Calculate the rate once. The old code called packet_rate()
            # inside update_dashboard_stats() and again here, appending
            # every packet twice and doubling the measured rate.
            pkt_rate = self.packet_rate(src_ip)
            self.update_dashboard_stats(src_ip, pkt_rate, pkt_len)

            # -------- PORT SCAN DETECTION --------
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)

            # A browser loading Juice Shop sends many normal TCP data
            # and ACK packets. Counting all of them as a TCP flood
            # falsely blocks the browser. Count only new SYN packets
            # for TCP flood/port-scan detection; hping3 -S --flood
            # still triggers it immediately.
            is_syn = bool(
                tcp_pkt
                and (tcp_pkt.bits & tcp.TCP_SYN)
                and not (tcp_pkt.bits & tcp.TCP_ACK)
            )
            syn_pkt_rate = self.syn_rate(src_ip) if is_syn else 0

            dst_port = None
            if is_syn:
                dst_port = tcp_pkt.dst_port
            elif udp_pkt:
                dst_port = udp_pkt.dst_port

            if dst_port is not None and src_ip not in self.trusted_ips:
                if time.time() - self.port_scan_time[src_ip] > 10:
                    self.port_scan_tracker[src_ip].clear()
                    self.port_scan_time[src_ip] = time.time()

                self.port_scan_tracker[src_ip].add(dst_port)

                if len(self.port_scan_tracker[src_ip]) > 10 and src_ip not in self.alert_done:
                    self.alert_done.add(src_ip)
                    attack_type = "Port Scan"

                    print("\nATTACK DETECTED")
                    print("Type:", attack_type)
                    print("Attacker:", src_ip)
                    print("Victim:", dst_ip)
                    print("Ports scanned:", len(self.port_scan_tracker[src_ip]))

                    self.block_host(datapath, src_ip, attack_type)
                    self.log_attack(
                        "PortScan",
                        src_ip,
                        dst_ip,
                        f"ports_scanned={len(self.port_scan_tracker[src_ip])}"
                    )

                    print(f"Host {src_ip} has been blocked\n")
                    return

            # -------- ICMP FLOOD --------
            if proto == 1 and pkt_rate >= 150 and src_ip not in self.trusted_ips and src_ip not in self.alert_done:
                self.alert_done.add(src_ip)
                attack_type = "ICMP Flood"

                print("\nATTACK DETECTED")
                print("Type:", attack_type)
                print("Attacker:", src_ip)
                print("Victim:", dst_ip)
                print("Rate:", pkt_rate, "packets/sec")

                self.block_host(datapath, src_ip, attack_type)
                self.log_attack(attack_type, src_ip, dst_ip, f"rate={pkt_rate}")

                print(f"Host {src_ip} has been blocked\n")
                return

            # -------- UDP FLOOD --------
            if proto == 17 and pkt_rate >= 80 and src_ip not in self.trusted_ips and src_ip not in self.alert_done:
                self.alert_done.add(src_ip)
                attack_type = "UDP Flood"

                print("\nATTACK DETECTED")
                print("Type:", attack_type)
                print("Attacker:", src_ip)
                print("Victim:", dst_ip)
                print("Rate:", pkt_rate, "packets/sec")

                self.block_host(datapath, src_ip, attack_type)
                self.log_attack(attack_type, src_ip, dst_ip, f"rate={pkt_rate}")

                print(f"Host {src_ip} has been blocked\n")
                return

            # -------- TCP FLOOD --------
            if proto == 6 and is_syn and syn_pkt_rate >= 120 and src_ip not in self.trusted_ips and src_ip not in self.alert_done:
                self.alert_done.add(src_ip)

                try:
                    features = self.extract_features(src_ip, dst_ip)
                    ml_label = predict_attack(features)
                    attack_type = ml_label if ml_label != "BENIGN" else "TCP Flood"
                except Exception:
                    attack_type = "TCP Flood"

                print("\nATTACK DETECTED")
                print("Type:", attack_type)
                print("Attacker:", src_ip)
                print("Victim:", dst_ip)
                print("Rate:", syn_pkt_rate, "packets/sec")

                self.block_host(datapath, src_ip, attack_type)
                self.log_attack(attack_type, src_ip, dst_ip, f"rate={pkt_rate}")

                print(f"Host {src_ip} has been blocked\n")
                return

        # normal forwarding
        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        # Let Juice Shop <-> Firefox viewer traffic bypass the
        # controller after the first packet, so the heavy website
        # loads at switch speed. Attacker traffic is not trusted and
        # still goes through detection; DROP rules use priority 100,
        # above this priority-10 forwarding flow.
        if (
            ip_pkt is not None
            and ip_pkt.src in self.trusted_ips
            and out_port != ofproto.OFPP_FLOOD
        ):
            match = parser.OFPMatch(eth_src=src, eth_dst=dst)
            self.add_flow(datapath, 10, match, actions,
                          idle_timeout=60, hard_timeout=0)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )
        datapath.send_msg(out)
