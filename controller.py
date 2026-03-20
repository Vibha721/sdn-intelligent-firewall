import eventlet
eventlet.monkey_patch()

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
        self.blocked_ips = set()
        self.block_times = {}
        self.unblock_after = 30
        self.alert_done = set()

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

        # port scan tracking
        self.port_scan_tracker = defaultdict(set)
        self.port_scan_time = defaultdict(lambda: time.time())

        self.dashboard_data = {
            "top_talker": "-",
            "packets_per_sec": 0,
            "bytes_per_sec": 0,
            "last_attack": "None",
            "attack_log": [],
            "blocked_hosts": []
        }

        self.write_dashboard()
        self.monitor_thread = eventlet.spawn(self.unblock_monitor)

        print("Ryu Controller with Auto-Unblock Started")

    def write_dashboard(self):
        with open("live_stats.json", "w") as f:
            json.dump(self.dashboard_data, f, indent=2)

    def unblock_monitor(self):
        while True:
            current_time = time.time()
            to_unblock = []

            for ip, block_time in list(self.block_times.items()):
                if current_time - block_time > self.unblock_after:
                    to_unblock.append(ip)

            for ip in to_unblock:
                if ip in self.blocked_ips:
                    self.blocked_ips.remove(ip)

                if ip in self.block_times:
                    del self.block_times[ip]

                if ip in self.alert_done:
                    self.alert_done.remove(ip)

                if ip in self.port_scan_tracker:
                    del self.port_scan_tracker[ip]

                if ip in self.port_scan_time:
                    del self.port_scan_time[ip]

                if ip in self.src_windows:
                    del self.src_windows[ip]

                print(f"[AUTO-UNBLOCK] Host {ip} is now allowed again")

            self.dashboard_data["blocked_hosts"] = sorted(list(self.blocked_ips))
            self.write_dashboard()

            eventlet.sleep(2)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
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

    def add_flow(self, datapath, priority, match, actions, idle_timeout=0, hard_timeout=0):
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

    def block_host(self, datapath, ip):
        if ip in self.blocked_ips:
            return

        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
        actions = []

        # temporary block
        self.add_flow(datapath, 100, match, actions, idle_timeout=30, hard_timeout=30)

        self.blocked_ips.add(ip)
        self.block_times[ip] = time.time()

        self.dashboard_data["blocked_hosts"] = sorted(list(self.blocked_ips))
        self.write_dashboard()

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

    def update_dashboard_stats(self, src_ip, dst_ip):
        # clearer graph spike
        pps = self.packet_rate(src_ip)
        bps = pps * 64

        self.dashboard_data["top_talker"] = src_ip
        self.dashboard_data["packets_per_sec"] = pps
        self.dashboard_data["bytes_per_sec"] = bps
        self.write_dashboard()

    def log_attack(self, attack_type, src_ip, dst_ip, extra=""):
        line = f"{attack_type} | attacker={src_ip} | victim={dst_ip}"
        if extra:
            line += f" | {extra}"

        self.dashboard_data["last_attack"] = attack_type
        self.dashboard_data["attack_log"].append(line)
        self.write_dashboard()

        with open("alerts.log", "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {line}\n")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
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

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        # ARP forwarding
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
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

            if src_ip in self.blocked_ips:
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

            self.update_dashboard_stats(src_ip, dst_ip)

            pkt_rate = self.packet_rate(src_ip)

            # -------- PORT SCAN DETECTION --------
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)

            dst_port = None
            if tcp_pkt:
                dst_port = tcp_pkt.dst_port
            elif udp_pkt:
                dst_port = udp_pkt.dst_port

            if dst_port is not None:
                # reset every 10 seconds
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

                    self.block_host(datapath, src_ip)
                    self.log_attack(
                        "PortScan",
                        src_ip,
                        dst_ip,
                        f"ports_scanned={len(self.port_scan_tracker[src_ip])}"
                    )

                    print(f"Host {src_ip} has been blocked\n")
                    return

            # -------- ICMP FLOOD --------
            if proto == 1 and pkt_rate >= 150 and src_ip not in self.alert_done:
                self.alert_done.add(src_ip)
                attack_type = "ICMP Flood"

                print("\nATTACK DETECTED")
                print("Type:", attack_type)
                print("Attacker:", src_ip)
                print("Victim:", dst_ip)
                print("Rate:", pkt_rate, "packets/sec")

                self.block_host(datapath, src_ip)
                self.log_attack(attack_type, src_ip, dst_ip, f"rate={pkt_rate}")

                print(f"Host {src_ip} has been blocked\n")
                return

            # -------- UDP FLOOD --------
            if proto == 17 and pkt_rate >= 80 and src_ip not in self.alert_done:
                self.alert_done.add(src_ip)
                attack_type = "UDP Flood"

                print("\nATTACK DETECTED")
                print("Type:", attack_type)
                print("Attacker:", src_ip)
                print("Victim:", dst_ip)
                print("Rate:", pkt_rate, "packets/sec")

                self.block_host(datapath, src_ip)
                self.log_attack(attack_type, src_ip, dst_ip, f"rate={pkt_rate}")

                print(f"Host {src_ip} has been blocked\n")
                return

            # -------- TCP FLOOD --------
            if proto == 6 and pkt_rate >= 120 and src_ip not in self.alert_done:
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
                print("Rate:", pkt_rate, "packets/sec")

                self.block_host(datapath, src_ip)
                self.log_attack(attack_type, src_ip, dst_ip, f"rate={pkt_rate}")

                print(f"Host {src_ip} has been blocked\n")
                return

        # normal forwarding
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
