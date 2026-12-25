"""
SDN Intelligent Firewall — Live Animated Topology with Sound Alert
Run: python3 live_topology_anim.py single,3
"""

import sys, os, json, re, math, threading, time

# ── backend selection (fixes "blank window / glitches, no error") ─────────
# TkAgg needs a working Tk install + an actual display. If either is
# missing, matplotlib can produce a blank / flickering window with no
# clear error. We try a few interactive backends before giving up, and if
# NONE work, we print a clear diagnostic instead of silently failing.
import matplotlib

def _pick_backend():
    # On macOS, the native "MacOSX" backend is the most reliable choice
    # (no Tk/X11/display-server issues). Try it first if we're on a Mac,
    # then fall back to the cross-platform options.
    if sys.platform == "darwin":
        candidates = ["MacOSX", "TkAgg", "Qt5Agg"]
    else:
        candidates = ["TkAgg", "Qt5Agg", "GTK3Agg"]

    for name in candidates:
        try:
            matplotlib.use(name, force=True)
            import matplotlib.pyplot as _plt  # noqa: F401
            return name
        except Exception:
            continue
    return None

_chosen_backend = _pick_backend()

if _chosen_backend is None:
    print("=" * 70)
    print("ERROR: No interactive matplotlib backend is available.")
    if sys.platform == "darwin":
        print("You're on macOS but this Python is running inside a Linux")
        print("environment (VM / SSH session) with no display attached.")
        print()
        print("Fix options:")
        print("  1) If this is a Linux VM (Parallels/UTM/VirtualBox), run the")
        print("     script from INSIDE the VM's own desktop window, not from")
        print("     a plain SSH/terminal-only session into it.")
        print("  2) If this is SSH into a remote/cloud Linux box: install")
        print("     XQuartz on your Mac (https://www.xquartz.org), then")
        print("     reconnect with:  ssh -X user@host")
        print("     and re-run the script.")
        print("  3) If running natively on macOS in Terminal/iTerm, ensure")
        print("     Python has Tk support:  brew install python-tk")
    else:
        print("This means there is either no display (e.g. SSH without X11 /")
        print("headless VM / WSL without an X server) or Tkinter/Qt/GTK are")
        print("not installed.")
        print()
        print("Fix options:")
        print("  1) If running locally with a desktop: sudo apt install python3-tk")
        print("  2) If running over SSH: reconnect with 'ssh -X' or 'ssh -Y'")
        print("  3) If in WSL: install an X server (e.g. VcXsrv) and set DISPLAY")
        print("  4) Check DISPLAY is set:  echo $DISPLAY")
    print("=" * 70)
    sys.exit(1)

print(f"[info] using matplotlib backend: {_chosen_backend}", flush=True)

# ── prevent accidentally running multiple instances at once ───────────
# Running this script more than once (e.g. by pressing up-arrow+enter
# again in a new terminal tab) opens multiple overlapping plot windows,
# which can look like "glitching/ghosting" on screen. This guards against
# that.
import atexit
_LOCK_FILE = "/tmp/live_topology_anim.lock"
if os.path.exists(_LOCK_FILE):
    try:
        with open(_LOCK_FILE) as f:
            old_pid = int(f.read().strip())
        os.kill(old_pid, 0)  # raises OSError if that pid isn't running
        print("=" * 70)
        print(f"ERROR: live_topology_anim.py already appears to be running")
        print(f"(PID {old_pid}). Running it twice causes overlapping/")
        print(f"glitching windows. Close the other instance first, or run:")
        print(f"    rm {_LOCK_FILE}")
        print("if you're sure nothing else is running.")
        print("=" * 70)
        sys.exit(1)
    except (OSError, ValueError):
        pass  # stale lock file from a crashed run; ignore and continue

with open(_LOCK_FILE, "w") as f:
    f.write(str(os.getpid()))

@atexit.register
def _cleanup_lock():
    try:
        if os.path.exists(_LOCK_FILE):
            os.remove(_LOCK_FILE)
    except Exception:
        pass

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch
from matplotlib.animation import FuncAnimation
from matplotlib.lines import Line2D

STATS_API = "http://127.0.0.1:5000/stats"
LIVE_JSON = "live_stats.json"

# ── colors ──────────────────────────────────────────────────────────────
BG          = "#0f172a"
C_CTRL      = "#dc2626"
C_SW        = "#2563eb"
C_HOST      = "#475569"
C_WEB       = "#ea580c"
C_ATK       = "#f59e0b"
C_BLOCKED   = "#991b1b"
C_TALKER    = "#7c3aed"
C_CTRL_LINE = "#ef4444"
C_DATA_LINE = "#3b82f6"
C_ATK_LINE  = "#fbbf24"

# ── sound — terminal bell only, no downloads needed ────────────────────
def play_sound(attack_type):
    print(f"\a[ALERT] {attack_type} detected!", flush=True)
    for _ in range(10):
        sys.stdout.write('\a')
        sys.stdout.flush()
        time.sleep(0.5)

# ── parse topo ──────────────────────────────────────────────────────────
def parse_topo(s):
    parts = s.strip().lower().split(",")
    kind  = parts[0]
    sw, ho, li = [], [], []

    if kind == "single":
        n  = int(parts[1]) if len(parts) > 1 else 2
        sw = ["s1"]
        ho = [f"h{i+1}" for i in range(n)]
        li = [("s1", h) for h in ho]

    elif kind == "linear":
        n  = int(parts[1]) if len(parts) > 1 else 2
        sw = [f"s{i+1}" for i in range(n)]
        ho = [f"h{i+1}" for i in range(n)]
        li = [(f"s{i+1}", f"h{i+1}") for i in range(n)]
        li+= [(f"s{i+1}", f"s{i+2}") for i in range(n-1)]

    elif kind == "tree":
        depth  = int(parts[1]) if len(parts) > 1 else 2
        fanout = int(parts[2]) if len(parts) > 2 else 2
        sc, hc = [0], [0]
        def mk_sw():
            sc[0]+=1; name=f"s{sc[0]}"; sw.append(name); return name
        def mk_ho():
            hc[0]+=1; name=f"h{hc[0]}"; ho.append(name); return name
        def build(parent, d):
            for _ in range(fanout):
                if d==1: h=mk_ho(); li.append((parent,h))
                else:    s=mk_sw(); li.append((parent,s)); build(s,d-1)
        build(mk_sw(), depth)

    else:
        sw=["s1"]; ho=["h1","h2"]; li=[("s1","h1"),("s1","h2")]

    return kind, sw, ho, li


# ── layout ──────────────────────────────────────────────────────────────
def make_positions(kind, switches, hosts, links):
    pos = {}

    if kind == "single":
        pos["c0"] = (0.5, 0.90)
        pos["s1"] = (0.5, 0.62)
        n   = len(hosts)
        gap = min(0.12, 0.80 / max(n, 1))
        sx  = 0.5 - (n-1)*gap/2
        for i, h in enumerate(hosts):
            pos[h] = (sx + i*gap, 0.28)

    elif kind == "linear":
        pos["c0"] = (0.5, 0.90)
        n   = len(switches)
        gap = min(0.14, 0.80 / max(n, 1))
        sx  = 0.5 - (n-1)*gap/2
        for i, s in enumerate(switches):
            pos[s] = (sx + i*gap, 0.62)
        for i, h in enumerate(hosts):
            parent = f"s{i+1}"
            pos[h] = (pos[parent][0], 0.28) if parent in pos else (0.5, 0.28)

    elif kind == "tree":
        adj = {}
        for a, b in links:
            adj.setdefault(a,[]).append(b)
            adj.setdefault(b,[]).append(a)
        levels, visited = {}, {switches[0]}
        q = [(switches[0], 0)]
        while q:
            node, lvl = q.pop(0)
            levels[node] = lvl
            for nb in adj.get(node,[]):
                if nb not in visited:
                    visited.add(nb); q.append((nb,lvl+1))
        by_lvl = {}
        for nd, lvl in levels.items():
            by_lvl.setdefault(lvl,[]).append(nd)
        max_lvl = max(levels.values()) if levels else 0

        # Reserve the very top row for the controller so it never
        # overlaps the root switch. Fixed vertical band from 0.92 down
        # to 0.12, evenly split across (controller + switch levels + hosts).
        n_rows = max_lvl + 3  # controller row + each switch level + host row
        row_top, row_bot = 0.92, 0.12
        row_gap = (row_top - row_bot) / max(n_rows - 1, 1)

        pos["c0"] = (0.5, row_top)

        for lvl, nds in by_lvl.items():
            n   = len(nds)
            gap = min(0.14, 0.80/max(n,1))
            sx  = 0.5-(n-1)*gap/2
            y   = row_top - row_gap*(lvl+1)
            for i, nd in enumerate(sorted(nds)):
                pos[nd] = (sx+i*gap, y)

        host_y = row_top - row_gap*(max_lvl+2)
        for a, b in links:
            if b in hosts and a in pos: pos[b]=(pos[a][0],host_y)
            elif a in hosts and b in pos: pos[a]=(pos[b][0],host_y)

    return pos


# ── shared state + polling thread ──────────────────────────────────────
live_stats     = {}
stats_lock     = threading.Lock()
last_log_count = [0]

def get_stats_snapshot():
    """Thread-safe read of live_stats."""
    with stats_lock:
        return dict(live_stats)

def poll_stats():
    global live_stats
    while True:
        new_stats = None
        try:
            import requests
            r = requests.get(STATS_API, timeout=2)
            new_stats = r.json()
        except Exception:
            if os.path.exists(LIVE_JSON):
                try:
                    with open(LIVE_JSON) as f:
                        new_stats = json.load(f)
                except Exception:
                    pass

        if new_stats is not None:
            with stats_lock:
                live_stats = new_stats

            current_atk   = new_stats.get("last_attack", "None")
            current_count = len(new_stats.get("attack_log", []))
            if current_atk != "None" and current_count > last_log_count[0]:
                last_log_count[0] = current_count
                threading.Thread(
                    target=play_sound,
                    args=(current_atk,),
                    daemon=True
                ).start()

        time.sleep(2)


# ── node color ──────────────────────────────────────────────────────────
def get_node_color(name, hosts, tick, stats):
    blocked     = stats.get("blocked_hosts", [])
    talker      = stats.get("top_talker", "")
    atk_log     = stats.get("attack_log", [])
    last_atk    = stats.get("last_attack", "None")
    attacker_ip = ""
    if atk_log:
        am = re.search(r"attacker=(\S+)", atk_log[-1])
        if am: attacker_ip = am.group(1)

    if name == "c0":         return C_CTRL
    if name.startswith("s"): return C_SW
    idx = hosts.index(name)+1 if name in hosts else 0
    ip  = f"10.0.0.{idx}"
    if ip in blocked or name in blocked: return C_BLOCKED
    if ip == attacker_ip and last_atk != "None":
        pulse = math.sin(tick * 0.3)
        r1 = min(255, int(0xf5 + pulse*10))
        g1 = max(0,   int(0x9e - pulse*20))
        return f"#{r1:02x}{g1:02x}0b"
    if ip == talker:  return C_TALKER
    if name == "h1":  return C_WEB
    return C_HOST


# ── draw node ───────────────────────────────────────────────────────────
def draw_node(ax, x, y, label, color, is_atk=False, is_blocked=False):
    W, H = 0.07, 0.055
    if is_atk or is_blocked:
        ax.add_patch(FancyBboxPatch(
            (x-W/2-0.009, y-H/2-0.009), W+0.018, H+0.018,
            boxstyle="round,pad=0.005", facecolor="none",
            edgecolor=C_ATK_LINE if is_atk else "#ef4444",
            linewidth=3.5, zorder=3))
    ax.add_patch(FancyBboxPatch(
        (x-W/2, y-H/2), W, H,
        boxstyle="round,pad=0.005",
        facecolor=color, edgecolor="#1e3a5f",
        linewidth=1.5, zorder=4))
    lines = label.split("\n")
    for i, ln in enumerate(lines):
        dy = (i-(len(lines)-1)/2)*0.020
        ax.text(x, y+dy, ln, ha="center", va="center",
                fontsize=8, fontweight="bold", color="white", zorder=5)


# ── main ────────────────────────────────────────────────────────────────
def main():
    topo_str = sys.argv[1] if len(sys.argv) > 1 else "single,3"
    kind, switches, hosts, links = parse_topo(topo_str)
    pos = make_positions(kind, switches, hosts, links)

    threading.Thread(target=poll_stats, daemon=True).start()

    fig, ax = plt.subplots(figsize=(14, 8))
    fig.patch.set_facecolor(BG)
    try:
        fig.canvas.manager.set_window_title(
            f"SDN Firewall — Live Topology ({topo_str})")
    except Exception:
        pass

    tick_ref = [0]

    def update(frame):
        tick_ref[0] += 1
        tick = tick_ref[0]
        stats = get_stats_snapshot()

        ax.cla()
        ax.set_facecolor(BG)
        ax.set_xlim(0, 1); ax.set_ylim(0, 1)
        ax.axis("off")

        # title
        ax.text(0.5, 0.97,
                f"SDN Intelligent Firewall  —  topo: {topo_str}  |  "
                f"Switches: {len(switches)}  Hosts: {len(hosts)}",
                ha="center", va="top", transform=ax.transAxes,
                fontsize=11, fontweight="bold", color="#f1f5f9")

        # attack info
        last_atk    = stats.get("last_attack", "None")
        atk_log     = stats.get("attack_log", [])
        blocked     = stats.get("blocked_hosts", [])
        attacker_ip, victim_ip = "", ""
        if atk_log:
            last = atk_log[-1]
            am = re.search(r"attacker=(\S+)", last)
            vm = re.search(r"victim=(\S+)",   last)
            if am: attacker_ip = am.group(1)
            if vm: victim_ip   = vm.group(1)

        def ip_to_host(ip):
            try:
                idx = int(ip.split(".")[-1])-1
                return hosts[idx] if 0 <= idx < len(hosts) else ip
            except Exception:
                return ip

        atk_host = ip_to_host(attacker_ip)
        vic_host = ip_to_host(victim_ip)

        # control plane dashed red
        if "c0" in pos:
            c0x, c0y = pos["c0"]
            for sw in switches:
                if sw in pos:
                    ax.add_line(plt.Line2D(
                        [c0x, pos[sw][0]], [c0y, pos[sw][1]],
                        color=C_CTRL_LINE, lw=1.2,
                        linestyle="--", zorder=1))

        # data links
        for a, b in links:
            if a not in pos or b not in pos: continue
            ax1,ay1 = pos[a]; bx1,by1 = pos[b]
            on_path = (last_atk != "None" and
                       (a==atk_host or b==atk_host or
                        a==vic_host  or b==vic_host))
            if on_path:
                pulse  = abs(math.sin(tick*0.25))
                offset = (tick*0.03) % 1.0
                ax.annotate("", xy=(bx1,by1), xytext=(ax1,ay1),
                    arrowprops=dict(arrowstyle="-", color=C_ATK_LINE,
                                    lw=2.5+pulse*2.0,
                                    linestyle=(offset,(4,4))),
                    zorder=2)
                if b == vic_host:
                    ax.annotate("", xy=(bx1,by1),
                        xytext=((ax1+bx1)/2,(ay1+by1)/2),
                        arrowprops=dict(arrowstyle="->",
                                        color=C_ATK_LINE, lw=2),
                        zorder=2)
            else:
                lw = 2.2 if (a.startswith("s") and b.startswith("s")) else 1.3
                ax.add_line(plt.Line2D([ax1,bx1],[ay1,by1],
                    color=C_DATA_LINE, lw=lw, zorder=1))

        # nodes
        for name, label in ([("c0","c0\n(Ryu)")] +
                              [(s,s) for s in switches] +
                              [(h,h) for h in hosts]):
            if name not in pos: continue
            nx, ny = pos[name]
            idx = hosts.index(name)+1 if name in hosts else 0
            ip  = f"10.0.0.{idx}"
            is_blocked  = ip in blocked or name in blocked
            is_attacker = name == atk_host and last_atk != "None"
            is_victim   = name == vic_host  and last_atk != "None"
            color = get_node_color(name, hosts, tick, stats)
            draw_node(ax, nx, ny, label, color,
                      is_atk=is_attacker, is_blocked=is_blocked)
            badge = ("web server" if name=="h1"  else
                     "ATTACKER"   if is_attacker  else
                     "VICTIM"     if is_victim    else
                     "BLOCKED"    if is_blocked   else
                     "top talker" if ip==stats.get("top_talker","") else "")
            if badge:
                bc = ("#fde68a" if is_attacker else
                      "#fca5a5" if is_blocked  else
                      "#bfdbfe" if is_victim   else "#94a3b8")
                ax.text(nx, ny-0.055, badge,
                        ha="center", va="top", fontsize=7,
                        color=bc, fontweight="bold", zorder=6)

        # attack banner
        if last_atk != "None" and attacker_ip:
            pulse = abs(math.sin(tick*0.15))
            ax.text(0.5, 0.50,
                    f"  ATTACK DETECTED: {last_atk}  \n"
                    f"  Attacker: {attacker_ip} ({atk_host})"
                    f"  →  Victim: {victim_ip} ({vic_host})  ",
                    transform=ax.transAxes,
                    ha="center", va="center",
                    fontsize=12, fontweight="bold", color="#fca5a5",
                    bbox=dict(boxstyle="round,pad=0.5",
                              facecolor="#7f1d1d", edgecolor="#ef4444",
                              alpha=0.75+pulse*0.2),
                    zorder=10)

        # live stats
        ax.text(0.01, 0.88,
                f"Top talker : {stats.get('top_talker','-')}\n"
                f"Pkts/sec   : {stats.get('packets_per_sec',0)}\n"
                f"Bytes/sec  : {stats.get('bytes_per_sec',0)}\n"
                f"Last attack: {stats.get('last_attack','None')}\n"
                f"Blocked    : {', '.join(blocked) or 'None'}\n"
                f"Total logs : {len(atk_log)} event(s)",
                transform=ax.transAxes,
                fontsize=8, color="#94a3b8", va="top",
                family="monospace",
                bbox=dict(boxstyle="round,pad=0.4",
                          facecolor="#1e293b", edgecolor="#334155"))

        # legend
        ax.legend(handles=[
            Line2D([0],[0], color=C_CTRL_LINE, lw=1.5,
                   ls="--", label="Control plane"),
            Line2D([0],[0], color=C_DATA_LINE, lw=2.0,
                   label="Data plane"),
            Line2D([0],[0], color=C_ATK_LINE,  lw=2.5,
                   label="Attack path"),
            mpatches.Patch(color=C_CTRL,    label="Controller (c0)"),
            mpatches.Patch(color=C_SW,      label="Switch"),
            mpatches.Patch(color=C_WEB,     label="Web server (h1)"),
            mpatches.Patch(color=C_ATK,     label="Attacker"),
            mpatches.Patch(color=C_BLOCKED, label="Blocked host"),
            mpatches.Patch(color=C_HOST,    label="Normal host"),
        ], loc="lower right", fontsize=7.5,
           facecolor="#1e293b", edgecolor="#334155",
           labelcolor="white", framealpha=0.9)

    ani = FuncAnimation(fig, update, interval=1200, cache_frame_data=False)
    plt.tight_layout()
    plt.show()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        print("=" * 70)
        print("CRASH — full error details below:")
        print("=" * 70)
        traceback.print_exc()
        print("=" * 70)
        sys.exit(1)
