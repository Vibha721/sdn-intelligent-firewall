from flask import Flask, render_template_string, jsonify, Response
import io
import json
import math
import os
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import wave

app = Flask(__name__)

STATUS_FILE = "live_stats.json"

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Firewall Mobile Dashboard</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #111827;
            color: white;
            padding: 16px;
        }
        .card {
            background: #1f2937;
            padding: 16px;
            margin-bottom: 12px;
            border-radius: 12px;
        }
        .title { font-size: 14px; opacity: 0.8; }
        .value { font-size: 22px; font-weight: bold; margin-top: 6px; }
        .danger { color: #f87171; }
        .warn { color: #facc15; }
        .safe { color: #4ade80; }
        #soundBtn {
            width: 100%;
            padding: 14px;
            margin-bottom: 12px;
            font-size: 16px;
            border: none;
            border-radius: 12px;
            background: #2563eb;
            color: white;
            cursor: pointer;
        }
        #soundBtn.on { background: #16a34a; }
        .chart-box {
            background: white;
            border-radius: 12px;
            padding: 8px;
        }
        .alert-flash { animation: flash 0.6s 3; }
        @keyframes flash {
            0%, 100% { background: #1f2937; }
            50% { background: #7f1d1d; }
        }
    </style>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body>
    <button id="soundBtn">🔔 Tap to enable alert sound</button>
    <div id="soundStatus" style="margin:-4px 0 12px; font-size:14px; opacity:0.85;">Sound not enabled yet</div>
    <div class="card" id="statusCard"><div class="value safe" id="statusText">System is SAFE</div></div>

    <div class="card" id="attackCard">
        <div class="title">Last Attack</div>
        <div class="value danger" id="attack">None</div>
    </div>

    <div class="card">
        <div class="title">Last Warning</div>
        <div class="value warn" id="warning">None</div>
    </div>

    <div class="card">
        <div class="title">Packets/sec</div>
        <div class="value" id="pps">0</div>
    </div>

    <div class="card">
        <div class="title">Bytes/sec</div>
        <div class="value" id="bps">0</div>
    </div>

    <div class="card">
        <div class="title">Top Talker</div>
        <div class="value" id="top">-</div>
    </div>

    <div class="card" id="blockedCard">
        <div class="title">Blocked Hosts</div>
        <div class="value" id="blocked">None</div>
    </div>

    <div class="card">
        <div class="title">Attack Log</div>
        <ul id="attackLog"><li>No attack log entries</li></ul>
    </div>

    <div class="card">
        <div class="title" style="font-size:18px; margin-bottom:10px;">Live Traffic Graph</div>
        <div class="chart-box">
            <canvas id="trafficChart"></canvas>
        </div>
    </div>

    <script>
        // ---------- Chart ----------
        const MAX_POINTS = 30;
        let chart = null;

        if (typeof Chart !== 'undefined') {
            chart = new Chart(document.getElementById('trafficChart'), {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [
                        {
                            label: 'Packets/sec',
                            data: [],
                            borderColor: 'blue',
                            backgroundColor: 'rgba(0,0,255,0.1)',
                            tension: 0.3,
                            fill: true,
                            yAxisID: 'y'
                        },
                        {
                            label: 'Bytes/sec',
                            data: [],
                            borderColor: 'red',
                            backgroundColor: 'rgba(255,0,0,0.1)',
                            tension: 0.3,
                            fill: true,
                            yAxisID: 'y1'
                        }
                    ]
                },
                options: {
                    animation: false,
                    responsive: true,
                    scales: {
                        y:  { type: 'linear', position: 'left',  beginAtZero: true,
                              title: { display: true, text: 'Packets/sec' } },
                        y1: { type: 'linear', position: 'right', beginAtZero: true,
                              grid: { drawOnChartArea: false },
                              title: { display: true, text: 'Bytes/sec' } }
                    }
                }
            });
        }

        // ---------- Beep ----------
        // Browsers start AudioContext in the "suspended" state and only let it
        // run after a user tap. The old code called resume() without waiting
        // for it and scheduled the test beep immediately, so on many phones
        // the beep was scheduled while the context was still suspended and
        // never heard. Fix: await resume() and only beep once the context
        // reports state === "running".
        let audioCtx = null;
        let soundOn = false;
        let currentAttack = 'None';
        let currentBlocked = 'None';
        const btn = document.getElementById('soundBtn');

        async function ensureAudio() {
            const AudioCtor = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtor) return false;
            if (!audioCtx || audioCtx.state === 'closed') {
                audioCtx = new AudioCtor();
            }
            if (audioCtx.state === 'suspended' || audioCtx.state === 'interrupted') {
                try { await audioCtx.resume(); } catch (e) { /* handled below */ }
            }
            return audioCtx.state === 'running';
        }

        const soundStatus = document.getElementById('soundStatus');
        const beepAudio = new Audio('/beep.wav');
        beepAudio.preload = 'auto';
        beepAudio.volume = 1.0;

        async function beep(times) {
            times = times || 3;
            if (navigator.vibrate) navigator.vibrate(300);
            if (!soundOn) return false;

            // First try a normal WAV file served by Flask. This avoids
            // WebAudio problems seen in some Ubuntu browser setups.
            try {
                const player = beepAudio.cloneNode();
                player.volume = 1.0;
                await player.play();
                soundStatus.textContent = 'Sound status: beep playing';
                return true;
            } catch (audioError) {
                console.warn('WAV beep failed, trying WebAudio', audioError);
            }

            // Fallback: WebAudio oscillator.
            const ready = await ensureAudio();
            if (!ready) {
                btn.textContent = '🔔 Tap again to enable alert sound';
                btn.classList.remove('on');
                soundStatus.textContent = 'Sound status: browser blocked audio';
                soundOn = false;
                return false;
            }
            const startAt = audioCtx.currentTime + 0.03;
            for (let i = 0; i < times; i++) {
                const osc = audioCtx.createOscillator();
                const gain = audioCtx.createGain();
                osc.type = 'sine';
                osc.frequency.value = 1000;
                const t = startAt + i * 0.75;
                gain.gain.setValueAtTime(0.0001, t);
                gain.gain.exponentialRampToValueAtTime(0.5, t + 0.02);
                gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.58);
                osc.connect(gain);
                gain.connect(audioCtx.destination);
                osc.start(t);
                osc.stop(t + 0.62);
            }
            soundStatus.textContent = 'Sound status: WebAudio beep playing';
            return true;
        }

        btn.addEventListener('click', async () => {
            soundOn = true;
            btn.textContent = '🔔 Alert sound enabled';
            btn.classList.add('on');
            await ensureAudio();
            try {
                beepAudio.volume = 0;
                await beepAudio.play();
                beepAudio.pause();
                beepAudio.currentTime = 0;
                beepAudio.volume = 1.0;
            } catch (e) { /* WebAudio fallback remains available */ }
            soundStatus.textContent = 'Sound status: enabled — one beep only when a new attack is detected';
        });

        // Phones can suspend audio when the tab goes to the background.
        document.addEventListener('visibilitychange', () => {
            if (!document.hidden && soundOn) ensureAudio();
        });

        function flash(id) {
            const el = document.getElementById(id);
            el.classList.remove('alert-flash');
            void el.offsetWidth;
            el.classList.add('alert-flash');
        }

        // ---------- Polling ----------
        let lastAlertKey = null;   // null = first load, don't beep
        let lastBeepAt = 0;

        async function refreshData() {
            try {
                const res = await fetch('/status-json', { cache: 'no-store' });
                const data = await res.json();

                const attack = data.last_attack || 'None';
                const blockedList = data.blocked_hosts || [];
                const blockedStr = blockedList.join(', ') || 'None';
                const pps = Number(data.packets_per_sec) || 0;
                const bps = Number(data.bytes_per_sec) || 0;

                currentAttack = attack;
                currentBlocked = blockedStr;

                document.getElementById('attack').innerText = attack;
                document.getElementById('warning').innerText = data.last_warning || 'None';
                document.getElementById('pps').innerText = pps;
                document.getElementById('bps').innerText = bps;
                document.getElementById('top').innerText = data.top_talker || '-';
                document.getElementById('blocked').innerText = blockedStr;
                const statusText = document.getElementById('statusText');
                if (attack !== 'None' || blockedStr !== 'None') {
                    statusText.textContent = 'Attack Detected: ' + attack;
                    statusText.className = 'value danger';
                } else {
                    statusText.textContent = 'System is SAFE';
                    statusText.className = 'value safe';
                }
                const logEl = document.getElementById('attackLog');
                const logs = (data.attack_log || []).slice(-5).reverse();
                logEl.innerHTML = logs.length
                    ? logs.map(x => '<li>' + String(x).replace(/</g,'&lt;') + '</li>').join('')
                    : '<li>No attack log entries</li>';

                // graph
                if (chart) {
                    chart.data.labels.push(new Date().toLocaleTimeString());
                    chart.data.datasets[0].data.push(pps);
                    chart.data.datasets[1].data.push(bps);
                    if (chart.data.labels.length > MAX_POINTS) {
                        chart.data.labels.shift();
                        chart.data.datasets.forEach(ds => ds.data.shift());
                    }
                    chart.update();
                }

                // One key for the whole alert state. Include alert_id /
                // last_attack_time if the controller writes them, so a repeat
                // of the same attack type still beeps. In the controller, set
                // "alert_id": time.time() ONLY when a new attack is detected,
                // not on every stats write, or this will beep every poll.
                const eventId = data.alert_id || data.last_attack_time || '';
                const alertKey = (attack === 'None' && blockedStr === 'None')
                    ? 'none'
                    : attack + '|' + blockedStr + '|' + eventId;

                const now = Date.now();
                const isNewAlert = lastAlertKey !== null && alertKey !== 'none' && alertKey !== lastAlertKey;
                if (isNewAlert) {
                    if (now - lastBeepAt > 1000) {
                        lastBeepAt = now;
                        beep(1);
                        flash(attack !== 'None' ? 'attackCard' : 'blockedCard');
                    }
                }
                lastAlertKey = alertKey;
            } catch (e) {
                console.error('refresh failed', e);
            }
        }

        setInterval(refreshData, 2000);
        refreshData();
    </script>
</body>
</html>
"""


@app.route("/")
def home():
    return render_template_string(HTML)


def make_beep_wav():
    """One loud 1000 Hz beep as a WAV file, generated by Flask."""
    sample_rate = 44100
    frames = []
    for beep_index in range(1):
        for i in range(int(sample_rate * 0.60)):
            t = i / sample_rate
            envelope = min(1.0, i / 500, (sample_rate * 0.60 - i) / 500)
            value = int(32767 * 0.65 * envelope * math.sin(2 * math.pi * 1000 * t))
            frames.append(struct.pack('<h', value))
        if beep_index < 2:
            frames.extend([struct.pack('<h', 0)] * int(sample_rate * 0.15))
    buffer = io.BytesIO()
    with wave.open(buffer, 'wb') as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(sample_rate)
        wav.writeframes(b''.join(frames))
    return buffer.getvalue()


BEEP_WAV = make_beep_wav()
BEEP_FILE = os.path.join(tempfile.gettempdir(), "firewall_alert_beep.wav")
with open(BEEP_FILE, "wb") as f:
    f.write(BEEP_WAV)


def play_beep_on_ubuntu():
    """Play through Ubuntu speakers, bypassing browser audio entirely."""
    players = [
        ("paplay", ["paplay", BEEP_FILE]),
        ("pw-play", ["pw-play", BEEP_FILE]),
        ("aplay", ["aplay", "-q", BEEP_FILE]),
        ("ffplay", ["ffplay", "-nodisp", "-autoexit", "-loglevel", "quiet", BEEP_FILE]),
    ]
    errors = []
    for name, command in players:
        if not shutil.which(command[0]):
            continue
        try:
            result = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=8,
            )
            if result.returncode == 0:
                return True, f"Ubuntu speaker beep played with {name}"
            errors.append(f"{name}: {(result.stderr or '').strip()[:120]}")
        except Exception as exc:
            errors.append(f"{name}: {exc}")
    if errors:
        return False, "Ubuntu speaker failed (" + "; ".join(errors) + ")"
    return False, "No Ubuntu audio player found (paplay/pw-play/aplay/ffplay)"


def alert_monitor():
    """Beep on Ubuntu when controller writes a new alert_id.

    This works even if the browser tab is muted or WebAudio is blocked,
    as long as Flask is running on the Ubuntu machine with speakers.
    """
    last_alert_id = None
    last_blocked_key = None
    while True:
        try:
            if os.path.exists(STATUS_FILE):
                with open(STATUS_FILE, "r") as f:
                    data = json.load(f)
                alert_id = data.get("alert_id") or data.get("last_attack_time")
                blocked_key = ",".join(sorted(data.get("blocked_hosts") or []))
                attack = data.get("last_attack") or "None"
                if last_alert_id is None:
                    # Do not beep for an old alert already in the file
                    # when the dashboard first starts.
                    last_alert_id = alert_id
                    last_blocked_key = blocked_key
                elif (
                    (alert_id and alert_id != last_alert_id)
                    or (blocked_key and blocked_key != last_blocked_key)
                ):
                    if attack != "None" or blocked_key:
                        ok, message = play_beep_on_ubuntu()
                        print(f"[BEEP] {message}", flush=True)
                    last_alert_id = alert_id
                    last_blocked_key = blocked_key
        except Exception as exc:
            print(f"[BEEP] monitor error: {exc}", flush=True)
        time.sleep(1)


threading.Thread(target=alert_monitor, daemon=True).start()


@app.route("/beep.wav")
def beep_wav():
    response = Response(BEEP_WAV, mimetype="audio/wav")
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/test-beep")
def test_beep():
    ok, message = play_beep_on_ubuntu()
    print(f"[BEEP TEST] {message}", flush=True)
    return jsonify({"ok": ok, "message": message})


@app.route("/status-json")
@app.route("/data")
def status_json():
    if os.path.exists(STATUS_FILE):
        try:
            with open(STATUS_FILE, "r") as f:
                return jsonify(json.load(f))
        except (json.JSONDecodeError, OSError):
            pass  # file may be mid-write; fall through to defaults
    return jsonify({
        "top_talker": "-",
        "packets_per_sec": 0,
        "bytes_per_sec": 0,
        "last_attack": "None",
        "last_warning": "None",
        "blocked_hosts": [],
        "attack_log": []
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)
