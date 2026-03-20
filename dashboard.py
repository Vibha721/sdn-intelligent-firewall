from flask import Flask, jsonify, render_template_string
import json
import os

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>SDN Attack Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #0f172a;
            color: white;
            margin: 20px;
        }
        h1 {
            margin-bottom: 20px;
        }
        .cards {
            display: flex;
            gap: 16px;
            flex-wrap: wrap;
            margin-bottom: 20px;
        }
        .card {
            background: #1e293b;
            padding: 16px;
            border-radius: 14px;
            min-width: 200px;
            box-shadow: 0 4px 16px rgba(0,0,0,0.2);
        }
        .label {
            font-size: 14px;
            opacity: 0.8;
        }
        .value {
            font-size: 22px;
            font-weight: bold;
            margin-top: 6px;
        }
        .panel {
            background: #1e293b;
            padding: 16px;
            border-radius: 14px;
            margin-bottom: 20px;
            box-shadow: 0 4px 16px rgba(0,0,0,0.2);
        }
        canvas {
            background: white;
            border-radius: 10px;
            padding: 10px;
        }
        #attackLog, #blockedHosts {
            white-space: pre-wrap;
            line-height: 1.5;
        }
        .attack {
            color: #fca5a5;
        }
        .blocked {
            color: #fcd34d;
        }
    </style>
</head>
<body>
    <h1>SDN Intelligent Firewall Dashboard</h1>

    <div class="cards">
        <div class="card">
            <div class="label">Top Talker</div>
            <div class="value" id="topTalker">-</div>
        </div>
        <div class="card">
            <div class="label">Packets / sec</div>
            <div class="value" id="pps">0</div>
        </div>
        <div class="card">
            <div class="label">Bytes / sec</div>
            <div class="value" id="bps">0</div>
        </div>
        <div class="card">
            <div class="label">Last Attack</div>
            <div class="value" id="lastAttack">None</div>
        </div>
    </div>

    <div class="panel">
        <h2>Live Traffic Graph</h2>
        <canvas id="trafficChart" width="1000" height="380"></canvas>
    </div>

    <div class="panel">
        <h2>Attack Log</h2>
        <div id="attackLog" class="attack">No attacks yet.</div>
    </div>

    <div class="panel">
        <h2>Blocked Hosts</h2>
        <div id="blockedHosts" class="blocked">No blocked hosts.</div>
    </div>

    <script>
        const ctx = document.getElementById('trafficChart').getContext('2d');

        const trafficChart = new Chart(ctx, {
            type: 'line',
            data: {
                labels: [],
                datasets: [
                    {
                        label: 'Packets/sec',
                        data: [],
                        borderWidth: 3,
                        tension: 0.3
                    },
                    {
                        label: 'Bytes/sec',
                        data: [],
                        borderWidth: 3,
                        tension: 0.3
                    }
                ]
            },
            options: {
                animation: {
                    duration: 700
                },
                responsive: true,
                scales: {
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });

        async function updateDashboard() {
            const response = await fetch('/stats');
            const data = await response.json();

            document.getElementById('topTalker').textContent = data.top_talker || '-';
            document.getElementById('pps').textContent = data.packets_per_sec ?? 0;
            document.getElementById('bps').textContent = data.bytes_per_sec ?? 0;
            document.getElementById('lastAttack').textContent = data.last_attack || 'None';

            const attacks = data.attack_log || [];
            document.getElementById('attackLog').textContent =
                attacks.length ? attacks.join('\\n') : 'No attacks yet.';

            const blocked = data.blocked_hosts || [];
            document.getElementById('blockedHosts').textContent =
                blocked.length ? blocked.join('\\n') : 'No blocked hosts.';

            const label = new Date().toLocaleTimeString();

            trafficChart.data.labels.push(label);
            trafficChart.data.datasets[0].data.push(data.packets_per_sec || 0);
            trafficChart.data.datasets[1].data.push(data.bytes_per_sec || 0);

            if (trafficChart.data.labels.length > 20) {
                trafficChart.data.labels.shift();
                trafficChart.data.datasets[0].data.shift();
                trafficChart.data.datasets[1].data.shift();
            }

            trafficChart.update();
        }

        setInterval(updateDashboard, 2000);
        updateDashboard();
    </script>
</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(HTML)

@app.route("/stats")
def stats():
    if os.path.exists("live_stats.json"):
        with open("live_stats.json", "r") as f:
            return jsonify(json.load(f))
    return jsonify({
        "top_talker": "-",
        "packets_per_sec": 0,
        "bytes_per_sec": 0,
        "last_attack": "None",
        "attack_log": [],
        "blocked_hosts": []
    })

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
