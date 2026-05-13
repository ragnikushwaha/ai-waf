from flask import Flask, request, jsonify, render_template_string
from waf_engine import engine
from db import init_db, log_request, get_stats, get_recent_logs

app = Flask(__name__)

# Initialize database
init_db()

# Paths that bypass WAF
EXCLUDED_PATHS = ['/dashboard', '/api/stats', '/api/logs', '/health']

# HTML Dashboard Template (inline)
DASHBOARD_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI-WAF Monitoring Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #eee;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        h1 {
            font-size: 2.5rem;
            margin-bottom: 20px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            -webkit-background-clip: text;
            background-clip: text;
            color: transparent;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(10px);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid rgba(255, 255, 255, 0.2);
            transition: transform 0.3s;
        }
        .stat-card:hover { transform: translateY(-5px); }
        .stat-title {
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 1px;
            color: #aaa;
            margin-bottom: 10px;
        }
        .stat-value { font-size: 2.5rem; font-weight: bold; color: #fff; }
        .stat-value.safe { color: #4ade80; }
        .stat-value.danger { color: #f87171; }
        .stat-sub { font-size: 0.8rem; color: #aaa; margin-top: 10px; }
        .charts-row {
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 20px;
            margin-bottom: 30px;
        }
        .chart-container {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 20px;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }
        .chart-container h3 { margin-bottom: 15px; color: #ddd; }
        .table-container {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 15px;
            padding: 20px;
            overflow-x: auto;
        }
        table { width: 100%; border-collapse: collapse; }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        }
        th { background: rgba(255, 255, 255, 0.1); font-weight: 600; }
        .badge {
            padding: 4px 8px;
            border-radius: 5px;
            font-size: 0.8rem;
            font-weight: bold;
        }
        .badge.block { background: #f87171; color: #000; }
        .badge.allow { background: #4ade80; color: #000; }
        .badge.malicious { background: #ef4444; color: white; }
        .refresh-info { text-align: right; margin-bottom: 15px; font-size: 0.8rem; color: #aaa; }
        button {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            border: none;
            padding: 10px 20px;
            border-radius: 8px;
            color: white;
            cursor: pointer;
            font-weight: bold;
            margin-left: 10px;
        }
        button:hover { opacity: 0.9; }
        @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.5; } }
        .live {
            animation: pulse 2s infinite;
            display: inline-block;
            width: 10px;
            height: 10px;
            background: #4ade80;
            border-radius: 50%;
            margin-right: 8px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <h1>🛡️ AI-Powered WAF Dashboard</h1>
            <div>
                <span class="live"></span>
                <span>Live Monitoring</span>
                <button onclick="refreshData()">⟳ Refresh</button>
            </div>
        </div>
        <div class="stats-grid" id="statsGrid">
            <div class="stat-card"><div class="stat-title">Total Requests</div><div class="stat-value" id="totalRequests">0</div><div class="stat-sub">All time</div></div>
            <div class="stat-card"><div class="stat-title">Blocked Requests</div><div class="stat-value danger" id="blockedRequests">0</div><div class="stat-sub">Threats neutralized</div></div>
            <div class="stat-card"><div class="stat-title">Allowed Requests</div><div class="stat-value safe" id="allowedRequests">0</div><div class="stat-sub">Legitimate traffic</div></div>
            <div class="stat-card"><div class="stat-title">Block Rate</div><div class="stat-value" id="blockRate">0%</div><div class="stat-sub">Of total traffic</div></div>
        </div>
        <div class="charts-row">
            <div class="chart-container"><h3>📈 Traffic Trend (Last 24 Hours)</h3><canvas id="trendChart"></canvas></div>
            <div class="chart-container"><h3>🎯 Most Attacked Paths</h3><canvas id="pathsChart"></canvas></div>
        </div>
        <div class="table-container">
            <h3>📋 Recent Security Events</h3>
            <table id="logsTable"><thead><tr><th>Time</th><th>Source IP</th><th>Method</th><th>Path</th><th>Action</th><th>Confidence</th><th>Status</th></tr></thead><tbody id="logsBody"><tr><td colspan="7">Loading...</td></tr></tbody></table>
        </div>
    </div>
    <script>
        let trendChart, pathsChart;
        async function fetchStats() { const res = await fetch('/api/stats'); return res.json(); }
        async function fetchLogs() { const res = await fetch('/api/logs'); return res.json(); }
        function updateStats(stats) {
            document.getElementById('totalRequests').textContent = stats.total_requests;
            document.getElementById('blockedRequests').textContent = stats.blocked_requests;
            document.getElementById('allowedRequests').textContent = stats.allowed_requests;
            document.getElementById('blockRate').textContent = stats.block_percentage + '%';
        }
        function updateTrendChart(trend) {
            const labels = trend.map(t => { const d = new Date(t.hour); return d.toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'}); });
            const totalData = trend.map(t => t.total);
            const blockedData = trend.map(t => t.blocked);
            if (trendChart) {
                trendChart.data.labels = labels;
                trendChart.data.datasets[0].data = totalData;
                trendChart.data.datasets[1].data = blockedData;
                trendChart.update();
            } else {
                const ctx = document.getElementById('trendChart').getContext('2d');
                trendChart = new Chart(ctx, {
                    type: 'line',
                    data: { labels: labels, datasets: [{ label: 'Total Requests', data: totalData, borderColor: '#667eea', backgroundColor: 'rgba(102,126,234,0.1)', tension: 0.4, fill: true }, { label: 'Blocked', data: blockedData, borderColor: '#f87171', backgroundColor: 'rgba(248,113,113,0.1)', tension: 0.4, fill: true }] },
                    options: { responsive: true, maintainAspectRatio: true, plugins: { legend: { labels: { color: '#eee' } } }, scales: { y: { grid: { color: 'rgba(255,255,255,0.1)' }, ticks: { color: '#ccc' } }, x: { grid: { color: 'rgba(255,255,255,0.1)' }, ticks: { color: '#ccc', rotation: 45, maxRotation: 45 } } } }
                });
            }
        }
        function updatePathsChart(paths) {
            const labels = paths.map(p => p.path.length > 30 ? p.path.substring(0,27)+'...' : p.path);
            const data = paths.map(p => p.attacks);
            if (pathsChart) {
                pathsChart.data.labels = labels;
                pathsChart.data.datasets[0].data = data;
                pathsChart.update();
            } else {
                const ctx = document.getElementById('pathsChart').getContext('2d');
                pathsChart = new Chart(ctx, { type: 'bar', data: { labels: labels, datasets: [{ label: 'Attack Count', data: data, backgroundColor: '#f87171', borderRadius: 5 }] }, options: { responsive: true, maintainAspectRatio: true, plugins: { legend: { labels: { color: '#eee' } } }, scales: { y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.1)' }, ticks: { color: '#ccc' } }, x: { grid: { color: 'rgba(255,255,255,0.1)' }, ticks: { color: '#ccc', rotation: 45, maxRotation: 45 } } } } });
            }
        }
        function updateLogsTable(logs) {
            const tbody = document.getElementById('logsBody');
            if (!logs.length) { tbody.innerHTML = '<tr><td colspan="7">No logs yet</td></tr>'; return; }
            tbody.innerHTML = logs.map(log => {
                const date = new Date(log.timestamp);
                const timeStr = date.toLocaleString();
                const actionClass = log.action === 'block' ? 'block' : 'allow';
                const confidence = (log.confidence * 100).toFixed(1) + '%';
                return `<tr><td>${timeStr}</td><td>${log.source_ip || 'unknown'}</td><td>${log.method}</td><td style="max-width:200px; overflow:hidden; text-overflow:ellipsis;" title="${log.path}">${log.path.substring(0,50)}</td><td><span class="badge ${actionClass}">${log.action.toUpperCase()}</span></td><td>${confidence}</td><td>${log.response_status}</td></tr>`;
            }).join('');
        }
        async function refreshData() {
            try {
                const stats = await fetchStats();
                const logs = await fetchLogs();
                updateStats(stats);
                updateTrendChart(stats.trend);
                updatePathsChart(stats.top_attacked_paths);
                updateLogsTable(logs);
            } catch (err) { console.error('Failed to fetch data:', err); }
        }
        refreshData();
        setInterval(refreshData, 5000);
    </script>
</body>
</html>
'''

# WAF Middleware
@app.before_request
def waf_middleware():
    if any(request.path.startswith(path) for path in EXCLUDED_PATHS):
        return None
    
    request_data = {
        'method': request.method,
        'path': request.path,
        'query': request.query_string.decode('utf-8', errors='ignore')[:1000],
        'body': request.get_data(as_text=True, max_length=2000, cache=True)[:2000] if request.method in ['POST', 'PUT', 'PATCH'] else '',
        'source_ip': request.remote_addr,
        'user_agent': request.headers.get('User-Agent', '')[:200]
    }
    
    is_malicious, confidence = engine.predict(request_data)
    action = 'block' if is_malicious else 'allow'
    response_status = 403 if is_malicious else 200
    
    log_request({
        'source_ip': request_data['source_ip'],
        'method': request_data['method'],
        'path': request_data['path'],
        'query': request_data['query'],
        'body': request_data['body'],
        'user_agent': request_data['user_agent'],
        'is_malicious': is_malicious,
        'confidence': confidence,
        'action': action,
        'response_status': response_status
    })
    
    if is_malicious:
        return jsonify({'error': 'Request blocked by AI-WAF', 'confidence': confidence, 'reason': 'Potential malicious payload detected'}), 403

# Routes
@app.route('/dashboard')
def dashboard():
    return render_template_string(DASHBOARD_TEMPLATE)

@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())

@app.route('/api/logs')
def api_logs():
    limit = request.args.get('limit', 100, type=int)
    logs = get_recent_logs(limit)
    # Fix bytes serialization
    for log in logs:
        for key, value in log.items():
            if isinstance(value, bytes):
                log[key] = value.decode('utf-8', errors='replace')
    return jsonify(logs)

@app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'waf_enabled': True})

@app.route('/', defaults={'path': ''})
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH'])
def catch_all(path):
    return jsonify({'message': 'Request processed by protected application', 'path': request.path, 'method': request.method, 'query': request.query_string.decode('utf-8', errors='ignore'), 'status': 'allowed_by_waf'}), 200

if __name__ == '__main__':
    print("""
    ╔══════════════════════════════════════════╗
    ║      AI-Powered WAF is Running!          ║
    ╠══════════════════════════════════════════╣
    ║  Dashboard: http://localhost:5000/dashboard ║
    ║  Protected API: http://localhost:5000/   ║
    ║                                          ║
    ║  Test malicious requests:                ║
    ║  curl "http://localhost:5000/search?q=<script>" ║
    ╚══════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
