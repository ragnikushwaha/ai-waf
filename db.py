import sqlite3
from contextlib import contextmanager

DATABASE = 'waf_logs.db'

@contextmanager
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT,
                method TEXT,
                path TEXT,
                query TEXT,
                body TEXT,
                user_agent TEXT,
                is_malicious BOOLEAN,
                confidence REAL,
                action TEXT,
                response_status INTEGER
            )
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON requests(timestamp)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_action ON requests(action)')

def log_request(data):
    with get_db() as conn:
        conn.execute('''
            INSERT INTO requests 
            (source_ip, method, path, query, body, user_agent, is_malicious, confidence, action, response_status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            data['source_ip'], data['method'], data['path'], data['query'],
            data['body'], data['user_agent'], data['is_malicious'],
            data['confidence'], data['action'], data['response_status']
        ))

def get_stats():
    with get_db() as conn:
        total = conn.execute('SELECT COUNT(*) as count FROM requests').fetchone()['count']
        blocked = conn.execute('SELECT COUNT(*) as count FROM requests WHERE action = "block"').fetchone()['count']
        allowed = total - blocked
        
        trend = conn.execute('''
            SELECT 
                strftime('%Y-%m-%d %H:00:00', timestamp) as hour,
                COUNT(*) as total,
                SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) as blocked
            FROM requests
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY hour
            ORDER BY hour
        ''').fetchall()
        
        top_paths = conn.execute('''
            SELECT path, COUNT(*) as attacks
            FROM requests
            WHERE action = 'block'
            GROUP BY path
            ORDER BY attacks DESC
            LIMIT 10
        ''').fetchall()
        
        return {
            'total_requests': total,
            'blocked_requests': blocked,
            'allowed_requests': allowed,
            'block_percentage': round((blocked / total * 100), 2) if total > 0 else 0,
            'trend': [{'hour': row['hour'], 'total': row['total'], 'blocked': row['blocked']} for row in trend],
            'top_attacked_paths': [{'path': row['path'], 'attacks': row['attacks']} for row in top_paths]
        }

def get_recent_logs(limit=50):
    with get_db() as conn:
        logs = conn.execute('''
            SELECT id, timestamp, source_ip, method, path, is_malicious, confidence, action, response_status
            FROM requests
            ORDER BY timestamp DESC
            LIMIT ?
        ''', (limit,)).fetchall()
        return [dict(log) for log in logs]
