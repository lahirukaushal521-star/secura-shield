import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "secura_shield.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            scan_data TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            user_email TEXT
        )
    """)
    conn.commit()
    conn.close()

def save_scan(domain: str, risk_score: int, scan_data: dict, user_email: str = None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scan_history (domain, risk_score, scan_data, scanned_at, user_email) VALUES (?, ?, ?, ?, ?)",
        (domain, risk_score, json.dumps(scan_data), datetime.now().isoformat(), user_email)
    )
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id

def get_scan_history(limit: int = 20, user_email: str = None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    if user_email:
        cursor.execute(
            "SELECT id, domain, risk_score, scanned_at FROM scan_history WHERE user_email = ? ORDER BY id DESC LIMIT ?",
            (user_email, limit)
        )
    else:
        cursor.execute(
            "SELECT id, domain, risk_score, scanned_at FROM scan_history ORDER BY id DESC LIMIT ?",
            (limit,)
        )
    rows = cursor.fetchall()
    conn.close()

    return [
        {"id": r[0], "domain": r[1], "risk_score": r[2], "scanned_at": r[3]}
        for r in rows
    ]

def get_scan_by_id(scan_id: int):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT scan_data FROM scan_history WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return json.loads(row[0])
    return None

def get_domain_risk_trend(domain: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT risk_score, scanned_at FROM scan_history WHERE domain = ? ORDER BY id ASC",
        (domain,)
    )
    rows = cursor.fetchall()
    conn.close()
    return [{"risk_score": r[0], "scanned_at": r[1]} for r in rows]


def delete_scan_by_id(scan_id: int):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
    affected = cursor.rowcount
    conn.commit()
    conn.close()
    return affected > 0


def init_code_scan_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS code_scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            total_files INTEGER DEFAULT 0,
            secrets_count INTEGER DEFAULT 0,
            python_issues INTEGER DEFAULT 0,
            dart_issues INTEGER DEFAULT 0,
            scan_data TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            user_email TEXT,
            pdf_report TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_code_scan(source, risk_score, scan_data, user_email=None, pdf_report=None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    stats = scan_data.get('file_stats', {})
    cursor.execute(
        "INSERT INTO code_scan_history (source, risk_score, total_files, secrets_count, python_issues, dart_issues, scan_data, scanned_at, user_email, pdf_report) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            source,
            risk_score,
            stats.get('total_files', 0),
            len(scan_data.get('secrets', [])),
            len(scan_data.get('python_issues', [])),
            len(scan_data.get('dart_issues', [])),
            json.dumps(scan_data),
            datetime.now().isoformat(),
            user_email,
            pdf_report
        )
    )
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id


def get_code_scan_history(limit=20):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, source, risk_score, total_files, secrets_count, scanned_at, pdf_report FROM code_scan_history ORDER BY id DESC LIMIT ?",
        (limit,)
    )
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "id": r[0], "source": r[1], "risk_score": r[2],
            "total_files": r[3], "secrets_count": r[4],
            "scanned_at": r[5], "pdf_report": r[6]
        }
        for r in rows
    ]


def get_code_scan_by_id(scan_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT scan_data FROM code_scan_history WHERE id=?", (scan_id,))
    row = cursor.fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def delete_code_scan(scan_id):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM code_scan_history WHERE id=?", (scan_id,))
    affected = cursor.rowcount
    conn.commit()
    conn.close()
    return affected > 0
