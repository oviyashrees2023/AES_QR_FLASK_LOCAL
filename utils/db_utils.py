import sqlite3
import config
import datetime

DB_PATH = config.DB_PATH

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        public_key TEXT NOT NULL,
        private_key_enc TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS shares (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL,
        recipient_id INTEGER NOT NULL,
        filename TEXT NOT NULL,
        enc_path TEXT NOT NULL,
        wrapped_key_b64 TEXT NOT NULL,
        expires_at DATETIME,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(owner_id) REFERENCES users(id),
        FOREIGN KEY(recipient_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT,
        details TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    """)
    conn.commit()
    conn.close()

# user helpers
def create_user(username, password_hash, public_key_pem, private_key_enc_pem):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("INSERT INTO users (username,password_hash,public_key,private_key_enc) VALUES (?,?,?,?)",
                (username, password_hash, public_key_pem, private_key_enc_pem))
    conn.commit()
    uid = cur.lastrowid
    conn.close()
    return uid

def get_user_by_username(username):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    return row

def get_user_by_id(uid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    return row

# shares
def insert_share(owner_id, recipient_id, filename, enc_path, wrapped_key_b64, expires_at=None):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("INSERT INTO shares (owner_id,recipient_id,filename,enc_path,wrapped_key_b64,expires_at) VALUES (?,?,?,?,?,?)",
                (owner_id, recipient_id, filename, enc_path, wrapped_key_b64, expires_at))
    conn.commit()
    sid = cur.lastrowid
    conn.close()
    return sid

def get_share_by_id(sid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM shares WHERE id=?", (sid,)).fetchone()
    conn.close()
    return row

# logs
def add_log(user_id, action, details=""):
    conn = get_conn()
    conn.execute("INSERT INTO logs (user_id, action, details) VALUES (?,?,?)", (user_id, action, details))
    conn.commit()
    conn.close()

def list_logs(user_id=None, limit=200):
    conn = get_conn()
    if user_id:
        rows = conn.execute("SELECT * FROM logs WHERE user_id=? ORDER BY timestamp DESC LIMIT ?", (user_id, limit)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM logs ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return rows
