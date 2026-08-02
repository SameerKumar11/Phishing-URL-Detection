import sqlite3

DATABASE = "database/phishing.db"


def get_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()

    # Users Table
   # Users Table
    conn.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        phone TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
""")

    # Reports Table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            url TEXT,
            status TEXT,
            score REAL,
            summary TEXT,
            checked_at TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_report(username, url, status, score, summary, checked_at):
    conn = get_connection()

    conn.execute("""
        INSERT INTO reports
        (username, url, status, score, summary, checked_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (username, url, status, score, summary, checked_at))

    conn.commit()
    conn.close()

def create_user(username, email, phone, password):
    conn = get_connection()

    conn.execute("""
        INSERT INTO users(username, email, phone, password)
        VALUES (?, ?, ?, ?)
    """, (username, email, phone, password))

    conn.commit()
    conn.close()


def create_user(username, email, phone, password):
    conn = get_connection()

    conn.execute("""
        INSERT INTO users(username, email, phone, password)
        VALUES (?, ?, ?, ?)
    """, (username, email, phone, password))

    conn.commit()
    conn.close()


def get_user(login):
    conn = get_connection()

    user = conn.execute("""
        SELECT * FROM users
        WHERE username = ?
           OR email = ?
           OR phone = ?
    """, (login, login, login)).fetchone()

    conn.close()

    if user:
        return dict(user)

    return None


def get_reports(username):
    conn = get_connection()

    rows = conn.execute("""
        SELECT *
        FROM reports
        WHERE username = ?
        ORDER BY id DESC
    """, (username,)).fetchall()

    conn.close()

    return [dict(row) for row in rows]

def create_user(username, email, phone, password):
    conn = get_connection()

    conn.execute("""
        INSERT INTO users(username, email, phone, password)
        VALUES (?, ?, ?, ?)
    """, (username, email, phone, password))

    conn.commit()
    conn.close()


def get_user(login):
    conn = get_connection()

    user = conn.execute("""
        SELECT * FROM users
        WHERE username = ?
           OR email = ?
           OR phone = ?
    """, (login, login, login)).fetchone()

    conn.close()

    if user:
        return dict(user)

    return None