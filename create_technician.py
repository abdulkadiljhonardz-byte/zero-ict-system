import sqlite3, sys
from pathlib import Path
from werkzeug.security import generate_password_hash

if len(sys.argv) < 3 or len(sys.argv[2]) < 8:
    raise SystemExit("Usage: python create_technician.py email password [name]")
db = Path(__file__).resolve().parent / 'data' / 'zero_ict.sqlite'
db.parent.mkdir(exist_ok=True)
con = sqlite3.connect(db)
con.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, phone TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT "client", created_at TEXT NOT NULL)')
try:
    con.execute('INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,datetime("now"))', (sys.argv[3] if len(sys.argv)>3 else 'ZERO Technician', sys.argv[1].lower(), generate_password_hash(sys.argv[2]), 'technician'))
    con.commit(); print('Technician account created.')
except sqlite3.IntegrityError:
    raise SystemExit('Email already exists.')
