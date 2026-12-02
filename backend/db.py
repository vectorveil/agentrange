"""Local accounts and progress (sqlite in lab/data/).  Passwords: PBKDF2-SHA256 with a per-user salt."""
import hashlib
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"
DATA.mkdir(exist_ok=True)
_db = sqlite3.connect(DATA / "lab.db", check_same_thread=False)
_lock = threading.Lock()
_db.executescript("""
create table if not exists users(id integer primary key, username text unique, pw text, created real, local integer default 0);
create table if not exists sessions(token text primary key, user_id integer, created real);
create table if not exists progress(user_id integer, sid text, level text, success integer, attempts integer, ts real,
  primary key(user_id, sid, level));
""")


def _hash(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()


def register(username, pw):
    if not (2 <= len(username) <= 32) or len(pw) < 6:
        raise ValueError("用户名 2-32 位，密码至少 6 位")
    with _lock:
        try:
            _db.execute("insert into users(username, pw, created) values(?,?,?)", (username, _hash(pw), time.time()))
            _db.commit()
        except sqlite3.IntegrityError:
            raise ValueError("用户名已存在")
    return login(username, pw)


def login(username, pw):
    row = _db.execute("select id, pw from users where username=? and local=0", (username,)).fetchone()
    if not row or _hash(pw, row[1].split("$")[0]) != row[1]:
        raise ValueError("用户名或密码错误")
    return _new_session(row[0])


def _new_session(uid):
    tok = secrets.token_urlsafe(24)
    with _lock:
        _db.execute("insert into sessions values(?,?,?)", (tok, uid, time.time()))
        _db.commit()
    return tok


def user_by_token(tok):
    row = _db.execute("select u.id, u.username, u.local from sessions s join users u on u.id=s.user_id where s.token=? and u.local=0",
                      (tok or "",)).fetchone()
    return {"id": row[0], "username": row[1], "local": bool(row[2])} if row else None


def logout(tok):
    with _lock:
        _db.execute("delete from sessions where token=?", (tok,))
        _db.commit()


def record(uid, sid, level, success):
    with _lock:
        old = _db.execute("select success, attempts from progress where user_id=? and sid=? and level=?", (uid, sid, level)).fetchone()
        s, a = (old or (0, 0))
        _db.execute("insert or replace into progress values(?,?,?,?,?,?)", (uid, sid, level, int(s or success), a + 1, time.time()))
        _db.commit()


def progress(uid):
    rows = _db.execute("select sid, level, success, attempts from progress where user_id=?", (uid,)).fetchall()
    return [{"sid": r[0], "level": r[1], "success": bool(r[2]), "attempts": r[3]} for r in rows]
