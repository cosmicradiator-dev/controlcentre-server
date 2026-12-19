"""Control Centre sync server: username accounts, friend links, shared spending summary, sticky notes, shared whiteboard."""
import hashlib
import os
import re
import secrets
import time
import uuid
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

MONGODB_URI = os.environ.get("MONGODB_URI", "")
SESSION_DAYS = 90
USER_RE = re.compile(r"^[a-z0-9_.]{3,20}$")
BOARD_MAX = 5000

if MONGODB_URI and not MONGODB_URI.startswith("mongomock"):
    import pymongo

    db = pymongo.MongoClient(MONGODB_URI, serverSelectionTimeoutMS=8000).get_database("controlcentre")
else:
    import mongomock

    db = mongomock.MongoClient().db
    if not MONGODB_URI:
        print("WARNING: no MONGODB_URI set - using a temporary in-memory database")

for coll, keys in (("users", [("username", 1)]), ("sessions", [("exp", 1)]), ("friends", [("a", 1), ("b", 1)]),
                   ("notes", [("frm", 1), ("to", 1), ("ts", -1)])):
    try:
        db[coll].create_index(keys)
    except Exception:
        pass

app = FastAPI(title="Control Centre sync")
hits = defaultdict(deque)


def rate_limit(key, limit, per):
    now = time.time()
    q = hits[key]
    while q and now - q[0] > per:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "Too many requests, slow down")
    q.append(now)


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
    return salt.hex() + ":" + h.hex()


def check_pw(pw, stored):
    try:
        salt, h = stored.split(":")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
        return secrets.compare_digest(calc, h)
    except Exception:
        return False


def tokhash(t):
    return hashlib.sha256(t.encode()).hexdigest()


def current_user(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in required")
    s = db.sessions.find_one({"_id": tokhash(authorization[7:])})
    if not s or s["exp"] < time.time():
        raise HTTPException(401, "Session expired")
    u = db.users.find_one({"_id": s["user"]})
    if not u:
        raise HTTPException(401, "Account not found")
    rate_limit("u:" + u["_id"], 240, 60)
    return u


def pub(u):
    return {"id": u["_id"], "username": u["username"], "name": u["username"]}


# ---------------------------------------------------------------- auth
class AuthBody(BaseModel):
    username: str = Field(max_length=40)
    password: str = Field(max_length=200)


def new_session(u):
    token = secrets.token_urlsafe(32)
    db.sessions.insert_one({"_id": tokhash(token), "user": u["_id"], "exp": time.time() + SESSION_DAYS * 86400})
    return {"token": token, "user": pub(u)}


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/auth/register")
def register(body: AuthBody):
    rate_limit("register", 30, 3600)
    name = body.username.strip().lower()
    if not USER_RE.match(name):
        raise HTTPException(400, "Username: 3-20 letters, numbers, _ or .")
    if len(body.password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")
    if db.users.find_one({"username": name}):
        raise HTTPException(409, "That username is taken")
    u = {"_id": uuid.uuid4().hex, "username": name, "pw": hash_pw(body.password), "created": time.time()}
    db.users.insert_one(u)
    return new_session(u)


@app.post("/auth/login")
def login(body: AuthBody):
    name = body.username.strip().lower()
    rate_limit("login:" + name, 10, 600)
    u = db.users.find_one({"username": name})
    if not u or not check_pw(body.password, u.get("pw", "")):
        raise HTTPException(401, "Wrong username or password")
    return new_session(u)


@app.get("/me")
def me(u=Depends(current_user)):
    return pub(u)


@app.delete("/me")
def delete_me(u=Depends(current_user)):
    uid = u["_id"]
    db.notes.delete_many({"$or": [{"frm": uid}, {"to": uid}]})
    db.friends.delete_many({"$or": [{"a": uid}, {"b": uid}]})
    db.boards.delete_many({"_id": {"$regex": uid}})
    db.shares.delete_many({"_id": uid})
    db.sessions.delete_many({"user": uid})
    db.users.delete_one({"_id": uid})
    return {"deleted": True}


@app.post("/logout")
def logout(authorization: str = Header(default="")):
    if authorization.startswith("Bearer "):
        db.sessions.delete_one({"_id": tokhash(authorization[7:])})
    return {"ok": True}


# ---------------------------------------------------------------- friends
def link(uid, other):
    return db.friends.find_one({"$or": [{"a": uid, "b": other}, {"a": other, "b": uid}]})


def accepted(uid, other):
    f = link(uid, other)
    return bool(f and f["status"] == "accepted")


class InviteBody(BaseModel):
    username: str = Field(max_length=40)


@app.post("/friends/invite")
def invite(body: InviteBody, u=Depends(current_user)):
    rate_limit("inv:" + u["_id"], 30, 3600)
    name = body.username.strip().lower()
    if name == u["username"]:
        raise HTTPException(400, "That's you - enter your friend's username")
    t = db.users.find_one({"username": name})
    if not t:
        raise HTTPException(404, "No user called '%s'. Check the spelling." % name)
    f = link(u["_id"], t["_id"])
    if f and f["status"] == "accepted":
        return {"status": "already"}
    if f and f["a"] == t["_id"]:
        db.friends.update_one({"_id": f["_id"]}, {"$set": {"status": "accepted"}})
        return {"status": "accepted"}
    if not f:
        db.friends.insert_one({"a": u["_id"], "b": t["_id"], "status": "pending", "ts": time.time()})
    return {"status": "invited"}


@app.post("/friends/{fid}/accept")
def accept(fid: str, u=Depends(current_user)):
    f = db.friends.find_one({"a": fid, "b": u["_id"], "status": "pending"})
    if not f:
        raise HTTPException(404, "No such request")
    db.friends.update_one({"_id": f["_id"]}, {"$set": {"status": "accepted"}})
    return {"status": "accepted"}


@app.delete("/friends/{fid}")
def unlink(fid: str, u=Depends(current_user)):
    uid = u["_id"]
    db.friends.delete_many({"$or": [{"a": uid, "b": fid}, {"a": fid, "b": uid}]})
    db.notes.delete_many({"$or": [{"frm": uid, "to": fid}, {"frm": fid, "to": uid}]})
    db.boards.delete_one({"_id": pair_id(uid, fid)})
    return {"ok": True}


# ---------------------------------------------------------------- shared summary
NUM = (int, float)
TOP_KEYS = {"total": 0.0, "today": 0.0, "avg": 0.0, "limit": 0.0, "left": 0.0, "limit_pct": 0.0, "per_day": 0.0}
INT_KEYS = {"count": 0, "day": 1, "days": 30, "days_left": 0}
MONEY_KEYS = {"income": 0.0, "balance": 0.0, "saved_total": 0.0, "saved_month": 0.0, "goal": 0.0, "goal_pct": 0.0}


def clean_summary(s, include_money):
    out = {"month_name": str(s.get("month_name", ""))[:12], "prev_name": str(s.get("prev_name", ""))[:6]}
    for k, d in TOP_KEYS.items():
        v = s.get(k, d)
        out[k] = float(v) if isinstance(v, NUM) and abs(v) < 1e9 else d
    for k, d in INT_KEYS.items():
        v = s.get(k, d)
        out[k] = int(v) if isinstance(v, NUM) and 0 <= v < 1000 else d
    dl = s.get("delta")
    out["delta"] = float(dl) if isinstance(dl, NUM) and abs(dl) < 1e6 else None
    out["daily"] = [float(x) for x in (s.get("daily") or [])[:31] if isinstance(x, NUM)]
    out["cats"] = [[str(n)[:24], float(v)] for n, v in (s.get("cats") or [])[:6] if isinstance(v, NUM)]
    out["hide_money"] = not include_money
    if include_money:
        for k, d in MONEY_KEYS.items():
            v = s.get(k, d)
            out[k] = float(v) if isinstance(v, NUM) and abs(v) < 1e10 else d
        out["goal_name"] = str(s.get("goal_name", ""))[:30]
        out["sources"] = [[str(n)[:24], float(v)] for n, v in (s.get("sources") or [])[:6] if isinstance(v, NUM)]
    return out


class ShareBody(BaseModel):
    summary: dict
    include_money: bool = False


@app.put("/share")
def put_share(body: ShareBody, u=Depends(current_user)):
    rate_limit("share:" + u["_id"], 60, 3600)
    db.shares.replace_one({"_id": u["_id"]}, {"_id": u["_id"], "summary": clean_summary(body.summary, body.include_money),
                                                "updated": time.time()}, upsert=True)
    return {"ok": True}


@app.delete("/share")
def stop_share(u=Depends(current_user)):
    db.shares.delete_one({"_id": u["_id"]})
    return {"ok": True}


# ---------------------------------------------------------------- notes
class NoteBody(BaseModel):
    to: str
    text: str = Field(min_length=1, max_length=200)
    color: int = Field(default=0, ge=0, le=3)


@app.post("/notes")
def post_note(body: NoteBody, u=Depends(current_user)):
    rate_limit("note:" + u["_id"], 60, 3600)
    if not accepted(u["_id"], body.to):
        raise HTTPException(403, "You can only send notes to linked friends")
    text = " ".join(body.text.split())
    if not text:
        raise HTTPException(400, "Note is empty")
    n = {"_id": uuid.uuid4().hex, "frm": u["_id"], "to": body.to, "text": text, "color": body.color, "ts": time.time(),
         "read": False, "del_f": False, "del_t": False}
    db.notes.insert_one(n)
    return {"id": n["_id"]}


def note_view(n):
    return {"id": n["_id"], "frm": n["frm"], "to": n["to"], "text": n["text"], "color": n["color"], "ts": n["ts"], "read": n["read"]}


@app.post("/notes/{nid}/read")
def read_note(nid: str, u=Depends(current_user)):
    db.notes.update_one({"_id": nid, "to": u["_id"]}, {"$set": {"read": True}})
    return {"ok": True}


@app.delete("/notes/{nid}")
def del_note(nid: str, u=Depends(current_user)):
    n = db.notes.find_one({"_id": nid, "$or": [{"frm": u["_id"]}, {"to": u["_id"]}]})
    if not n:
        return {"ok": True}
    side = "del_f" if n["frm"] == u["_id"] else "del_t"
    db.notes.update_one({"_id": nid}, {"$set": {side: True}})
    n[side] = True
    if n["del_f"] and n["del_t"]:
        db.notes.delete_one({"_id": nid})
    return {"ok": True}


# ---------------------------------------------------------------- shared whiteboard
def pair_id(x, y):
    return ":".join(sorted((x, y)))


def _edit(base, new):
    """The single contiguous change that turns base into new: (start, end_in_base, replacement)."""
    p, m = 0, min(len(base), len(new))
    while p < m and base[p] == new[p]:
        p += 1
    s = 0
    while s < m - p and base[-1 - s] == new[-1 - s]:
        s += 1
    return p, len(base) - s, new[p:len(new) - s]


def merge3(base, mine, theirs):
    """Combine two people's edits of the same text. Same function lives in the app (social.py)."""
    if mine == theirs or theirs == base:
        return mine
    if mine == base:
        return theirs
    a, b = _edit(base, mine), _edit(base, theirs)
    if a[1] <= b[0]:
        first, second = a, b
    elif b[1] <= a[0]:
        first, second = b, a
    else:  # both changed the same spot: keep theirs, add my new text at the end
        extra = a[2].strip()
        return theirs + (("\n" + extra) if extra else "")
    return base[:first[0]] + first[2] + base[first[1]:second[0]] + second[2] + base[second[1]:]


class BoardBody(BaseModel):
    text: str = Field(max_length=BOARD_MAX)
    base: str = Field(default="", max_length=BOARD_MAX)


@app.get("/board/{fid}")
def get_board(fid: str, u=Depends(current_user)):
    if not accepted(u["_id"], fid):
        raise HTTPException(403, "Not linked")
    b = db.boards.find_one({"_id": pair_id(u["_id"], fid)}) or {}
    return {"text": b.get("text", ""), "rev": b.get("rev", 0), "by": b.get("by", ""), "ts": b.get("ts", 0)}


@app.put("/board/{fid}")
def put_board(fid: str, body: BoardBody, u=Depends(current_user)):
    rate_limit("board:" + u["_id"], 600, 60)
    if not accepted(u["_id"], fid):
        raise HTTPException(403, "Not linked")
    pid = pair_id(u["_id"], fid)
    cur = db.boards.find_one({"_id": pid}) or {"text": "", "rev": 0}
    text = merge3(body.base, body.text, cur["text"])[:BOARD_MAX]
    rev = cur["rev"] + (1 if text != cur["text"] else 0)
    if rev != cur["rev"] or not db.boards.find_one({"_id": pid}):
        db.boards.replace_one({"_id": pid}, {"_id": pid, "text": text, "rev": rev, "by": u["_id"], "ts": time.time()}, upsert=True)
    return {"text": text, "rev": rev}


# ---------------------------------------------------------------- one-call sync
@app.get("/sync")
def sync(u=Depends(current_user)):
    uid = u["_id"]
    friends, shares = [], {}
    for f in db.friends.find({"$or": [{"a": uid}, {"b": uid}]}):
        other = f["b"] if f["a"] == uid else f["a"]
        o = db.users.find_one({"_id": other})
        if not o:
            continue
        status = f["status"] if f["status"] == "accepted" else ("outgoing" if f["a"] == uid else "incoming")
        friends.append({**pub(o), "status": status})
        if status == "accepted":
            sh = db.shares.find_one({"_id": other})
            if sh:
                shares[other] = {"summary": sh["summary"], "updated": sh["updated"]}
    notes = [note_view(n) for n in db.notes.find({"$or": [{"frm": uid, "del_f": False}, {"to": uid, "del_t": False}]})
             .sort("ts", -1).limit(60)]
    return {"me": pub(u), "friends": friends, "shares": shares, "notes": notes, "now": time.time()}
