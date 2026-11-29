"""Fraud Shield API: risk scoring + SMS OTP step-up.

Run locally:  uvicorn main:app --reload
Run on a host: uvicorn main:app --host 0.0.0.0 --port $PORT   (ONE worker: user baselines live in memory)
"""
import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from features import FeatureEngine, Scorer

BASE = Path(__file__).parent
log = logging.getLogger("fraud_shield")
logging.basicConfig(level=logging.INFO)

API_KEY = os.getenv("FRAUD_SHIELD_API_KEY", "demo-key")
OTP_SECRET = os.getenv("OTP_SECRET") or secrets.token_hex(16)
OTP_TTL_S, MAX_ATTEMPTS = 120, 3
TWILIO = {k: os.getenv(k) for k in ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM")}
SMS_MODE = "twilio" if all(TWILIO.values()) else "mock"
SHOW_DEMO_OTP = SMS_MODE == "mock" and os.getenv("SHOW_DEMO_OTP", "1") == "1"   # demo only, never in production
if API_KEY == "demo-key":
    log.warning("Using the default demo API key. Set FRAUD_SHIELD_API_KEY.")

scorer = Scorer.load(BASE / "models")
engine = FeatureEngine()
state_lock, db_lock = threading.Lock(), threading.Lock()
latencies = deque(maxlen=1000)
counts = {"scored": 0, "mfa_triggered": 0, "approved": 0, "declined": 0}

db = sqlite3.connect(os.getenv("DB_PATH", str(BASE / "fraud_shield.db")), check_same_thread=False)
db.executescript("""
CREATE TABLE IF NOT EXISTS transactions(txn_id TEXT PRIMARY KEY, sender_hash TEXT, amount REAL, score REAL,
    action TEXT, status TEXT, model_version TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS mfa_challenges(challenge_id TEXT PRIMARY KEY, txn_id TEXT, otp_hash TEXT,
    status TEXT, attempts INTEGER, expires_at REAL, sms_status TEXT, sms_ms REAL);
""")

app = FastAPI(title="Fraud Shield", version=scorer.version)
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("ALLOWED_ORIGINS", "*").split(","),
                   allow_methods=["*"], allow_headers=["*"])


@app.exception_handler(RequestValidationError)
async def bad_request(_: Request, exc: RequestValidationError):
    return JSONResponse(status_code=400, content={"detail": jsonable_encoder(exc.errors())})


def auth(x_api_key: str = Header(default="")):
    if not hmac.compare_digest(x_api_key.encode(), API_KEY.encode()):
        raise HTTPException(401, "invalid API key")


class Txn(BaseModel):
    txn_id: str = Field(default_factory=lambda: str(uuid.uuid4()), max_length=64)
    sender_id: str = Field(min_length=1, max_length=64)
    receiver_id: str = Field(min_length=1, max_length=64)
    amount: float = Field(gt=0, le=10_000_000)
    device_id: Optional[str] = Field(default=None, max_length=64)
    timestamp: Optional[datetime] = None                       # local time of the payer; defaults to now
    phone: Optional[str] = Field(default=None, max_length=20)  # E.164, e.g. +919876543210 (needed for real SMS)


class Verify(BaseModel):
    challenge_id: str = Field(max_length=64)
    otp: str = Field(min_length=1, max_length=12)


def h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def otp_hash(challenge_id: str, otp: str) -> str:
    return hmac.new(OTP_SECRET.encode(), f"{challenge_id}:{otp}".encode(), hashlib.sha256).hexdigest()


def send_sms(challenge_id: str, phone: Optional[str], otp: str, amount: float, receiver: str):
    """Runs after the /score response is sent, so SMS time never counts toward scoring latency."""
    t0 = time.perf_counter()
    body = f"Code {otp} to confirm Rs {amount:.2f} to XXXX{receiver[-4:]}. Do not share."
    if SMS_MODE == "twilio" and phone:
        try:
            from twilio.rest import Client
            Client(TWILIO["TWILIO_ACCOUNT_SID"], TWILIO["TWILIO_AUTH_TOKEN"]).messages.create(
                to=phone, from_=TWILIO["TWILIO_FROM"], body=body)
            status = "sent"
        except Exception as e:  # trial accounts only reach verified numbers
            status = f"failed:{type(e).__name__}"
    else:
        status = "mock"
    ms = (time.perf_counter() - t0) * 1000
    log.info("SMS %s to %s in %.0f ms (challenge %s)", status, "***" + (phone or "")[-3:], ms, challenge_id[:8])
    with db_lock:
        db.execute("UPDATE mfa_challenges SET sms_status=?, sms_ms=? WHERE challenge_id=?", (status, ms, challenge_id))
        db.commit()


@app.get("/health")
def health():
    return {"status": "ok", "model_version": scorer.version, "sms_mode": SMS_MODE}


@app.post("/score")
def score(txn: Txn, bg: BackgroundTasks, _: None = Depends(auth)):
    t0 = time.perf_counter()
    with db_lock:
        if db.execute("SELECT 1 FROM transactions WHERE txn_id=?", (txn.txn_id,)).fetchone():
            raise HTTPException(400, "duplicate txn_id")
    dt = txn.timestamp or datetime.now(timezone.utc)
    ts = (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    args = (txn.sender_id, txn.receiver_id, txn.amount, txn.device_id, ts, dt.hour)
    with state_lock:
        feats = engine.compute(*args)
        engine.update(*args)
    s, _p, _i = scorer.score_features(feats)
    flagged = s >= scorer.threshold
    resp = {"txn_id": txn.txn_id, "score": round(s, 4), "decision": "mfa" if flagged else "approve",
            "threshold": round(scorer.threshold, 4), "model_version": scorer.version}
    now = time.time()
    with db_lock:
        db.execute("INSERT INTO transactions VALUES(?,?,?,?,?,?,?,?)",
                   (txn.txn_id, h(txn.sender_id), txn.amount, s, resp["decision"],
                    "held" if flagged else "approved", scorer.version, now))
        if flagged:
            cid, otp = uuid.uuid4().hex, f"{secrets.randbelow(10**6):06d}"
            db.execute("INSERT INTO mfa_challenges VALUES(?,?,?,?,?,?,?,?)",
                       (cid, txn.txn_id, otp_hash(cid, otp), "pending", 0, now + OTP_TTL_S, "queued", None))
        db.commit()
    counts["scored"] += 1
    if flagged:
        counts["mfa_triggered"] += 1
        resp.update(challenge_id=cid, expires_in_s=OTP_TTL_S)
        if SHOW_DEMO_OTP:
            resp["demo_otp"] = otp   # SMS is mocked, so the demo UI needs to show the code
        bg.add_task(send_sms, cid, txn.phone, otp, txn.amount, txn.receiver_id)
    else:
        counts["approved"] += 1
    resp["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    latencies.append(resp["latency_ms"])
    return resp


@app.post("/verify-otp")
def verify_otp(v: Verify, _: None = Depends(auth)):
    with db_lock:
        row = db.execute("SELECT txn_id, otp_hash, status, attempts, expires_at FROM mfa_challenges WHERE challenge_id=?",
                         (v.challenge_id,)).fetchone()
        if not row:
            raise HTTPException(400, "unknown challenge_id")
        txn_id, stored, status, attempts, expires_at = row

        def finish(new_status, txn_status):
            db.execute("UPDATE mfa_challenges SET status=?, attempts=? WHERE challenge_id=?", (new_status, attempts, v.challenge_id))
            db.execute("UPDATE transactions SET status=? WHERE txn_id=?", (txn_status, txn_id))
            db.commit()
            counts["approved" if txn_status == "approved" else "declined"] += 1

        if status == "verified":
            raise HTTPException(400, "challenge already verified")
        if status == "expired":
            raise HTTPException(410, "OTP expired, transaction declined")
        if status == "failed":
            raise HTTPException(429, "too many wrong attempts, transaction declined")
        if time.time() > expires_at:
            finish("expired", "declined")
            raise HTTPException(410, "OTP expired, transaction declined")
        if hmac.compare_digest(otp_hash(v.challenge_id, v.otp.strip()), stored):
            finish("verified", "approved")
            return {"txn_id": txn_id, "status": "approved"}
        attempts += 1
        if attempts >= MAX_ATTEMPTS:
            finish("failed", "declined")
            return {"txn_id": txn_id, "status": "declined", "reason": "too many wrong attempts"}
        db.execute("UPDATE mfa_challenges SET attempts=? WHERE challenge_id=?", (attempts, v.challenge_id))
        db.commit()
        raise HTTPException(400, {"error": "incorrect OTP", "attempts_left": MAX_ATTEMPTS - attempts})


@app.get("/metrics")
def metrics(_: None = Depends(auth)):
    lat = sorted(latencies)
    pct = lambda q: round(lat[min(len(lat) - 1, int(q * len(lat)))], 1) if lat else None
    return {"model_version": scorer.version, "threshold": round(scorer.threshold, 4), "sms_mode": SMS_MODE,
            "counts": counts, "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "n": len(lat)},
            "evaluation": scorer.meta.get("metrics")}


# frontend/ may sit next to main.py or one level up (repo root); mount last so API routes win
FRONTEND = next((p for p in (BASE / "frontend", BASE.parent / "frontend") if p.is_dir()), None)
if FRONTEND:
    app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
