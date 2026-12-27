import os
import re
import secrets
import sqlite3
import sys
from functools import wraps
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import joblib
import pandas as pd
APP_ENV = os.environ.get("APP_ENV", os.environ.get("FLASK_ENV", "development")).lower()\n\nfrom flask import (
    Flask, abort, flash, g, jsonify, redirect, render_template, request,
    session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

from feature_extraction import get_heuristic_flags, get_url_features
from threat_intel import check_threat_intelligence

app = Flask(__name__, instance_relative_config=True)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("PHISHGUARD_DATABASE") or str(Path(app.instance_path) / "phishguard.sqlite3"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1" if APP_ENV == "production" else "0").lower() in {"1", "true", "yes"},
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 7,
    MAX_CONTENT_LENGTH=1024 * 1024,
)

if APP_ENV == "production" and not os.environ.get("SECRET_KEY"):\n    raise RuntimeError("Set a persistent SECRET_KEY environment variable before production deployment.")\n\nMODEL_PATH = BASE_DIR / "models" / "phishing_rf.joblib"
FEATURE_COLUMNS_PATH = BASE_DIR / "models" / "feature_columns.pkl"

if not MODEL_PATH.exists() or not FEATURE_COLUMNS_PATH.exists():
    from training import train_and_save_model
    train_and_save_model()

model = joblib.load(MODEL_PATH)
feature_columns = joblib.load(FEATURE_COLUMNS_PATH)


def get_db():
    if "db" not in g:
        database = Path(app.config["DATABASE"])
        database.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(database)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def init_db():
    database = Path(app.config["DATABASE"])
    database.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                url TEXT NOT NULL,
                prediction TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                confidence REAL NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_scan_history_user_created
                ON scan_history(user_id, created_at DESC, id DESC);
        """)


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


def require_csrf():
    expected = session.get("_csrf_token")
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(400, description="Invalid or missing CSRF token.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("account"))
        return view(*args, **kwargs)
    return wrapped


def save_scan_history(user_id, result):
    db = get_db()
    db.execute(
        """INSERT INTO scan_history (user_id, url, prediction, risk_level, confidence)
           VALUES (?, ?, ?, ?, ?)""",
        (
            user_id, result.get("url", ""), result.get("prediction", "Unknown"),
            result.get("risk_level", "Unknown"), float(result.get("confidence", 0)),
        ),
    )
    db.commit()


def classify_url(url: str) -> dict:
    url_clean = str(url or "").strip()
    if not url_clean:
        return {"error": "URL is required."}

    features = get_url_features(url_clean)
    flags = get_heuristic_flags(url_clean)
    severe_flags = [f for f in flags if f.get("severity") == "high"]
    warning_flags = [f for f in flags if f.get("severity") == "warning"]
    reasons = [f["reason"] for f in flags]

    threat = check_threat_intelligence(url_clean)
    if threat.get("is_malicious"):
        threat_reason = threat.get("details") or f"Identified as malicious in {threat.get('source')}."
        combined_reasons = [threat_reason] + [r for r in reasons if r != threat_reason]
        combined_flags = [{"flag": "THREAT_INTEL", "severity": "high", "reason": threat_reason}] + flags
        return {
            "url": url_clean, "prediction": "Phishing", "risk_level": "Critical / Blocklisted",
            "confidence": 100.0, "raw_label": 1, "reasons": combined_reasons,
            "flags": combined_flags, "threat_intel": threat, "phishing_prob": 100.0,
            "features": features,
        }

    feature_df = pd.DataFrame([features]).reindex(columns=feature_columns, fill_value=0)
    probabilities = model.predict_proba(feature_df)[0]
    p_phish = float(probabilities[1]) if len(probabilities) > 1 else float(probabilities[0])

    if len(severe_flags) >= 1:
        prediction, risk_level = "Phishing", "High Risk"
        confidence, raw_label = float(max(96.0, round(max(p_phish, 0.96) * 100, 2))), 1
    elif p_phish >= 0.70:
        prediction, risk_level = "Phishing", "High Risk"
        confidence, raw_label = float(round(p_phish * 100, 2)), 1
    elif p_phish >= 0.35 or len(warning_flags) >= 1:
        prediction, risk_level = "Suspicious", "Moderate Risk / Warning"
        confidence, raw_label = float(round(max(p_phish, 1.0 - p_phish) * 100, 2)), 2
    else:
        prediction, risk_level = "Legitimate", "Low Risk / Safe"
        confidence, raw_label = float(round((1.0 - p_phish) * 100, 2)), 0
        if not reasons:
            reasons = [
                "Passed all heuristic security checks",
                "Valid HTTPS encryption present",
                "Standard domain and path structure",
            ]

    return {
        "url": url_clean, "prediction": prediction, "risk_level": risk_level,
        "confidence": confidence, "raw_label": raw_label, "reasons": reasons,
        "flags": flags, "threat_intel": threat,
        "phishing_prob": float(round(p_phish * 100, 2)), "features": features,
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/account", methods=["GET"])
def account():
    return render_template("account.html", current_user=get_current_user())


def get_current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_db().execute(
        "SELECT id, username, email FROM users WHERE id = ?", (user_id,)
    ).fetchone()


@app.route("/register", methods=["POST"])
def register():
    require_csrf()
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirmation = request.form.get("confirm_password", "")

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
        flash("Username must be 3–30 characters (letters, numbers, _, . or -).", "error")
        return redirect(url_for("account"))
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        flash("Enter a valid email address.", "error")
        return redirect(url_for("account"))
    if len(password) < 12 or len(password) > 256:
        flash("Password must contain between 12 and 256 characters.", "error")
        return redirect(url_for("account"))
    if password != confirmation:
        flash("Passwords do not match.", "error")
        return redirect(url_for("account"))

    try:
        db = get_db()
        cursor = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, generate_password_hash(password)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        flash("That username or email is already registered.", "error")
        return redirect(url_for("account"))

    session.clear()
    session["user_id"] = cursor.lastrowid
    session.permanent = True
    csrf_token()
    flash("Your account was created successfully.", "success")
    return redirect(url_for("home"))


@app.route("/login", methods=["POST"])
def login():
    require_csrf()
    identity = request.form.get("identity", "").strip()
    password = request.form.get("password", "")
    user = get_db().execute(
        "SELECT id, password_hash FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE",
        (identity, identity),
    ).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        flash("Invalid username/email or password.", "error")
        return redirect(url_for("account"))

    session.clear()
    session["user_id"] = user["id"]
    session.permanent = True
    csrf_token()
    flash("You are now logged in.", "success")
    return redirect(url_for("home"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    require_csrf()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("account"))


@app.route("/api/me", methods=["GET"])
def api_me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False}), 200
    return jsonify({"authenticated": True, "username": user["username"]})


@app.route("/api/history", methods=["GET", "DELETE"])
@login_required
def api_history():
    if request.method == "DELETE":
        require_csrf()
        db = get_db()
        db.execute("DELETE FROM scan_history WHERE user_id = ?", (session["user_id"],))
        db.commit()
        return jsonify({"deleted": True})

    rows = get_db().execute(
        """SELECT id, url, prediction, risk_level, confidence, created_at
           FROM scan_history WHERE user_id = ?
           ORDER BY created_at DESC, id DESC LIMIT 100""",
        (session["user_id"],),
    ).fetchall()
    return jsonify({"history": [dict(row) for row in rows]})


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json(silent=True) or request.form
    url = (data or {}).get("url", "")
    if session.get("user_id"):
        require_csrf()
    if not url or not str(url).strip():
        return jsonify({"error": "URL is required."}), 400
    result = classify_url(str(url).strip())
    if "error" in result:
        return jsonify(result), 400
    if session.get("user_id"):
        save_scan_history(session["user_id"], result)
    return jsonify(result)


@app.route("/api/predict", methods=["POST"])
def api_predict():
    return predict()


@app.route("/batch_predict", methods=["POST"])
def batch_predict():
    if session.get("user_id"):
        require_csrf()
    data = request.get_json(silent=True) or {}
    urls = data.get("urls", [])
    if not isinstance(urls, list):
        return jsonify({"error": "urls must be a list of URL strings."}), 400

    clean_urls = [str(u).strip() for u in urls if str(u).strip()][:50]
    results = [classify_url(u) for u in clean_urls]
    if session.get("user_id"):
        for result in results:
            if "error" not in result:
                save_scan_history(session["user_id"], result)
    return jsonify({"results": results, "total": len(results)})


# Initialize the local SQLite schema on startup. No user data is stored in the repository.
init_db()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0").strip().lower() in {"1", "true", "yes"}
    app.run(debug=debug, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
