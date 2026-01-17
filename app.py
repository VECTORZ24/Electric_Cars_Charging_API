from flask import Flask, request, jsonify, render_template
import pandas as pd
import math
import re
import os
import sqlite3
import jwt
import datetime
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from threading import Lock

app = Flask(__name__)

# ----------------------------
# Config
# ----------------------------
CSV_PATH = "data/Stations.csv"
DB_PATH = "data/evtn_users.db"
PRICE_COL = "price_tnd/kWh"

os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

app.config["JWT_SECRET"] = os.environ.get("JWT_SECRET", "CHANGE_ME_DEV_SECRET")
app.config["JWT_EXP_MINUTES"] = int(os.environ.get("JWT_EXP_MINUTES", "60"))

csv_lock = Lock()

# ----------------------------
# 1) Extract latitude/longitude from Google Maps URL
# ----------------------------
def extract_lat_lon(url: str):
    if not isinstance(url, str):
        return (None, None)

    m = re.search(r"/@(-?\d+\.\d+),(-?\d+\.\d+)", url)
    if m:
        return float(m.group(1)), float(m.group(2))

    m2 = re.search(r"[?&]q=(-?\d+\.\d+),(-?\d+\.\d+)", url)
    if m2:
        return float(m2.group(1)), float(m2.group(2))

    return (None, None)

# ----------------------------
# Load/Reload stations dataset
# ----------------------------
def reload_df():
    global df
    df = pd.read_csv(CSV_PATH)

    # add lat/lon
    df["latitude"], df["longitude"] = zip(*df["Location"].apply(extract_lat_lon))

    # normalize strings
    TEXT_COLS = ["name", "State", "city", "charger_type", "connectors", "availability", "Location"]
    for c in TEXT_COLS:
        if c in df.columns:
            df[c] = df[c].astype(str).str.strip()

    df["charger_type"] = df["charger_type"].astype(str).str.strip().str.upper()
    df["power_kW"] = pd.to_numeric(df["power_kW"], errors="coerce")
    df[PRICE_COL] = pd.to_numeric(df[PRICE_COL], errors="coerce")

# initial load
reload_df()

# ----------------------------
# SQLite helpers
# ----------------------------
def db_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db_connect()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'car_owner',
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ----------------------------
# Auth helpers (JWT)
# ----------------------------
def create_token(email: str, user_id: int, role: str):
    payload = {
        "sub": email,
        "uid": user_id,
        "role": role,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=app.config["JWT_EXP_MINUTES"])
    }
    return jwt.encode(payload, app.config["JWT_SECRET"], algorithm="HS256")

def require_auth(required_roles=None):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return jsonify({"error": "Missing or invalid Authorization header"}), 401

            token = auth_header.split(" ", 1)[1].strip()
            try:
                payload = jwt.decode(token, app.config["JWT_SECRET"], algorithms=["HS256"])
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "Token expired"}), 401
            except Exception:
                return jsonify({"error": "Invalid token"}), 401

            if required_roles and payload.get("role") not in required_roles:
                return jsonify({"error": "Forbidden"}), 403

            request.user = payload
            return fn(*args, **kwargs)
        return wrapper
    return decorator

# ----------------------------
# Filtering helper
# ----------------------------
def apply_filters(data: pd.DataFrame):
    out = data.copy()

    state = request.args.get("State")
    city = request.args.get("city")
    charger_type = request.args.get("charger_type")
    connector = request.args.get("connectors")
    availability = request.args.get("availability")

    min_power = request.args.get("min_power", type=float)
    max_power = request.args.get("max_power", type=float)
    max_price = request.args.get("max_price", type=float)

    if state:
        out = out[out["State"].str.lower() == state.strip().lower()]

    if city:
        out = out[out["city"].str.lower() == city.strip().lower()]

    if charger_type:
        ct = charger_type.strip().upper()
        if ct not in ["AC", "DC"]:
            return None, ("charger_type must be AC or DC", 400)
        out = out[out["charger_type"] == ct]

    if connector:
        out = out[out["connectors"].str.lower() == connector.strip().lower()]

    if availability:
        out = out[out["availability"].str.lower() == availability.strip().lower()]

    if min_power is not None:
        out = out[out["power_kW"].fillna(-1) >= min_power]

    if max_power is not None:
        out = out[out["power_kW"].fillna(10**9) <= max_power]

    if max_price is not None:
        out = out[out[PRICE_COL].fillna(10**9) <= max_price]   # ✅ FIXED

    return out, None

# ----------------------------
# Distance helper (Haversine)
# ----------------------------
def haversine_km(lat1, lon1, lat2, lon2):
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi/2)**2 + math.cos(phi1)*math.cos(phi2)*math.sin(dlambda/2)**2
    return 2 * R * math.atan2(math.sqrt(a), math.sqrt(1 - a))

# ----------------------------
# Quote helpers
# ----------------------------
def charger_efficiency(charger_type: str) -> float:
    if not isinstance(charger_type, str):
        return 0.90
    ct = charger_type.strip().upper()
    if ct == "AC":
        return 0.88
    if ct == "DC":
        return 0.93
    return 0.90

def safe_float(x):
    try:
        if x is None or (isinstance(x, float) and math.isnan(x)):
            return None
        return float(x)
    except:
        return None

# ----------------------------
# AUTH Endpoints
# ----------------------------
@app.route("/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not email or not password:
        return jsonify({"error": "email and password are required"}), 400
    if len(password) < 6:
        return jsonify({"error": "password must be at least 6 characters"}), 400

    role = str(data.get("role", "car_owner")).strip().lower()
    if role not in ["car_owner", "station_owner"]:
        return jsonify({"error": "role must be car_owner or station_owner"}), 400

    pw_hash = generate_password_hash(password)
    created_at = datetime.datetime.utcnow().isoformat()

    conn = db_connect()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (email, pw_hash, role, created_at)
        )
        conn.commit()
        user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "Email already registered"}), 409

    conn.close()
    return jsonify({
        "message": "Registered successfully",
        "user": {"id": user_id, "email": email, "role": role}  # ✅ FIXED
    }), 201

@app.route("/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not email or not password:
        return jsonify({"error": "email and password are required"}), 400

    conn = db_connect()
    cur = conn.cursor()
    cur.execute("SELECT id, email, password_hash, role FROM users WHERE email = ?", (email,))
    user = cur.fetchone()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_token(user["email"], user["id"], user["role"])
    return jsonify({
        "token": token,
        "user": {"id": user["id"], "email": user["email"], "role": user["role"]}
    })

# ----------------------------
# API Endpoints (Stations)
# ----------------------------
@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "rows": int(len(df)),
        "rows_with_coords": int(df.dropna(subset=["latitude", "longitude"]).shape[0])
    })

@app.route("/stations", methods=["GET"])
def stations():
    filtered, err = apply_filters(df)
    if err:
        msg, code = err
        return jsonify({"error": msg}), code
    if filtered.empty:
        return jsonify([])
    return jsonify(filtered.fillna("").to_dict(orient="records"))

@app.route("/stations/<int:station_id>", methods=["GET"])
def station_by_id(station_id):
    row = df[df["id"] == station_id]
    if row.empty:
        return jsonify({"error": "Station not found"}), 404
    return jsonify(row.iloc[0].fillna("").to_dict())

@app.route("/stations/nearest", methods=["GET"])
def nearest_station():
    lat = request.args.get("lat", type=float)
    lon = request.args.get("lon", type=float)
    if lat is None or lon is None:
        return jsonify({"error": "lat and lon are required"}), 400

    group_by_station = str(request.args.get("group_by_station", "false")).lower() in ["true", "1", "yes"]

    filtered, err = apply_filters(df)
    if err:
        msg, code = err
        return jsonify({"error": msg}), code

    filtered = filtered.dropna(subset=["latitude", "longitude"]).copy()
    if filtered.empty:
        return jsonify({"error": "No stations match your filters with valid coordinates"}), 404

    filtered["distance_km"] = filtered.apply(
        lambda r: haversine_km(lat, lon, float(r["latitude"]), float(r["longitude"])),
        axis=1
    )

    if not group_by_station:
        best = filtered.sort_values("distance_km").iloc[0].to_dict()
        best["distance_km"] = round(float(best["distance_km"]), 3)
        return jsonify(best)

    grouped = filtered.groupby(["name", "State", "city", "latitude", "longitude"], dropna=False)

    station_rows = []
    for (name, gov, city, st_lat, st_lon), g in grouped:
        first = g.sort_values("distance_km").iloc[0]

        chargers = []
        for _, row in g.iterrows():
            chargers.append({
                "charger_type": str(row.get("charger_type", "")).upper(),
                "power_kW": safe_float(row.get("power_kW")),
                "connectors": row.get("connectors", ""),
                "price_tnd_per_kWh": safe_float(row.get(PRICE_COL)),
                "availability": row.get("availability", "")
            })

        station_rows.append({
            "name": name,
            "State": gov,
            "city": city,
            "latitude": float(st_lat),
            "longitude": float(st_lon),
            "maps_link": first.get("Location", ""),
            "availability": first.get("availability", ""),
            "distance_km": float(first["distance_km"]),
            "chargers": chargers
        })

    station_rows.sort(key=lambda x: x["distance_km"])
    best_station = station_rows[0]
    best_station["distance_km"] = round(best_station["distance_km"], 3)
    return jsonify(best_station)

# ----------------------------
# ✅ Protected endpoint: Quote
# ----------------------------
@app.route("/quote", methods=["GET"])
@require_auth(required_roles=["car_owner"])
def quote():
    station_id = request.args.get("station_id", type=int)
    energy_kwh = request.args.get("energy_kWh", type=float)

    if station_id is None or energy_kwh is None:
        return jsonify({"error": "Required params: station_id, energy_kWh"}), 400
    if energy_kwh <= 0:
        return jsonify({"error": "energy_kWh must be > 0"}), 400

    row = df[df["id"] == station_id]
    if row.empty:
        return jsonify({"error": "Station not found"}), 404

    st = row.iloc[0]
    power_kw = safe_float(st.get("power_kW"))
    price_per_kwh = safe_float(st.get(PRICE_COL))
    ctype = str(st.get("charger_type", "")).upper().strip()

    if power_kw is None or power_kw <= 0:
        return jsonify({"error": "Station has invalid power_kW"}), 400
    if price_per_kwh is None or price_per_kwh < 0:
        return jsonify({"error": f"Station has invalid {PRICE_COL}"}), 400

    eff = charger_efficiency(ctype)
    delivered_kwh = energy_kwh / eff

    time_hours = delivered_kwh / power_kw
    time_minutes = time_hours * 60.0
    cost_tnd = delivered_kwh * price_per_kwh

    return jsonify({
        "station": {
            "id": int(st.get("id")),
            "name": st.get("name", ""),
            "State": st.get("State", ""),
            "city": st.get("city", ""),
            "charger_type": ctype,
            "power_kW": power_kw,
            "price_tnd_per_kWh": price_per_kwh,
            "Location": st.get("Location", "")
        },
        "request": {"energy_into_battery_kWh": float(energy_kwh)},
        "assumptions": {"efficiency": eff, "energy_delivered_kWh": delivered_kwh},
        "result": {"time_hours": time_hours, "time_minutes": time_minutes, "cost_tnd": cost_tnd}
    })

# ----------------------------
# Station-owner endpoints (CSV write)
# ----------------------------
@app.route("/owner/stations", methods=["POST"])
@require_auth(required_roles=["station_owner"])
def owner_add_station():
    data = request.get_json(silent=True) or {}

    name = str(data.get("name_variable", "")).strip()
    state = str(data.get("state_variable", "")).strip()
    city = str(data.get("city_variable", "")).strip()
    charger_type = str(data.get("charger_type", "")).strip().upper()
    power_kW = data.get("power_kW", None)
    price = data.get("price_tnd/kwh", None)
    location = str(data.get("location", "")).strip()

    if not all([name, state, city, charger_type, location]) or power_kW is None or price is None:
        return jsonify({"error": "Missing required fields"}), 400

    if charger_type not in ["AC", "DC"]:
        return jsonify({"error": "charger_type must be AC or DC"}), 400

    try:
        power_kW = int(power_kW)
        if power_kW <= 0:
            raise ValueError()
    except:
        return jsonify({"error": "power_kW must be a positive integer"}), 400

    try:
        price = float(price)
        if price < 0:
            raise ValueError()
    except:
        return jsonify({"error": "price_tnd/kwh must be a non-negative number"}), 400

    lat, lon = extract_lat_lon(location)
    if lat is None or lon is None:
        return jsonify({"error": "location must be a Google Maps link containing coordinates"}), 400

    with csv_lock:
        local_df = pd.read_csv(CSV_PATH)

        if "id" in local_df.columns and not local_df["id"].dropna().empty:
            next_id = int(pd.to_numeric(local_df["id"], errors="coerce").max()) + 1
        else:
            next_id = 1

        new_row = {
            "id": next_id,
            "name": name,
            "State": state,
            "city": city,
            "charger_type": charger_type,
            "power_kW": power_kW,
            "connectors": "Type 2",
            PRICE_COL: price,
            "availability": "Open",
            "Location": location
        }

        local_df = pd.concat([local_df, pd.DataFrame([new_row])], ignore_index=True)
        local_df.to_csv(CSV_PATH, index=False)

    reload_df()
    return jsonify({"message": "Station added", "station": new_row}), 201

@app.route("/owner/stations/<int:station_id>", methods=["DELETE"])
@require_auth(required_roles=["station_owner"])
def owner_delete_station(station_id):
    with csv_lock:
        local_df = pd.read_csv(CSV_PATH)

        if "id" not in local_df.columns:
            return jsonify({"error": "CSV missing id column"}), 500

        before = len(local_df)
        local_df = local_df[local_df["id"] != station_id]
        after = len(local_df)

        if after == before:
            return jsonify({"error": "Station not found"}), 404

        local_df.to_csv(CSV_PATH, index=False)

    reload_df()
    return jsonify({"message": f"Station {station_id} deleted"}), 200

# ----------------------------
# Frontend routes
# ----------------------------
@app.route("/")
def root():
    return render_template("login.html")

@app.route("/login")
def login_page():
    return render_template("login.html")

@app.route("/app")
def app_page():
    return render_template("app.html")

if __name__ == "__main__":
    app.run(debug=True)
