from flask import Flask, request, Response, jsonify
import requests
import joblib
import pandas as pd
import os
import sys
import json
import logging
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from feature_extractor import extract_features

# ── Cấu hình ─────────────────────────────────────────────────────
DVWA_HOST     = "http://127.0.0.1:8080"   # DVWA backend
PROXY_PORT    = 5000                     # Port Flask lắng nghe
MODEL_PATH    = "/home/mpc/sqli-detection/model/rf_model.pkl"
LOG_PATH      = "/home/mpc/sqli-detection/logs/detections.log"
THRESHOLD     = 0.7                      # Ngưỡng xác suất để block

# ── Load model ───────────────────────────────────────────────────
print("[*] Loading ML model...")
model = joblib.load(MODEL_PATH)
print("[OK] Model loaded!")

# ── Logging setup ────────────────────────────────────────────────
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format='%(message)s'
)

app = Flask(__name__)

def log_detection(ip, method, path, param, value, proba, blocked):
    """Ghi log khi phát hiện SQLi"""
    entry = {
        "timestamp" : datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip"    : ip,
        "method"    : method,
        "path"      : path,
        "param"     : param,
        "payload"   : value[:200],   # giới hạn 200 ký tự
        "proba"     : round(proba, 4),
        "blocked"   : blocked
    }
    logging.info(json.dumps(entry))
    print(f"[{'BLOCK' if blocked else 'ALERT'}] {ip} | {param}={value[:50]} | proba={proba:.4f}")

def scan_params(params, ip, method, path):
    for param, value in params.items():
        if not value:
            continue

        # Whitelist: bỏ qua giá trị quá ngắn, thuần số/chữ
        import re
        if re.match(r'^[a-zA-Z0-9]{1,10}$', str(value)):
            continue

        features = extract_features(value)
        X = pd.DataFrame([features])
        proba = model.predict_proba(X)[0][1]

        if proba >= THRESHOLD:
            log_detection(ip, method, path, param, value, proba, blocked=True)
            return True, param, value, proba

    return False, None, None, 0.0
@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE'])
@app.route('/<path:path>',            methods=['GET', 'POST', 'PUT', 'DELETE'])
def proxy(path):
    src_ip  = request.remote_addr
    method  = request.method
    full_path = request.full_path

    # ── Kiểm tra GET params ──────────────────────────────────────
    get_params = dict(request.args)
    is_sqli, param, payload, proba = scan_params(get_params, src_ip, method, full_path)

    if is_sqli:
        return Response(
            f"""<html><body>
            <h2 style='color:red'>⛔ Request Blocked by SQLi Detector</h2>
            <p><b>Parameter:</b> {param}</p>
            <p><b>Payload:</b> {payload[:100]}</p>
            <p><b>Confidence:</b> {proba:.2%}</p>
            <p><b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </body></html>""",
            status=403,
            mimetype='text/html'
        )

    # ── Kiểm tra POST params ─────────────────────────────────────
    if method == 'POST':
        post_params = dict(request.form)
        post_params = {k: v[0] if isinstance(v, list) else v
                       for k, v in post_params.items()}
        is_sqli, param, payload, proba = scan_params(post_params, src_ip, method, full_path)

        if is_sqli:
            return Response(
                f"""<html><body>
                <h2 style='color:red'>⛔ Request Blocked by SQLi Detector</h2>
                <p><b>Parameter:</b> {param}</p>
                <p><b>Payload:</b> {payload[:100]}</p>
                <p><b>Confidence:</b> {proba:.2%}</p>
                </body></html>""",
                status=403,
                mimetype='text/html'
            )

    # ── Forward request đến DVWA ─────────────────────────────────
    try:
        target_url = f"{DVWA_HOST}/{path}"
        headers = {k: v for k, v in request.headers
                   if k.lower() not in ['host', 'content-length']}

        resp = requests.request(
            method     = method,
            url        = target_url,
            headers    = headers,
            params     = request.args,
            data       = request.form,
            cookies    = request.cookies,
            allow_redirects = False,
            timeout    = 10
        )

        # Trả response về cho client
        excluded = ['content-encoding', 'content-length',
                    'transfer-encoding', 'connection']
        resp_headers = {k: v for k, v in resp.headers.items()
                        if k.lower() not in excluded}

        return Response(resp.content, status=resp.status_code,
                        headers=resp_headers)

    except requests.exceptions.ConnectionError:
        return Response("DVWA backend không phản hồi", status=502)


@app.route('/sqli-stats', methods=['GET'])
def stats():
    """Endpoint xem thống kê phát hiện"""
    try:
        with open(LOG_PATH, 'r') as f:
            logs = [json.loads(line) for line in f if line.strip()]
        return jsonify({
            "total_detections" : len(logs),
            "blocked"          : sum(1 for l in logs if l['blocked']),
            "recent_10"        : logs[-10:]
        })
    except FileNotFoundError:
        return jsonify({"total_detections": 0, "blocked": 0, "recent_10": []})


if __name__ == '__main__':
    print(f"[*] SQLi Detection Proxy starting on port {PROXY_PORT}")
    print(f"[*] Forwarding to DVWA: {DVWA_HOST}")
    print(f"[*] Log file: {LOG_PATH}")
    print(f"[*] Detection threshold: {THRESHOLD}")
    print("-" * 50)
    app.run(host='0.0.0.0', port=PROXY_PORT, debug=False)
