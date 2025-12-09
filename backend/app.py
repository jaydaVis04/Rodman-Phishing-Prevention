from flask import Flask, request, jsonify, send_from_directory, abort
from src.parallel_func import parallel

app = Flask(__name__, static_folder="../frontend", static_url_path="/")

# Send HTML file when they go to the page
@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

# When scan button is pressed, this will be activated
@app.route("/api/scan", methods=["POST"])
def scan():
    # Error handling
    data = request.get_json()
    if not data or "url" not in data:
        abort(400, "Missing 'url' in request body")
    # Ensure url format
    url = data["url"].strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        abort(400, "Invalid URL format")

    # ---------- Stubbed fake response (replace with real scripts later) ----------
    if (url == "https://apple.com"):
        result = {
            "status": "ok",
            "url": url,
            "db_lookup": {"malicious": False, "source": "Google Safe Browse"},
            "ai_analysis": {"phishy_score": 0.17, "indicators": ["legit certificate", "normal content"]},
            "sandbox": {"observations": ["no network anomalies", "no redirects"], "verdict": "clean"}
        }
    else:
        result = {
            "status": "ok",
            "url": url,
            "db_lookup": {"malicious": True, "source": "Google Safe Browse"},
            "ai_analysis": {"phishy_score": 1.00, "indicators": ["bad certificate"]},
            "sandbox": {"observations": ["network anomalies", "redirects"], "verdict": "not clean"}
        }
    # ---------- Stubbed fake response (replace with real scripts later) ----------

    # parallel() calls Gemini, Safebrowse, VirusTotal, and the sandbox all at once via multithreading/processing
    # result = parallel(url) # Not implemented yet

    return jsonify(result)

@app.errorhandler(400)
def bad_request(e):
    return jsonify({"error": str(e)}), 400

@app.errorhandler(500)
def internal_error(e):
    return jsonify({"error": "Internal server error", "detail": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True, port=5000)
