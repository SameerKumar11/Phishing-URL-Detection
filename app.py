import pickle
import re

from plotly import data
from investigators.ssl_investigator import investigate_ssl
from investigators.domain_investigator import investigate_domain
from pathlib import Path
from urllib.parse import urlparse

from datetime import datetime
from flask import Flask
from flask import Flask, request, render_template, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from database.database import (
    init_db,
    save_report,
    get_reports,
    create_user,
    get_user
)

from featureExtractor import featureExtraction
from main import MODEL_PATH

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model" / "phishing_model.pkl"


def load_model():
    print("Looking for model at:", MODEL_PATH)

    try:
        with open(MODEL_PATH, "rb") as f:
            model = pickle.load(f)

        print("✅ Model Loaded Successfully")
        print(type(model))
        return model

    except Exception as e:
        print("❌ Model Loading Failed")
        print(e)
        return None
    
model = load_model()

def heuristic_score(url):
    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()
    path = (parsed.path or "").lower()
    score = 0
    reasons = []

    suspicious_terms = [
        "login", "signin", "verify", "secure", "account", "confirm", "paypal",
        "bank", "update", "password", "webscr", "support", "billing", "verifyaccount",
        "customer", "service", "free", "claim", "alert", "office", "microsoft",
        "amazon", "netflix", "dropbox", "icloud"
    ]

    if "@" in url:
        score += 25
        reasons.append("Contains an '@' symbol")
    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", url):
        score += 25
        reasons.append("Uses an IP address instead of a domain")
    if "-" in host:
        score += 15
        reasons.append("Contains a hyphen in the domain")
    if host.count(".") >= 3:
        score += 10
        reasons.append("Uses a multi-level subdomain")
    if len(host) > 25:
        score += 10
        reasons.append("Domain name is unusually long")
    if any(term in host or term in path for term in suspicious_terms):
        score += 20
        reasons.append("Contains suspicious keywords")
    if ".ipfs." in host or ".link" in host or ".top" in host or ".click" in host:
        score += 30
        reasons.append("Uses a suspicious hosting pattern")
    if parsed.netloc and parsed.netloc.count(".") >= 2 and any(tld in host for tld in [".com", ".net", ".org"]) and len(parsed.netloc.split(".")) > 3:
        score += 15
        reasons.append("Has an unusually deep domain structure")
    if any(shortener in host for shortener in ["bit.ly", "tinyurl", "ow.ly", "t.co", "goo.gl"]):
        score += 20
        reasons.append("Uses a URL shortener")
    if parsed.path.count("/") > 3:
        score += 10
        reasons.append("Contains many path segments")
    if host.startswith("www"):
        score += 5
        reasons.append("Starts with 'www' prefix")

    return min(score, 100), score >= 50, reasons


def build_report(url, prediction_label, prediction_score, heuristic_value, heuristic_label, model_used):
    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()
    path = (parsed.path or "").lower()

    status = "Suspicious" if prediction_label == 1 or heuristic_label else "Safe"
    score = round(max(prediction_score, heuristic_value), 2)
    summary = "This URL appears suspicious and may be a phishing attempt." if prediction_label == 1 or heuristic_label else "No major phishing indicators were detected."
    recommendation = "Do not click this link." if prediction_label == 1 or heuristic_label else "This link looks safe for now."

    reasons = []
    if prediction_label == 1:
        reasons.append("Model classified the URL as phishing")
    if heuristic_label:
        reasons.append("Heuristic rules detected suspicious behavior")
    if not reasons:
        reasons.append("No obvious phishing indicators were detected")

    return {
        "status": status,
        "score": score,
        "summary": summary,
        "recommendation": recommendation,
        "host": host or "N/A",
        "scheme": parsed.scheme or "N/A",
        "path": path or "/",
        "length": len(url),
        "model_used": model_used,
        "reasons": reasons,
    }


def predict(url):
    print("MODEL =", model)
    print("Model type:", type(model))
    try:
        if model is not None:
            data = featureExtraction(url)

            prediction = model.predict(data)[0]

            print("\n========== DEBUG ==========")
            print("URL:", url)
            print("ML Prediction:", prediction)

            if hasattr(model, "predict_proba"):
                probabilities = model.predict_proba(data)[0]

                classes = list(getattr(model, "classes_", [0, 1]))
                positive_index = 0

                for index, cls in enumerate(classes):
                    if str(cls).lower() in {"1", "true", "phish", "phishing"}:
                        positive_index = index
                        break

                prediction_score = float(probabilities[positive_index]) * 100

            else:
                prediction_score = 50.0

            print("ML Score:", round(prediction_score, 2))

            heuristic_value, heuristic_label, heuristic_reasons = heuristic_score(url)

            print("Heuristic Score:", heuristic_value)
            print("Heuristic Label:", heuristic_label)

            print("Reasons:")
            for reason in heuristic_reasons:
                print("-", reason)

            print("===========================\n")

            # Final Decision
            if prediction == 1 or heuristic_label:
                final_label = 1
                final_score = max(prediction_score, heuristic_value)
            else:
                final_label = 0
                final_score = prediction_score

            return {
                "prediction_label": final_label,
                "prediction_score": round(final_score, 2),
                "report": build_report(
                    url,
                    final_label,
                    final_score,
                    heuristic_value,
                    heuristic_label,
                    True
                ),
            }

    except Exception as e:
        print("\n========== ERROR ==========")
        print(e)
        print("===========================\n")

        heuristic_value, heuristic_label, heuristic_reasons = heuristic_score(url)

        return {
            "prediction_label": 1 if heuristic_label else 0,
            "prediction_score": round(heuristic_value, 2),
            "report": build_report(
                url,
                1 if heuristic_label else 0,
                heuristic_value,
                heuristic_value,
                heuristic_label,
                False
            ),
        }

app = Flask(__name__)
app.secret_key = "phishing-report-secret"

init_db()



def login_required(view_func):
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    wrapped.__name__ = view_func.__name__
    return wrapped


def prepare_report(url, data):
    entry = {
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": data.get("report", {}).get("status", "Unknown"),
        "score": data.get("report", {}).get("score", 0),
        "summary": data.get("report", {}).get("summary", ""),
        "recommendation": data.get("report", {}).get("recommendation", ""),
        "scheme": data.get("report", {}).get("scheme", "N/A"),
        "host": data.get("report", {}).get("host", "N/A"),
        "path": data.get("report", {}).get("path", "/"),
        "length": data.get("report", {}).get("length", 0),
        "reasons": data.get("report", {}).get("reasons", []),
    }

    save_report(
        session["user"],
        url,
        entry["status"],
        entry["score"],
        entry["summary"],
        entry["checked_at"]
    )

    # Reload reports from the database
    session["reports"] = get_reports(session["user"])
@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if request.method == "POST":

        login_value = request.form.get("login", "").strip()

        password = request.form.get("password", "")

        user = get_user(login_value)

        if user and check_password_hash(user["password"], password):

            session["user"] = user["username"]

            return redirect(url_for("index"))

        else:
            error = "Invalid login credentials."

    return render_template("login.html", error=error)

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not phone:
            error = "All fields are required."

        elif password != confirm_password:
            error = "Passwords do not match."

        else:
            try:
                hashed_password = generate_password_hash(password)

                create_user(
                    username,
                    email,
                    phone,
                    hashed_password
                )

                session["user"] = username

                return redirect(url_for("index"))

            except Exception:
                error = "Username, Email or Phone already exists."

    return render_template("register.html", error=error)

@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("reports", None)
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    data = None
    domain_info = None
    ssl_info = None
    if request.method == "POST":
        url = request.form["url"]
        data = predict(url)
        print("Returned from predict():", data)
        domain_info = investigate_domain(url)
        ssl_info = investigate_ssl(url)
        prepare_report(url, data)
        return render_template("index.html", url=url, data=data, domain_info=domain_info,ssl_info=ssl_info, reports=session.get("reports", []), user=session.get("user"))
    return render_template("index.html", data=data, domain_info=domain_info,ssl_info=ssl_info, reports=session.get("reports", []), user=session.get("user"))
    return render_template("index.html",data=data,domain_info=domain_info,ssl_info=ssl_info,reports=session.get("reports", []), user=session.get("user"))

@app.route("/report")
@login_required
def report_page():
    reports = get_reports(session["user"])
    return render_template("report.html", reports=reports, user=session.get("user"))


@app.route("/clear-report", methods=["POST"])
@login_required
def clear_report():
    selected_ids = request.form.getlist("selected_reports")
    reports = session.get("reports", [])
    if selected_ids:
        selected_ids = {int(item_id) for item_id in selected_ids}
        reports = [report for report in reports if report.get("id") not in selected_ids]
    else:
        reports = []
    session["reports"] = reports
    return redirect(url_for("report_page"))


if __name__ == "__main__":
    app.run(debug=True)