import pickle
import re
from pathlib import Path
from urllib.parse import urlparse

from featureExtractor import featureExtraction

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "model" / "phishingdetection.pkl"


def load_model():
    try:
        with MODEL_PATH.open("rb") as handle:
            model = pickle.load(handle)
        if hasattr(model, "predict") or hasattr(model, "predict_proba"):
            return model
    except Exception:
        pass
    return None


model = load_model()


def heuristic_score(url):
    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()
    path = (parsed.path or "").lower()
    score = 0

    suspicious_terms = [
        "login", "signin", "verify", "secure", "account", "confirm", "paypal",
        "bank", "update", "password", "webscr", "support", "billing", "verifyaccount",
        "customer", "service", "free", "claim", "alert", "office", "microsoft",
        "amazon", "netflix", "dropbox", "icloud"
    ]

    if "@" in url:
        score += 25
    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", url):
        score += 25
    if "-" in host:
        score += 15
    if host.count(".") >= 3:
        score += 10
    if len(host) > 25:
        score += 10
    if any(term in host or term in path for term in suspicious_terms):
        score += 20
    if ".ipfs." in host or ".link" in host or ".top" in host or ".click" in host:
        score += 30
    if parsed.netloc and parsed.netloc.count(".") >= 2 and any(tld in host for tld in [".com", ".net", ".org"]) and len(parsed.netloc.split(".")) > 3:
        score += 15
    if any(shortener in host for shortener in ["bit.ly", "tinyurl", "ow.ly", "t.co", "goo.gl"]):
        score += 20
    if parsed.path.count("/") > 3:
        score += 10
    if host.startswith("www"):
        score += 5

    return min(score, 100), score >= 50


def predict(url):
    heuristic_label = 0
    heuristic_value = 0.0
    heuristic_used = False

    if model is not None:
        try:
            data = featureExtraction(url)
            prediction = model.predict(data)[0]

            if hasattr(model, "predict_proba"):
                probabilities = model.predict_proba(data)[0]
                classes = list(getattr(model, "classes_", [0, 1]))
                positive_index = 0
                for index, cls in enumerate(classes):
                    if str(cls).lower() in {"1", "true", "phish", "phishing"}:
                        positive_index = index
                        break
                prediction_score = float(probabilities[positive_index]) * 100.0
            else:
                prediction_score = 50.0

            heuristic_value, heuristic_label = heuristic_score(url)
            label = int(prediction)
            if label == 1:
                return {
                    "prediction_label": 1,
                    "prediction_score": round(prediction_score, 2),
                }
            if heuristic_label:
                return {
                    "prediction_label": 1,
                    "prediction_score": round(max(prediction_score, heuristic_value), 2),
                }
            return {
                "prediction_label": 0,
                "prediction_score": round(prediction_score, 2),
            }
        except Exception:
            heuristic_used = True
    else:
        heuristic_used = True

    if heuristic_used:
        heuristic_value, heuristic_label = heuristic_score(url)
        return {
            "prediction_label": 1 if heuristic_label else 0,
            "prediction_score": round(heuristic_value, 2),
        }

    return {
        "prediction_label": heuristic_label,
        "prediction_score": round(heuristic_value, 2),
    }


if __name__ == "__main__":
    phishing_url_1 = "https://bafybeifqd2yktzvwjw5g42l2ghvxsxn76khhsgqpkaqfdhnqf3kiuiegw4.ipfs.dweb.link/"
    phishing_url_2 = "http://about-ads-microsoft-com.o365.frc.skyfencenet.com"
    real_url_1 = "https://chat.openai.com"
    real_url_2 = "https://github.com/"

    print(predict(phishing_url_1))
    print(predict(phishing_url_2))
    print(predict(real_url_1))
    print(predict(real_url_2))