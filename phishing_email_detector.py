"""
Phishing Email Detection Model (scikit-learn)
---------------------------------------------
Trains a classifier that labels emails as "Phishing" or "Safe" using:
  * TF-IDF features from the email text
  * URL-based features (count, IP-address URLs, suspicious keywords)
Then reports accuracy, precision/recall and a confusion matrix.

Setup:
    pip install scikit-learn pandas numpy

Usage:
    python phishing_email_detector.py emails.csv
    python phishing_email_detector.py --demo      # uses a small built-in sample

emails.csv must have two columns: text,label   (label = phishing / safe)
A public dataset such as the "Phishing Email Dataset" on Kaggle works well.
"""

import argparse
import re
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from scipy.sparse import hstack, csr_matrix
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_URL_RE = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}", re.IGNORECASE)
SUSPICIOUS_WORDS = [
    "verify", "urgent", "suspend", "password", "login", "account",
    "click here", "confirm", "bank", "update your", "locked", "expire",
]


def url_features(text: str) -> list:
    """Hand-crafted features describing the links in an email."""
    urls = URL_RE.findall(text)
    lowered = text.lower()
    domains = [urlparse(u).netloc for u in urls]
    return [
        len(urls),                                        # number of links
        int(bool(IP_URL_RE.search(text))),                # link uses raw IP
        int(any(d.count("-") > 2 for d in domains)),      # hyphen-heavy domain
        int(any(len(d) > 30 for d in domains)),           # very long domain
        sum(word in lowered for word in SUSPICIOUS_WORDS) # keyword hits
    ]


def build_features(texts, vectorizer=None):
    if vectorizer is None:
        vectorizer = TfidfVectorizer(max_features=5000, stop_words="english")
        tfidf = vectorizer.fit_transform(texts)
    else:
        tfidf = vectorizer.transform(texts)
    extra = csr_matrix(np.array([url_features(t) for t in texts], dtype=float))
    return hstack([tfidf, extra]).tocsr(), vectorizer


def load_data(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    df = df.dropna(subset=["text", "label"])
    df["label"] = df["label"].str.lower().str.strip()
    df["y"] = (df["label"] == "phishing").astype(int)
    return df


def demo_data() -> pd.DataFrame:
    rows = [
        ("Your account is locked. Verify your password now at http://192.168.0.5/login", "phishing"),
        ("URGENT: confirm your bank details or the account will be suspended", "phishing"),
        ("Click here to update your login: http://secure-bank-verify-account-login-now-x.com", "phishing"),
        ("Final notice: your mailbox will expire today, sign in to keep access", "phishing"),
        ("You have won a prize! Claim it by confirming your account password", "phishing"),
        ("Meeting moved to 3pm tomorrow. Agenda attached.", "safe"),
        ("Here are the notes from today's lab session, see you Monday", "safe"),
        ("Your order has shipped. Track it on our official site: https://shop.example.com/track", "safe"),
        ("Reminder: project submission is due Friday", "safe"),
        ("Thanks for attending the seminar. Slides are on the course portal.", "safe"),
    ] * 10  # repeat so the split has enough rows for a demo
    df = pd.DataFrame(rows, columns=["text", "label"])
    df["y"] = (df["label"] == "phishing").astype(int)
    return df


def main() -> None:
    parser = argparse.ArgumentParser(description="Phishing email classifier")
    parser.add_argument("csv", nargs="?", help="CSV with columns text,label")
    parser.add_argument("--demo", action="store_true", help="use built-in sample data")
    args = parser.parse_args()

    if args.demo or not args.csv:
        print("Using built-in demo data (for a real submission, use a proper dataset).")
        df = demo_data()
    else:
        df = load_data(args.csv)

    X_train_txt, X_test_txt, y_train, y_test = train_test_split(
        df["text"], df["y"], test_size=0.2, random_state=42, stratify=df["y"]
    )

    X_train, vec = build_features(X_train_txt.tolist())
    X_test, _ = build_features(X_test_txt.tolist(), vec)

    model = RandomForestClassifier(n_estimators=200, random_state=42)
    model.fit(X_train, y_train)
    preds = model.predict(X_test)

    print(f"\nAccuracy: {accuracy_score(y_test, preds):.2%}")
    print("\nConfusion matrix (rows = actual, cols = predicted):")
    print("                 Pred Safe  Pred Phishing")
    cm = confusion_matrix(y_test, preds, labels=[0, 1])
    print(f"  Actual Safe      {cm[0][0]:>6}       {cm[0][1]:>6}")
    print(f"  Actual Phishing  {cm[1][0]:>6}       {cm[1][1]:>6}")
    print("\nClassification report:")
    print(classification_report(y_test, preds, target_names=["Safe", "Phishing"]))

    # Try a new email
    sample = "Dear user, verify your account at http://203.0.113.9/secure now or lose access"
    X_new, _ = build_features([sample], vec)
    label = "Phishing" if model.predict(X_new)[0] == 1 else "Safe"
    print(f"Sample prediction: {label}")


if __name__ == "__main__":
    main()
