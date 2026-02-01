# Phishing Detection Tool (Gmail + NLP)

This project is a Python/Flask web app that connects to a user’s Gmail inbox, runs sentiment-based analysis on email content using the Google Cloud Natural Language API, and surfaces phishing likelihood scores along with simple heuristic keyword checks.

---

## Features

- **End‑to‑end detection pipeline**  
  Uses the Gmail API to fetch emails, applies Google Cloud Natural Language sentiment analysis, and combines sentiment scores/magnitudes with heuristic keyword rules to flag potentially phishing emails.

- **Secure OAuth 2.0 flow**  
  Implements the Google OAuth 2.0 authorization code flow so each user authorizes access to their own Gmail inbox; access tokens are stored locally and are not committed to version control.

- **Sentiment‑driven phishing scoring**  
  Weights negative sentiment and emotional intensity to compute a phishing likelihood score capped at 100%, making highly urgent or emotionally manipulative messages more suspicious.

- **Responsive web interface**  
  Flask renders a simple dashboard showing phishing statistics and recent results, and automatically refreshes after the user completes the OAuth authorization step.

- **Experimental model evaluation**  
  Initially evaluated on a small dataset of 20 emails (10 phishing, 10 legitimate) and observed approximate performance of 65% accuracy, 70% precision, and 70% recall, highlighting the need for larger datasets and more advanced models for production.

---

## Project Structure

```text
.
├── app.py                # Flask application and HTTP routes
├── gmail_api.py          # Gmail OAuth helpers and service construction
├── phishing_detector.py  # NLP client, sentiment logic, phishing scoring, Gmail parsing
├── templates/
│   └── index.html        # Web UI for displaying phishing stats
└── README.md
