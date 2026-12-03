# LinkScan – AI-Based Malicious URL Detection System

Information Security course project (PBL), BS Software Engineering, Section BSSE-7A, Department of Computer Science, The University of Faisalabad.
Team: Ali Akbar (2023-BSSE-042), Rimsha Liaqat (2023-BSSE-164), Noor Fatima (2023-BSSE-026). Submitted to Sir Hassan Sattar.

LinkScan is a website and REST API. A visitor pastes a link and receives a verdict (Safe, Suspicious or Malicious), a risk score from 0 to 100,
the reasons behind the verdict and practical advice. The link is analysed as text only: the suspicious page is never opened.

**To put it online with GitHub, Neon and Render (browser only, nothing to install), follow [`DEPLOYMENT.md`](DEPLOYMENT.md).**

> **Honesty note.** The bundled model (`backend/linkscan_model.joblib`) was trained on **synthetic data** generated from the attack patterns
> described in the project report, because the real dataset has to be downloaded separately. Its metrics (about 96.7% accuracy) show that the
> pipeline works; they are **not real-world accuracy**. Section 5 explains how to retrain on the Kaggle "Malicious URLs" dataset.

## 1. What is in the project

```
render.yaml            Render Blueprint: build command, start command, environment variables
DEPLOYMENT.md          step-by-step guide: GitHub -> Neon -> Render
frontend/              the website: 9 pages (HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js)
  index, scanner, dashboard, history, how-it-works, threats, guide, about, contact (.html)
  css/style.css        one design system for every page (colours are the variables at the top)
  js/api.js            the only file that talks to the server; falls back to js/engine.js if the server is asleep
  assets/img/          58 SVG illustrations, 4 model charts, logo
backend/               Python 3, Flask REST API (also serves the website)
  app.py               API, security headers, rate limiting, policy layer
  features.py          URL validation, 34 numeric features, plain-language explanations
  database.py          PostgreSQL on Neon (DATABASE_URL) or a local SQLite file when it is not set
  blacklist.py / blacklist.txt / update_blacklist.py     threat blacklist and feed updater
  train_model.py       trains and compares Logistic Regression, Random Forest and Gradient Boosting
  synthetic_data.py    offline stand-in dataset generator
  check_model.py       build-time check: retrains automatically if the model file cannot be loaded
  linkscan_model.joblib, metrics.json, *.png             trained model, its metrics and charts
  test_backend.py      22 automated tests
```

## 2. API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/scan` | `{"url": "..."}` -> `{url, verdict, risk_score, reasons, details, recommendations, features, parts, source, policy, model, cached}` |
| GET | `/api/health` | service, model, blacklist and database status |
| GET | `/api/model-info` | training metrics of the loaded model |
| GET | `/api/stats` | anonymous totals from the database (no URLs) |
| POST | `/api/contact` | `{"name","email","topic","message"}` stored in the database |

Verdict from probability: below 0.30 Safe, 0.30 to 0.69 Suspicious, 0.70 and above Malicious.
Policy layer: a blacklist hit is always Malicious (score 100); a URL shortener is held between 40 and 65; a well-known domain with no
high-severity trick has its estimate multiplied by 0.35. Repeated scans of the same URL within one hour are served from the database cache.

## 3. Security controls

- The submitted URL is never fetched (no server-side request forgery, no exposure to the malicious page).
- Input validation: length limit 2048, no spaces, http/https only, a real domain; request bodies above 16 KB are refused (HTTP 413).
- Rate limiting: 30 scans per minute and 5 contact messages per 10 minutes per IP address (HTTP 429).
- Parameterised SQL everywhere (no SQL injection); all output escaped in the browser (no cross-site scripting).
- Response headers: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
- Same-origin API by default (no CORS header unless `LINKSCAN_CORS_ORIGINS` is set).
- Privacy: no endpoint lists or deletes scanned URLs; personal history lives in the visitor's own browser.
- Secrets: the database connection string is an environment variable on Render, never in the repository.

## 4. Running the tests (optional, needs Python)

```
cd backend
pip install -r requirements.txt
python -m unittest -v test_backend
python app.py            # http://127.0.0.1:5000 with a local SQLite file
```

## 5. Retraining on the real dataset (optional)

This can be done in the browser with Google Colab, or on any computer with Python.

1. Download `malicious_phish.csv` from the Kaggle "Malicious URLs dataset" and put it in `backend/`.
2. `pip install -r backend/requirements-train.txt`
3. `cd backend && python train_model.py` (add `--max-rows 0` to use all ~651,000 rows).
4. Upload the new `linkscan_model.joblib`, `metrics.json` and the PNG charts to GitHub. Render redeploys automatically.

Defacement, phishing and malware are merged into one "malicious" class. The script compares three classifiers on a stratified 80/20 split,
selects the best F1-score, runs 5-fold cross-validation and writes the model, the metrics and the charts.

## 6. Environment variables

| Name | Required | Meaning |
|---|---|---|
| `DATABASE_URL` | for Neon | PostgreSQL connection string. Without it the app uses a local SQLite file. |
| `PYTHON_VERSION` | set in render.yaml | Python version used by Render. |
| `GSB_API_KEY` | no | Google Safe Browsing key for an extra lookup (implemented, not tested against the live service). |
| `LINKSCAN_CORS_ORIGINS` | no | Allow another website to call the API. |
