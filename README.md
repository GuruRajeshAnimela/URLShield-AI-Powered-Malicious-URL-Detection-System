# URLShield — AI-Powered Malicious URL Detection System

**Detect. Analyze. Protect.**

URLShield is an end-to-end machine learning web application that inspects URLs using deterministic lexical and structural feature extraction and classifies them into four categories: **Benign**, **Defacement**, **Phishing**, and **Malware**.

> **Safety Notice:** URLShield never visits, fetches, resolves, or executes scripts from submitted URLs. All analysis is performed offline on the URL string itself. Machine learning predictions are probabilistic indicators and not a guarantee of website safety; the presence of HTTPS indicates transport encryption only, not site legitimacy.

---

## 1. Project Introduction

Malicious URLs remain one of the primary vectors for credential theft, drive-by malware delivery, and website defacement. URLShield combines a scikit-learn classification pipeline trained on over 640,000 deduplicated URLs with a Python Flask REST API (backed by SQLite scan persistence) and a minimal dark-themed React dashboard.

---

## 2. Features

- **Real-Time URL Classification:** Predicts whether a URL is `benign`, `defacement`, `phishing`, or `malware` with class probability confidence and risk tiering.
- **Zero-Fetch Safe Inspection:** Extracts 37 lexical and structural features from the URL string without ever opening or requesting the remote target (36 scheme-invariant canonicalized features are passed to the classifier to prevent dataset scheme-collection bias, while `is_https` is reported in the UI).
- **Multi-Model Comparison & Imbalance Handling:** Trains and compares Random Forest, Decision Tree, and Logistic Regression on a stratified split using class-weighted training and composite recall-aware selection.
- **Persistent Scan History:** Stores scanned URLs, predicted categories, confidence scores, timestamps, and extracted features in SQLite (`backend/urlshield.db`), with filtering and one-click history clearing.
- **Live Dashboard Metrics:** Displays real scan totals (`Total URLs Scanned`, `Benign URLs Detected`, `Threats Detected`) and actual model evaluation metrics served from the trained model's metadata.
- **Configurable API Endpoint:** Frontend API base URL can be configured via `VITE_API_BASE_URL` or directly in the Settings view.

---

## 3. Technologies Used

- **Machine Learning:** Python 3.10+ (verified on 3.14), Pandas, NumPy, Scikit-learn, Joblib
- **Backend API & Storage:** Flask, Flask-CORS, SQLite3
- **Frontend UI:** React 18, Vite, JavaScript, CSS3, Lucide React Icons

---

## 4. Machine Learning Algorithms

Three classifiers were trained and compared on the same 36 scheme-invariant engineered URL features using an 80/20 stratified train-test split (`random_state=42`):

1. **Random Forest Classifier** (`n_estimators=120`, `max_depth=28`, `min_samples_split=4`, `min_samples_leaf=2`, `class_weight="balanced_subsample"`) — **Selected Model**
2. **Decision Tree Classifier** (`max_depth=24`, `min_samples_split=6`, `min_samples_leaf=3`, `class_weight="balanced"`)
3. **Logistic Regression** (`StandardScaler` + `LogisticRegression(max_iter=1000, class_weight="balanced")`)

Model selection uses a composite score (`0.40 * macro_f1 + 0.25 * phishing_recall + 0.25 * malware_recall + 0.10 * weighted_f1`) rather than accuracy alone, prioritizing phishing and malware detection under class imbalance.

---

## 5. Dataset Description

Dataset: `malicious_phish.csv` (Kaggle Malicious URLs dataset)

- **Raw Dimensions:** 651,191 rows × 2 columns (`url`, `type`)
- **Missing Values:** 0
- **Duplicate URLs:** 10,072 (including 10,066 exact duplicate rows and 6 conflicting-label URLs)
- **Invalid URLs Filtered:** 330
- **Clean Deduplicated Rows:** 640,783 (512,626 train / 128,157 test)
- **Raw Class Distribution:**
  - `benign`: 428,103 (65.74%)
  - `defacement`: 96,457 (14.81%)
  - `phishing`: 94,111 (14.45%)
  - `malware`: 32,520 (4.99%)
- **Majority-to-Minority Imbalance Ratio:** 13.16x

Extracted URL features (37 total extracted consistently, 36 canonicalized scheme-invariant features used for inference) include URL length, domain length, path length, query length, dot/hyphen/underscore/slash/digit/special character counts, subdomain count, query parameter count, HTTPS indicator (`is_https` reported for inspection only), IP address host indicator, suspicious keyword count, unusual pattern indicator (e.g., `@`, punycode `xn--`, hex encoding, URL shorteners, non-standard ports, `//` in path), CMS/server-script/executable indicators, domain vowel ratio, character ratios, and Shannon entropy.

---

## 6. Architecture

```text
React + Vite UI (Port 5173)
        │  HTTP / JSON (CORS)
        ▼
Flask REST API (Port 5000)
   ├── URL Validation (no network fetching)
   ├── Feature Extraction (ml/feature_extraction.py)
   ├── Joblib Model Inference (ml/models/best_model.joblib)
   └── SQLite Persistence (backend/urlshield.db)
```

---

## 7. Project Folder Structure

```text
URLShield/
├── .github/workflows/ci.yml
├── dataset/
│   ├── .gitkeep
│   └── malicious_phish.csv        # Download locally (ignored in Git)
├── ml/
│   ├── __init__.py
│   ├── data_analysis.py
│   ├── preprocessing.py
│   ├── feature_extraction.py
│   ├── evaluate.py
│   ├── train.py
│   └── models/
│       ├── best_model.joblib      # Generated by ml.train (ignored in Git, ~170 MB)
│       ├── label_encoder.joblib   # Generated by ml.train (ignored in Git)
│       ├── feature_names.joblib   # Generated by ml.train (ignored in Git)
│       ├── dataset_analysis.json
│       └── model_metadata.json
├── backend/
│   ├── __init__.py
│   ├── app.py
│   ├── db.py
│   ├── predictor.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/urlshieldApi.js
│   │   ├── components/
│   │   ├── utils/formatters.js
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   ├── .env.example
│   ├── index.html
│   ├── package.json
│   └── vite.config.js
├── tests/
│   └── test_urlshield.py
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

---

## 8. Installation Instructions

> **Note on Large Files:** `dataset/malicious_phish.csv` (~45 MB) and trained `.joblib` model artifacts (`best_model.joblib`, ~170 MB) are excluded from Git via `.gitignore` to stay within GitHub's file size limits. After cloning, download the dataset and run the training script once to generate the model locally.

### 1. Clone the repository and prepare the dataset

```bash
git clone <your-repo-url>
cd URLShield
```

Download the [Malicious URLs Dataset (`malicious_phish.csv`)](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) from Kaggle and place it at:

```text
dataset/malicious_phish.csv
```

### 2. Create and activate a Python virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Install React frontend dependencies

```bash
cd frontend
npm install
cd ..
```

---

## 9. How to Train the Model

Run the training pipeline from the project root (`URLShield/`) with your virtual environment activated:

```bash
python -m ml.train
```

To run dataset inspection standalone:

```bash
python -m ml.data_analysis
```

This generates `best_model.joblib`, `label_encoder.joblib`, `feature_names.joblib`, `dataset_analysis.json`, and `model_metadata.json` inside `ml/models/`.

---

## 10. How to Start the Flask Backend

From the project root (`URLShield/`) with your virtual environment activated:

```bash
python -m backend.app
```

The API listens on `http://localhost:5000` by default (configurable via `PORT` and `URLSHIELD_CORS_ORIGINS` environment variables).

---

## 11. How to Start the React Frontend

From `URLShield/frontend/`:

```bash
npm run dev
```

Open `http://localhost:5173` in your browser. To point the frontend to a custom backend URL, copy `frontend/.env.example` to `frontend/.env` and set `VITE_API_BASE_URL`, or update it in the **Settings** tab.

---

## 12. Running Tests

From the project root (`URLShield/`):

```bash
python -m unittest discover -s tests -v
```

Tests that require `dataset/malicious_phish.csv` or trained `.joblib` artifacts are automatically skipped when those local files are absent (such as in CI) and run in full locally once trained.

---

## 13. API Documentation

### `GET /`
Returns backend health status and whether the trained model is loaded.

```json
{
  "service": "URLShield API",
  "status": "healthy",
  "model_loaded": true,
  "timestamp": "2026-12-02T10:55:00+00:00"
}
```

### `GET /api/model-info`
Returns the selected model name, readiness status, held-out evaluation metrics (`accuracy`, `precision`, `recall`, `f1_score`, `phishing_recall`, `malware_recall`), per-class metrics, model comparison table, and supported categories.

### `POST /api/predict`
Validates the submitted URL, extracts features, runs inference, stores the scan in SQLite, and returns the prediction.

Request:
```json
{
  "url": "https://example.com"
}
```

Response (`200 OK`):
```json
{
  "id": 1,
  "url": "https://example.com",
  "prediction": "benign",
  "confidence": 0.9412,
  "probabilities": {
    "benign": 0.9412,
    "defacement": 0.0021,
    "malware": 0.0014,
    "phishing": 0.0553
  },
  "risk_level": "Low",
  "features": {
    "url_length": 19,
    "domain_length": 11,
    "is_https": true
  },
  "disclaimer": "This classification is generated by a machine learning model...",
  "scanned_at": "2026-12-02T10:56:00+00:00",
  "status": "success"
}
```

Invalid or empty URLs return `400 Bad Request` with `"status": "error"`.

### `GET /api/history`
Returns persisted scan records (`scans`) and real aggregate dashboard counts (`summary`: `total_scans`, `benign_count`, `threats_count`, `category_counts`).

### `DELETE /api/history`
Clears all records from the SQLite scan history table and returns `deleted_count`.

---

## 14. Model Evaluation Results

Evaluated on 128,157 held-out test URLs (20% stratified split of 640,783 clean unique URLs):

| Model | Accuracy | Precision (W) | Recall (W) | F1-Score (W) | Macro F1 | Phishing Recall | Malware Recall | Selection Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (Selected)** | **90.19%** | **90.59%** | **90.19%** | **90.34%** | **88.91%** | **77.21%** | **93.30%** | **0.8723** |
| Decision Tree | 84.13% | 87.19% | 84.13% | 84.95% | 82.68% | 79.60% | 93.42% | 0.8482 |
| Logistic Regression | 63.03% | 77.09% | 63.03% | 65.74% | 65.26% | 75.74% | 81.12% | 0.7189 |

**Random Forest Per-Class Performance:**

| Category | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| `benign` | 0.9453 | 0.9177 | 0.9313 | 85,586 |
| `defacement` | 0.9100 | 0.9513 | 0.9302 | 19,057 |
| `malware` | 0.9890 | 0.9330 | 0.9602 | 4,729 |
| `phishing` | 0.7010 | 0.7721 | 0.7348 | 18,785 |

---

## 15. Future Improvements

- Add character n-gram TF-IDF features combined with calibrated probability thresholds to further boost phishing precision without sacrificing recall.
- Support batch CSV/URL scanning and exportable scan reports.
- Add optional offline WHOIS/domain age or blocklist enrichment plugins when authorized in production deployments.
- Containerize backend and frontend with Docker Compose for single-command deployment.

---

## 16. License

This project is licensed under the [MIT License](LICENSE).
