"""End-to-end verification tests for URLShield ML pipeline and Flask API."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import joblib
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.preprocessing import LabelEncoder

from backend.app import create_app
from ml.data_analysis import analyze_dataset
from ml.feature_extraction import (
    FEATURE_NAMES,
    MODEL_FEATURE_NAMES,
    extract_features_matrix,
    extract_url_features,
)
from ml.preprocessing import ALLOWED_CLASSES, clean_dataset, is_valid_url_string

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = PROJECT_ROOT / "dataset" / "malicious_phish.csv"
MODEL_PATH = PROJECT_ROOT / "ml" / "models" / "best_model.joblib"
ENCODER_PATH = PROJECT_ROOT / "ml" / "models" / "label_encoder.joblib"
HAS_DATASET = DATASET_PATH.exists()
HAS_TRAINED_MODEL = MODEL_PATH.exists() and ENCODER_PATH.exists()


class URLShieldSelfContainedTests(unittest.TestCase):
    """Fast unit and API smoke tests that run without external dataset or model files."""

    def test_feature_extraction_consistency(self) -> None:
        sample = "https://sub.example.com/login/verify?id=42&ref=test"
        feats = extract_url_features(sample)
        self.assertEqual(set(feats.keys()), set(FEATURE_NAMES))
        self.assertEqual(feats["is_https"], 1)
        self.assertEqual(feats["num_subdomains"], 1)
        self.assertEqual(feats["num_params"], 2)
        self.assertGreaterEqual(feats["suspicious_keywords_count"], 2)

    def test_clean_dataset_deduplicates_and_filters_invalid(self) -> None:
        raw = pd.DataFrame(
            [
                {"url": "https://example.com", "type": "benign"},
                {"url": "https://example.com", "type": "benign"},
                {"url": "https://conflict.example", "type": "benign"},
                {"url": "https://conflict.example", "type": "phishing"},
                {"url": "bad", "type": "malware"},
                {"url": "https://good.org/app", "type": "unknown_label"},
                {"url": "http://bad.example/setup.exe", "type": "malware"},
            ]
        )
        cleaned, stats = clean_dataset(raw)
        self.assertEqual(stats["dropped_exact_duplicates"], 1)
        self.assertEqual(stats["dropped_conflicting_urls"], 1)
        self.assertEqual(stats["dropped_invalid_url"], 1)
        self.assertEqual(stats["dropped_unknown_class"], 1)
        self.assertEqual(
            set(cleaned["url"]),
            {"https://example.com", "http://bad.example/setup.exe"},
        )

    def test_app_without_model_returns_503_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            app = create_app(
                models_dir=tmp_path / "empty_models",
                db_path=tmp_path / "test.db",
            )
            client = app.test_client()

            health_res = client.get("/")
            self.assertEqual(health_res.status_code, 200)
            self.assertFalse(health_res.get_json()["model_loaded"])

            info_res = client.get("/api/model-info")
            self.assertEqual(info_res.status_code, 503)
            self.assertEqual(info_res.get_json()["status"], "not_ready")

            pred_res = client.post("/api/predict", json={"url": "https://example.com"})
            self.assertEqual(pred_res.status_code, 503)

    def test_api_end_to_end_with_synthetic_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            models_dir = tmp_path / "models"
            models_dir.mkdir(parents=True, exist_ok=True)

            sample_urls = [
                "https://www.wikipedia.org/wiki/Python",
                "http://example.com/index.php?option=com_content",
                "https://login-verify.example.com/account",
                "http://192.168.1.50/payload.exe",
            ]
            X_train = extract_features_matrix(sample_urls, MODEL_FEATURE_NAMES)
            encoder = LabelEncoder()
            encoder.fit(list(ALLOWED_CLASSES))
            y_train = encoder.transform(["benign", "defacement", "phishing", "malware"])

            clf = DummyClassifier(strategy="uniform", random_state=42)
            clf.fit(X_train, y_train)

            joblib.dump(clf, models_dir / "best_model.joblib")
            joblib.dump(encoder, models_dir / "label_encoder.joblib")
            joblib.dump(MODEL_FEATURE_NAMES, models_dir / "feature_names.joblib")
            (models_dir / "model_metadata.json").write_text(
                json.dumps(
                    {
                        "model_name": "DummyClassifier",
                        "status": "ready",
                        "accuracy": 0.9,
                        "precision": 0.9,
                        "recall": 0.9,
                        "f1_score": 0.9,
                        "categories": list(encoder.classes_),
                    }
                ),
                encoding="utf-8",
            )

            app = create_app(models_dir=models_dir, db_path=tmp_path / "test.db")
            client = app.test_client()

            pred_res = client.post(
                "/api/predict", json={"url": "https://www.example.org/docs"}
            )
            self.assertEqual(pred_res.status_code, 200)
            pred_data = pred_res.get_json()
            self.assertEqual(pred_data["status"], "success")
            self.assertIn(pred_data["prediction"], ALLOWED_CLASSES)

            hist_res = client.get("/api/history")
            self.assertEqual(hist_res.status_code, 200)
            self.assertEqual(hist_res.get_json()["summary"]["total_scans"], 1)

            bad_res = client.post("/api/predict", json={"url": "javascript:alert(1)"})
            self.assertEqual(bad_res.status_code, 400)


class URLShieldEndToEndTests(unittest.TestCase):
    """Integration tests against the local Kaggle dataset and trained model artifacts."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.temp_dir.name) / "test_urlshield.db"
        cls.app = create_app(db_path=cls.db_path)
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp_dir.cleanup()

    @unittest.skipUnless(HAS_DATASET, "Requires local dataset/malicious_phish.csv")
    def test_dataset_analysis_has_all_four_classes(self) -> None:
        summary = analyze_dataset()
        self.assertGreater(summary["rows"], 100000)
        for cls_name in ALLOWED_CLASSES:
            self.assertIn(cls_name, summary["class_distribution"])
            self.assertGreater(summary["class_distribution"][cls_name], 0)

    @unittest.skipUnless(HAS_TRAINED_MODEL, "Requires trained model in ml/models/")
    def test_health_and_model_info_endpoints(self) -> None:
        health_res = self.client.get("/")
        self.assertEqual(health_res.status_code, 200)
        health_data = health_res.get_json()
        self.assertEqual(health_data["status"], "healthy")
        self.assertTrue(health_data["model_loaded"])

        info_res = self.client.get("/api/model-info")
        self.assertEqual(info_res.status_code, 200)
        info_data = info_res.get_json()
        self.assertEqual(info_data["status"], "ready")
        self.assertIsNotNone(info_data["model_name"])
        self.assertGreater(info_data["accuracy"], 0.7)
        self.assertEqual(set(info_data["categories"]), set(ALLOWED_CLASSES))

    @unittest.skipUnless(HAS_TRAINED_MODEL, "Requires trained model in ml/models/")
    def test_invalid_and_empty_url_rejected(self) -> None:
        invalid_payloads = [
            {},
            {"url": ""},
            {"url": "   "},
            {"url": "abc"},
            {"url": "https://example.com/bad path"},
            {"url": "javascript:alert(1)"},
            {"url": "nodomainhere"},
        ]
        for payload in invalid_payloads:
            res = self.client.post("/api/predict", json=payload)
            self.assertEqual(res.status_code, 400, msg=f"Failed for payload {payload}")
            data = res.get_json()
            self.assertEqual(data["status"], "error")

    @unittest.skipUnless(HAS_TRAINED_MODEL, "Requires trained model in ml/models/")
    def test_predict_history_persistence_and_clear(self) -> None:
        # Start clean
        clear_res = self.client.delete("/api/history")
        self.assertEqual(clear_res.status_code, 200)

        # Predict a URL
        pred_res = self.client.post(
            "/api/predict", json={"url": "https://www.wikipedia.org/wiki/Machine_learning"}
        )
        self.assertEqual(pred_res.status_code, 200)
        pred_data = pred_res.get_json()
        self.assertEqual(pred_data["status"], "success")
        self.assertIn(pred_data["prediction"], ALLOWED_CLASSES)
        self.assertIsNotNone(pred_data["confidence"])
        self.assertIn("features", pred_data)

        # Verify SQLite persistence via GET /api/history
        hist_res = self.client.get("/api/history")
        self.assertEqual(hist_res.status_code, 200)
        hist_data = hist_res.get_json()
        self.assertEqual(hist_data["summary"]["total_scans"], 1)
        self.assertEqual(len(hist_data["scans"]), 1)
        self.assertEqual(
            hist_data["scans"][0]["url"],
            "https://www.wikipedia.org/wiki/Machine_learning",
        )

        # Clear and verify empty state
        clear_res_2 = self.client.delete("/api/history")
        self.assertEqual(clear_res_2.status_code, 200)
        self.assertEqual(clear_res_2.get_json()["deleted_count"], 1)

        hist_after = self.client.get("/api/history").get_json()
        self.assertEqual(hist_after["summary"]["total_scans"], 0)
        self.assertEqual(len(hist_after["scans"]), 0)

    @unittest.skipUnless(
        HAS_DATASET and HAS_TRAINED_MODEL,
        "Requires local dataset/malicious_phish.csv and trained model",
    )
    def test_all_four_categories_predictable_on_dataset_samples(self) -> None:
        df = pd.read_csv(DATASET_PATH)
        predicted_categories: set[str] = set()

        for cls_name in ALLOWED_CLASSES:
            candidates = df[df["type"] == cls_name]["url"].dropna().head(40).tolist()
            matched_class = False
            for raw_url in candidates:
                if not is_valid_url_string(raw_url):
                    continue
                res = self.client.post("/api/predict", json={"url": raw_url})
                if res.status_code != 200:
                    continue
                pred = res.get_json()["prediction"]
                predicted_categories.add(pred)
                if pred == cls_name:
                    matched_class = True
                    break
            self.assertTrue(
                matched_class,
                msg=f"Model did not predict '{cls_name}' on any of the first 40 '{cls_name}' samples.",
            )

        self.assertEqual(predicted_categories, set(ALLOWED_CLASSES))


if __name__ == "__main__":
    unittest.main()
