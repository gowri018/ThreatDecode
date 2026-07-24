#!/usr/bin/env python3
"""
Train URL ML classifier for ThreatDecode.
"""

import os
import sys
import json
import joblib
import logging
from datetime import datetime

# Add project root to path
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(project_root)

from ml_models.url_ml_classifier import URLMLClassifier

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def create_sample_training_data():
    """Create sample training data for URL classifier."""
    # Sample phishing URLs
    phishing_urls = [
        "http://paypal-verification.tk/login",
        "https://secure-amazon-update.ml/verify",
        "http://192.168.1.100/login.php",
        "https://microsoft-security-center.cf/update",
        "http://bit.ly/fake-bank-login",
        "https://apple-id-locked.ga/unlock",
        "http://secure-chase-verify.pw/confirm",
        "https://wells-fargo-suspended.top/reactivate",
        "http://paypal.account-limited.com/resolve",
        "https://amazon.security-check.net/verify-now"
    ]

    # Sample legitimate URLs
    legitimate_urls = [
        "https://www.paypal.com/signin",
        "https://www.amazon.com/ap/signin",
        "https://login.microsoft.com/",
        "https://appleid.apple.com/sign-in",
        "https://www.chase.com/digital/online-banking",
        "https://www.wellsfargo.com/signing-on/",
        "https://github.com/login",
        "https://stackoverflow.com/users/login",
        "https://www.google.com/accounts/signin",
        "https://www.facebook.com/login/"
    ]

    # Combine data
    urls = phishing_urls + legitimate_urls
    labels = [1] * len(phishing_urls) + [0] * len(legitimate_urls)  # 1 = phishing, 0 = legitimate

    return urls, labels

def train_url_classifier():
    """Train and save URL ML classifier."""
    try:
        logger.info("🤖 Starting URL ML classifier training...")

        # Create training data
        urls, labels = create_sample_training_data()
        logger.info(f"Created training dataset: {len(urls)} URLs ({sum(labels)} phishing, {len(labels) - sum(labels)} legitimate)")

        # Initialize and train classifier
        classifier = URLMLClassifier()
        result = classifier.train(urls, labels)

        if not result['success']:
            logger.error(f"Training failed: {result.get('error')}")
            return False

        logger.info(f"✅ Training completed with accuracy: {result['accuracy']:.3f}")

        # Save model and vectorizer
        os.makedirs('ml_models/url_classifier', exist_ok=True)

        model_path = 'ml_models/url_classifier/url_model.joblib'
        vectorizer_path = 'ml_models/url_classifier/url_vectorizer.joblib'
        info_path = 'ml_models/url_classifier/model_info.json'

        joblib.dump(classifier.model, model_path)
        joblib.dump(classifier.vectorizer, vectorizer_path)

        # Save model info
        model_info = {
            'model_type': 'URL Phishing Classifier',
            'algorithm': 'RandomForestClassifier',
            'training_date': datetime.now().isoformat(),
            'accuracy': result['accuracy'],
            'training_samples': len(urls),
            'phishing_samples': sum(labels),
            'legitimate_samples': len(labels) - sum(labels),
            'feature_count': len(classifier.feature_names),
            'version': '1.0.0'
        }

        with open(info_path, 'w') as f:
            json.dump(model_info, f, indent=2)

        logger.info(f"✅ Model saved successfully:")
        logger.info(f"   Model: {model_path}")
        logger.info(f"   Vectorizer: {vectorizer_path}")
        logger.info(f"   Info: {info_path}")

        return True

    except Exception as e:
        logger.error(f"❌ URL classifier training failed: {e}")
        return False

if __name__ == '__main__':
    success = train_url_classifier()
    sys.exit(0 if success else 1)
