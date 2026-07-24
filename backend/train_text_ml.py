#!/usr/bin/env python3
"""
Train Text ML classifier for ThreatDecode.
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

from ml_models.text_ml_classifier import TextMLClassifier

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def create_sample_training_data():
    """Create sample training data for text classifier."""
    # Sample phishing texts
    phishing_texts = [
        "URGENT: Your PayPal account has been suspended. Click here to verify your identity immediately: http://paypal-verify.tk/login",
        "Congratulations! You've won $50,000 in our lottery! Call 1-800-WINNER now to claim your prize before it expires!",
        "Your Amazon account will be terminated in 24 hours. Update your payment information now: https://amazon-security.ml/update",
        "SECURITY ALERT: Unauthorized access detected on your bank account. Verify your identity immediately or account will be frozen.",
        "Microsoft Security: Your computer has been infected with malware. Download our security tool now: http://microsoft-fix.cf/download",
        "IRS NOTICE: You owe $2,847 in back taxes. Pay immediately to avoid arrest. Call 1-800-IRS-FAKE now.",
        "Your credit card has been charged $999. If this wasn't you, click here to dispute: http://dispute-charge.pw/form",
        "Apple ID locked due to suspicious activity. Verify your account now: https://apple-unlock.ga/verify-id",
        "Dear Customer, your account is suspended. Please confirm your password and SSN to reactivate: http://bank-verify.tk",
        "FINAL NOTICE: Your Google account will be deleted. Update your information: https://google-account-save.ml/update"
    ]

    # Sample legitimate texts
    legitimate_texts = [
        "Thank you for your recent purchase. Your order will arrive in 2-3 business days. Track your package using the link in your confirmation email.",
        "Your monthly statement is now available. Log in to your account to view your balance and recent transactions.",
        "Reminder: Your subscription renewal is coming up next month. You can manage your subscription in your account settings.",
        "Welcome to our newsletter! Here are this week's featured articles and updates from our team.",
        "Your appointment has been confirmed for tomorrow at 2:00 PM. Please arrive 15 minutes early.",
        "Thank you for contacting customer support. We've received your inquiry and will respond within 24 hours.",
        "Your password was successfully changed. If you didn't make this change, please contact us immediately.",
        "New features have been added to your account. Check out the latest updates in your dashboard.",
        "Your order has been shipped and is on its way. Estimated delivery is Thursday between 9 AM and 5 PM.",
        "Quarterly report is now available. Review the latest financial information in the investor relations section."
    ]

    # Combine data
    texts = phishing_texts + legitimate_texts
    labels = [1] * len(phishing_texts) + [0] * len(legitimate_texts)  # 1 = phishing, 0 = legitimate

    return texts, labels

def train_text_classifier():
    """Train and save text ML classifier."""
    try:
        logger.info("🤖 Starting text ML classifier training...")

        # Create training data
        texts, labels = create_sample_training_data()
        logger.info(f"Created training dataset: {len(texts)} texts ({sum(labels)} phishing, {len(labels) - sum(labels)} legitimate)")

        # Initialize and train classifier
        classifier = TextMLClassifier()
        result = classifier.train(texts, labels)

        if not result['success']:
            logger.error(f"Training failed: {result.get('error')}")
            return False

        logger.info(f"✅ Training completed with accuracy: {result['accuracy']:.3f}")

        # Save model and vectorizer
        os.makedirs('ml_models/text_classifier', exist_ok=True)

        model_path = 'ml_models/text_classifier/text_model.joblib'
        vectorizer_path = 'ml_models/text_classifier/text_vectorizer.joblib'
        info_path = 'ml_models/text_classifier/model_info.json'

        joblib.dump(classifier.model, model_path)
        joblib.dump(classifier.vectorizer, vectorizer_path)

        # Save model info
        model_info = {
            'model_type': 'Text Phishing Classifier',
            'algorithm': 'RandomForestClassifier',
            'training_date': datetime.now().isoformat(),
            'accuracy': result['accuracy'],
            'training_samples': len(texts),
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
        logger.error(f"❌ Text classifier training failed: {e}")
        return False

if __name__ == '__main__':
    success = train_text_classifier()
    sys.exit(0 if success else 1)
