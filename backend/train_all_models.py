#!/usr/bin/env python3
"""
Train all ML models for ThreatDecode.
"""

import sys
import logging
from datetime import datetime

# Import training scripts
from train_url_ml import train_url_classifier
from train_text_ml import train_text_classifier

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def train_all_models():
    """Train all ML models for ThreatDecode."""
    logger.info("🚀 Starting ThreatDecode ML model training pipeline...")
    logger.info(f"Training started at: {datetime.now().isoformat()}")

    results = {}

    # Train URL classifier
    logger.info("\n" + "="*50)
    logger.info("TRAINING URL CLASSIFIER")
    logger.info("="*50)
    try:
        results['url_classifier'] = train_url_classifier()
        if results['url_classifier']:
            logger.info("✅ URL classifier training completed successfully")
        else:
            logger.error("❌ URL classifier training failed")
    except Exception as e:
        logger.error(f"❌ URL classifier training error: {e}")
        results['url_classifier'] = False

    # Train Text classifier
    logger.info("\n" + "="*50)
    logger.info("TRAINING TEXT CLASSIFIER")
    logger.info("="*50)
    try:
        results['text_classifier'] = train_text_classifier()
        if results['text_classifier']:
            logger.info("✅ Text classifier training completed successfully")
        else:
            logger.error("❌ Text classifier training failed")
    except Exception as e:
        logger.error(f"❌ Text classifier training error: {e}")
        results['text_classifier'] = False

    # Summary
    logger.info("\n" + "="*50)
    logger.info("TRAINING SUMMARY")
    logger.info("="*50)

    successful_models = sum(1 for success in results.values() if success)
    total_models = len(results)

    logger.info(f"Models trained successfully: {successful_models}/{total_models}")

    for model_name, success in results.items():
        status = "✅ SUCCESS" if success else "❌ FAILED"
        logger.info(f"  {model_name}: {status}")

    if successful_models == total_models:
        logger.info("\n🎉 All ML models trained successfully!")
        logger.info("ThreatDecode is ready with enhanced ML-powered threat detection!")
    else:
        logger.warning(f"\n⚠️  {total_models - successful_models} model(s) failed to train")
        logger.warning("ThreatDecode will use rule-based analysis for failed models")

    logger.info(f"\nTraining completed at: {datetime.now().isoformat()}")

    return successful_models == total_models

if __name__ == '__main__':
    success = train_all_models()
    sys.exit(0 if success else 1)
