import os
import pickle
import joblib
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime
import json

logger = logging.getLogger(__name__)

class MLModelManager:
    """Manager for ML models in ThreatDecode."""

    def __init__(self):
        self.models = {}
        self.model_info = {}
        self.models_folder = 'ml_models'

        # Create models folder if it doesn't exist
        os.makedirs(self.models_folder, exist_ok=True)
        os.makedirs(os.path.join(self.models_folder, 'url_classifier'), exist_ok=True)
        os.makedirs(os.path.join(self.models_folder, 'text_classifier'), exist_ok=True)

    def load_models(self):
        """Load all available ML models."""
        try:
            # Load URL classifier
            self._load_url_classifier()

            # Load Text classifier
            self._load_text_classifier()

            logger.info(f"Loaded {len(self.models)} ML models")

        except Exception as e:
            logger.error(f"Failed to load ML models: {e}")

    def _load_url_classifier(self):
        """Load URL ML classifier."""
        try:
            model_path = os.path.join(self.models_folder, 'url_classifier', 'url_model.joblib')
            vectorizer_path = os.path.join(self.models_folder, 'url_classifier', 'url_vectorizer.joblib')
            info_path = os.path.join(self.models_folder, 'url_classifier', 'model_info.json')

            if os.path.exists(model_path) and os.path.exists(vectorizer_path):
                model = joblib.load(model_path)
                vectorizer = joblib.load(vectorizer_path)

                # Load model info if available
                info = {}
                if os.path.exists(info_path):
                    with open(info_path, 'r') as f:
                        info = json.load(f)

                self.models['url'] = {
                    'model': model,
                    'vectorizer': vectorizer,
                    'type': 'url_classifier',
                    'loaded_at': datetime.now().isoformat()
                }

                self.model_info['url'] = info
                logger.info("✅ URL ML classifier loaded successfully")
            else:
                logger.warning("⚠️  URL ML classifier files not found")

        except Exception as e:
            logger.error(f"Failed to load URL classifier: {e}")

    def _load_text_classifier(self):
        """Load Text ML classifier."""
        try:
            model_path = os.path.join(self.models_folder, 'text_classifier', 'text_model.joblib')
            vectorizer_path = os.path.join(self.models_folder, 'text_classifier', 'text_vectorizer.joblib')
            info_path = os.path.join(self.models_folder, 'text_classifier', 'model_info.json')

            if os.path.exists(model_path) and os.path.exists(vectorizer_path):
                model = joblib.load(model_path)
                vectorizer = joblib.load(vectorizer_path)

                # Load model info if available
                info = {}
                if os.path.exists(info_path):
                    with open(info_path, 'r') as f:
                        info = json.load(f)

                self.models['text'] = {
                    'model': model,
                    'vectorizer': vectorizer,
                    'type': 'text_classifier',
                    'loaded_at': datetime.now().isoformat()
                }

                self.model_info['text'] = info
                logger.info("✅ Text ML classifier loaded successfully")
            else:
                logger.warning("⚠️  Text ML classifier files not found")

        except Exception as e:
            logger.error(f"Failed to load text classifier: {e}")

    def predict_url(self, url: str) -> Dict[str, Any]:
        """Predict if URL is phishing using ML."""
        try:
            if 'url' not in self.models:
                return {
                    'success': False,
                    'message': 'URL ML classifier not available'
                }

            url_model = self.models['url']

            # Import feature extraction function
            try:
                from ml_models.url_ml_classifier import extract_url_features
                features = extract_url_features(url)
            except ImportError:
                # Fallback to basic features
                features = {
                    'url_length': len(url),
                    'has_https': 1 if url.startswith('https') else 0,
                    'suspicious_keywords': sum(1 for kw in ['secure', 'verify', 'update'] if kw in url.lower())
                }

            # Convert features to format expected by model
            feature_vector = url_model['vectorizer'].transform([features])

            # Make prediction
            prediction = url_model['model'].predict(feature_vector)[0]
            confidence = url_model['model'].predict_proba(feature_vector)[0].max()

            # Generate explanation
            explanation = []
            if prediction == 1:
                explanation.append("URL characteristics match phishing patterns")
                explanation.append(f"Model confidence: {confidence:.1%}")
            else:
                explanation.append("URL appears legitimate based on ML analysis")
                explanation.append(f"Model confidence: {confidence:.1%}")

            return {
                'success': True,
                'performed': True,
                'ml_prediction': int(prediction),
                'ml_confidence': float(confidence),
                'ml_explanation': explanation,
                'feature_contributions': features
            }

        except Exception as e:
            logger.error(f"URL ML prediction failed: {e}")
            return {
                'success': False,
                'message': f'URL ML prediction failed: {str(e)}'
            }

    def predict_text(self, text: str) -> Dict[str, Any]:
        """Predict if text is phishing using ML."""
        try:
            if 'text' not in self.models:
                return {
                    'success': False,
                    'message': 'Text ML classifier not available'
                }

            text_model = self.models['text']

            # Import feature extraction function
            try:
                from ml_models.text_ml_classifier import extract_text_features
                features = extract_text_features(text)
            except ImportError:
                # Fallback to basic features
                features = {
                    'text_length': len(text),
                    'urgency_keywords': sum(1 for kw in ['urgent', 'immediate'] if kw in text.lower()),
                    'suspicious_requests': sum(1 for kw in ['password', 'verify', 'account'] if kw in text.lower())
                }

            # Convert features to format expected by model
            feature_vector = text_model['vectorizer'].transform([features])

            # Make prediction
            prediction = text_model['model'].predict(feature_vector)[0]
            confidence = text_model['model'].predict_proba(feature_vector)[0].max()

            # Generate explanation
            explanation = []
            if prediction == 1:
                explanation.append("Text characteristics indicate phishing attempt")
                explanation.append(f"Model confidence: {confidence:.1%}")
            else:
                explanation.append("Text appears legitimate based on ML analysis")
                explanation.append(f"Model confidence: {confidence:.1%}")

            return {
                'success': True,
                'performed': True,
                'ml_prediction': int(prediction),
                'ml_confidence': float(confidence),
                'ml_explanation': explanation,
                'feature_contributions': features
            }

        except Exception as e:
            logger.error(f"Text ML prediction failed: {e}")
            return {
                'success': False,
                'message': f'Text ML prediction failed: {str(e)}'
            }

    def get_model_status(self) -> Dict[str, Any]:
        """Get status of all ML models."""
        status = {
            'models_loaded': len(self.models),
            'models_trained': sum(1 for model in self.models.values() if model),
            'models': {}
        }

        # Check URL model
        if 'url' in self.models:
            status['models']['url'] = {
                'trained': True,
                'loaded_at': self.models['url']['loaded_at'],
                'type': self.models['url']['type']
            }
        else:
            status['models']['url'] = {'trained': False}

        # Check Text model
        if 'text' in self.models:
            status['models']['text'] = {
                'trained': True,
                'loaded_at': self.models['text']['loaded_at'],
                'type': self.models['text']['type']
            }
        else:
            status['models']['text'] = {'trained': False}

        return status

    def health_check(self) -> Dict[str, Any]:
        """Perform health check on ML models."""
        issues = []

        # Check if models are loaded
        if not self.models:
            issues.append("No ML models loaded")

        # Test each model with sample data
        for model_name in ['url', 'text']:
            if model_name in self.models:
                try:
                    if model_name == 'url':
                        self.predict_url('https://example.com/test')
                    else:
                        self.predict_text('test message')
                except Exception as e:
                    issues.append(f"{model_name} model prediction test failed: {e}")

        return {
            'overall_status': 'healthy' if not issues else 'degraded',
            'total_issues': len(issues),
            'issues': issues,
            'models_available': list(self.models.keys()),
            'timestamp': datetime.now().isoformat()
        }

    def export_model_info(self) -> Dict[str, Any]:
        """Export detailed model information."""
        return {
            'models_loaded': list(self.models.keys()),
            'model_details': self.model_info,
            'status': self.get_model_status(),
            'exported_at': datetime.now().isoformat()
        }

# Global ML manager instance
ml_manager = None

def initialize_ml_models() -> MLModelManager:
    """Initialize and return ML model manager."""
    global ml_manager
    if ml_manager is None:
        ml_manager = MLModelManager()
        ml_manager.load_models()
    return ml_manager

def get_ml_manager() -> Optional[MLModelManager]:
    """Get the global ML manager instance."""
    return ml_manager
