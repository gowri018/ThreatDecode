import re
import tldextract
from urllib.parse import urlparse
import numpy as np
from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

def extract_url_features(url: str) -> Dict[str, Any]:
    """Extract features from URL for ML classification."""
    features = {}

    try:
        # Parse URL
        parsed_url = urlparse(url)
        extracted = tldextract.extract(url)

        # Basic URL properties
        features['url_length'] = len(url)
        features['domain_length'] = len(parsed_url.netloc)
        features['path_length'] = len(parsed_url.path)
        features['query_length'] = len(parsed_url.query) if parsed_url.query else 0

        # Protocol analysis
        features['has_https'] = 1 if url.startswith('https://') else 0
        features['has_http'] = 1 if url.startswith('http://') else 0

        # Domain analysis
        features['subdomain_count'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
        features['domain_has_digits'] = 1 if re.search(r'\d', extracted.domain) else 0
        features['domain_has_hyphens'] = 1 if '-' in extracted.domain else 0

        # Suspicious TLD
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.pw', '.top', '.click']
        features['suspicious_tld'] = 1 if any(url.lower().endswith(tld) for tld in suspicious_tlds) else 0

        # IP address check
        features['uses_ip_address'] = 1 if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', parsed_url.netloc) else 0

        # Suspicious keywords in URL
        suspicious_keywords = ['secure', 'verify', 'update', 'confirm', 'login', 'account', 'suspend']
        features['suspicious_keyword_count'] = sum(1 for kw in suspicious_keywords if kw in url.lower())

        # Special characters
        features['special_char_count'] = sum(1 for c in url if not c.isalnum() and c not in '://.-_')
        features['dot_count'] = url.count('.')
        features['hyphen_count'] = url.count('-')
        features['underscore_count'] = url.count('_')

        # URL shortener check
        shortener_domains = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'short.link']
        features['is_shortened'] = 1 if any(domain in parsed_url.netloc for domain in shortener_domains) else 0

        # Path analysis
        features['path_segments'] = len([seg for seg in parsed_url.path.split('/') if seg])
        features['has_file_extension'] = 1 if re.search(r'\.[a-zA-Z]{2,4}$', parsed_url.path) else 0

        return features

    except Exception as e:
        logger.error(f"Feature extraction failed for URL {url}: {e}")
        # Return basic features if extraction fails
        return {
            'url_length': len(url),
            'has_https': 1 if url.startswith('https://') else 0,
            'suspicious_keyword_count': sum(1 for kw in ['secure', 'verify'] if kw in url.lower())
        }

class URLMLClassifier:
    """ML classifier for URL phishing detection."""

    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.feature_names = []

    def train(self, training_data: list, labels: list):
        """Train the URL classifier (placeholder implementation)."""
        try:
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.feature_extraction import DictVectorizer
            from sklearn.model_selection import train_test_split
            from sklearn.metrics import accuracy_score, classification_report

            # Extract features from training URLs
            features_list = []
            for url in training_data:
                features = extract_url_features(url)
                features_list.append(features)

            # Convert features to vectors
            self.vectorizer = DictVectorizer(sparse=False)
            X = self.vectorizer.fit_transform(features_list)
            y = np.array(labels)

            # Split data
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

            # Train model
            self.model = RandomForestClassifier(n_estimators=100, random_state=42)
            self.model.fit(X_train, y_train)

            # Evaluate model
            predictions = self.model.predict(X_test)
            accuracy = accuracy_score(y_test, predictions)

            logger.info(f"URL ML classifier trained with accuracy: {accuracy:.3f}")

            # Store feature names for interpretation
            self.feature_names = self.vectorizer.get_feature_names_out()

            return {
                'success': True,
                'accuracy': accuracy,
                'model_type': 'RandomForestClassifier',
                'training_samples': len(training_data)
            }

        except Exception as e:
            logger.error(f"URL classifier training failed: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def predict(self, url: str) -> Dict[str, Any]:
        """Predict if URL is phishing."""
        try:
            if not self.model or not self.vectorizer:
                return {
                    'success': False,
                    'message': 'Model not trained'
                }

            # Extract features
            features = extract_url_features(url)

            # Convert to vector
            X = self.vectorizer.transform([features])

            # Make prediction
            prediction = self.model.predict(X)[0]
            probabilities = self.model.predict_proba(X)[0]
            confidence = probabilities.max()

            return {
                'success': True,
                'prediction': int(prediction),
                'confidence': float(confidence),
                'probabilities': {
                    'legitimate': float(probabilities[0]),
                    'phishing': float(probabilities[1])
                },
                'features': features
            }

        except Exception as e:
            logger.error(f"URL prediction failed: {e}")
            return {
                'success': False,
                'error': str(e)
            }
