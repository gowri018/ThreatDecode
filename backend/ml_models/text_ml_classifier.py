import re
import string
from typing import Dict, Any, List
import numpy as np
import logging

logger = logging.getLogger(__name__)

def extract_text_features(text: str) -> Dict[str, Any]:
    """Extract features from text for ML classification."""
    features = {}

    try:
        text_lower = text.lower()
        words = text.split()

        # Basic text properties
        features['text_length'] = len(text)
        features['word_count'] = len(words)
        features['sentence_count'] = len(re.split(r'[.!?]+', text))
        features['avg_word_length'] = np.mean([len(word) for word in words]) if words else 0

        # Character analysis
        features['uppercase_ratio'] = sum(1 for c in text if c.isupper()) / max(len(text), 1)
        features['digit_ratio'] = sum(1 for c in text if c.isdigit()) / max(len(text), 1)
        features['special_char_ratio'] = sum(1 for c in text if c in string.punctuation) / max(len(text), 1)

        # Punctuation analysis
        features['exclamation_count'] = text.count('!')
        features['question_count'] = text.count('?')
        features['dollar_count'] = text.count('$')
        features['percent_count'] = text.count('%')

        # Urgency indicators
        urgency_keywords = ['urgent', 'immediate', 'now', 'asap', 'hurry', 'quick', 'deadline', 'expires']
        features['urgency_keyword_count'] = sum(1 for kw in urgency_keywords if kw in text_lower)

        # Threat keywords
        threat_keywords = ['suspended', 'blocked', 'terminated', 'frozen', 'locked', 'compromised']
        features['threat_keyword_count'] = sum(1 for kw in threat_keywords if kw in text_lower)

        # Reward keywords
        reward_keywords = ['winner', 'prize', 'reward', 'money', 'cash', 'lottery', 'jackpot']
        features['reward_keyword_count'] = sum(1 for kw in reward_keywords if kw in text_lower)

        # Authority keywords
        authority_keywords = ['bank', 'paypal', 'amazon', 'microsoft', 'apple', 'irs', 'government']
        features['authority_keyword_count'] = sum(1 for kw in authority_keywords if kw in text_lower)

        # Credential requests
        credential_keywords = ['password', 'pin', 'ssn', 'credit card', 'account number', 'verify']
        features['credential_keyword_count'] = sum(1 for kw in credential_keywords if kw in text_lower)

        # URLs in text
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        urls = re.findall(url_pattern, text)
        features['url_count'] = len(urls)
        features['has_shortened_url'] = 1 if any(domain in url for url in urls for domain in ['bit.ly', 'tinyurl.com']) else 0

        # Phone numbers
        phone_pattern = r'\b(?:\+?1[-.]?)?\(?([0-9]{3})\)?[-.]?([0-9]{3})[-.]?([0-9]{4})\b'
        features['phone_count'] = len(re.findall(phone_pattern, text))

        # Email addresses
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        features['email_count'] = len(re.findall(email_pattern, text))

        # Generic greetings (lack of personalization)
        generic_greetings = ['dear customer', 'dear user', 'dear sir', 'valued customer']
        features['has_generic_greeting'] = 1 if any(greeting in text_lower for greeting in generic_greetings) else 0

        # Spelling errors (common phishing mistakes)
        common_errors = ['recieve', 'seperate', 'occured', 'youre account', 'you account']
        features['spelling_error_count'] = sum(1 for error in common_errors if error in text_lower)

        # Action words
        action_words = ['click', 'download', 'install', 'update', 'verify', 'confirm', 'submit']
        features['action_word_count'] = sum(1 for word in action_words if word in text_lower)

        # Financial terms
        financial_terms = ['bank', 'credit', 'debit', 'payment', 'transaction', 'refund', 'charge']
        features['financial_term_count'] = sum(1 for term in financial_terms if term in text_lower)

        return features

    except Exception as e:
        logger.error(f"Feature extraction failed for text: {e}")
        # Return basic features if extraction fails
        return {
            'text_length': len(text),
            'word_count': len(text.split()),
            'urgency_keyword_count': sum(1 for kw in ['urgent', 'immediate'] if kw in text.lower())
        }

class TextMLClassifier:
    """ML classifier for text phishing detection."""

    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.feature_names = []

    def train(self, training_data: list, labels: list):
        """Train the text classifier (placeholder implementation)."""
        try:
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.feature_extraction import DictVectorizer
            from sklearn.model_selection import train_test_split
            from sklearn.metrics import accuracy_score, classification_report

            # Extract features from training texts
            features_list = []
            for text in training_data:
                features = extract_text_features(text)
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

            logger.info(f"Text ML classifier trained with accuracy: {accuracy:.3f}")

            # Store feature names for interpretation
            self.feature_names = self.vectorizer.get_feature_names_out()

            return {
                'success': True,
                'accuracy': accuracy,
                'model_type': 'RandomForestClassifier',
                'training_samples': len(training_data)
            }

        except Exception as e:
            logger.error(f"Text classifier training failed: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def predict(self, text: str) -> Dict[str, Any]:
        """Predict if text is phishing."""
        try:
            if not self.model or not self.vectorizer:
                return {
                    'success': False,
                    'message': 'Model not trained'
                }

            # Extract features
            features = extract_text_features(text)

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
            logger.error(f"Text prediction failed: {e}")
            return {
                'success': False,
                'error': str(e)
            }
