import re
import time
import logging
from typing import Dict, Any, List
from datetime import datetime
import string

logger = logging.getLogger(__name__)

class TextAnalyzer:
    """Enhanced text analyzer with ML integration for phishing detection."""

    def __init__(self):
        # Phishing keywords and patterns
        self.urgency_keywords = [
            'urgent', 'immediate', 'act now', 'expires today', 'limited time',
            'hurry', 'rush', 'asap', 'deadline', 'time sensitive'
        ]

        self.threat_keywords = [
            'suspended', 'terminated', 'blocked', 'frozen', 'locked',
            'compromised', 'unauthorized', 'security breach', 'virus detected'
        ]

        self.reward_keywords = [
            'winner', 'congratulations', 'prize', 'lottery', 'jackpot',
            'reward', 'free money', 'cash prize', 'inheritance', 'refund'
        ]

        self.authority_keywords = [
            'bank', 'paypal', 'amazon', 'microsoft', 'apple', 'google',
            'irs', 'fbi', 'police', 'government', 'tax office', 'court'
        ]

        self.credential_requests = [
            'password', 'pin', 'ssn', 'social security', 'credit card',
            'bank account', 'verify account', 'confirm identity', 'login'
        ]

    def analyze_text(self, text: str) -> Dict[str, Any]:
        """Comprehensive text analysis for phishing and social engineering detection."""
        start_time = time.time()

        try:
            analysis_result = {
                'success': True,
                'content': text,
                'analysis_type': 'text',
                'timestamp': datetime.now().isoformat()
            }

            # 1. Basic text analysis
            basic_analysis = self._analyze_basic_properties(text)
            analysis_result.update(basic_analysis)

            # 2. Social engineering pattern detection
            social_engineering = self._analyze_social_engineering_patterns(text)
            analysis_result.update(social_engineering)

            # 3. URL extraction and analysis
            url_analysis = self._analyze_embedded_urls(text)
            analysis_result.update(url_analysis)

            # 4. ML Analysis (if available)
            try:
                from ml_model_manager import get_ml_manager
                ml_manager = get_ml_manager()
                if ml_manager:
                    ml_result = ml_manager.predict_text(text)
                    if ml_result.get('success'):
                        analysis_result['ml_analysis'] = ml_result
                        # Update risk assessment based on ML prediction
                        if ml_result.get('prediction') == 1:  # Phishing
                            analysis_result['risk_score'] = max(analysis_result.get('risk_score', 0), 80)
                            analysis_result['risk_level'] = 'HIGH'
                            analysis_result['threats_detected'].append(f"🤖 ML Classifier identifies as phishing ({ml_result.get('confidence', 0)*100:.1f}% confidence)")
                            analysis_result['recommendations'].append("🤖 Machine Learning model identifies this as PHISHING TEXT")
            except ImportError:
                logger.info("ML models not available, using rule-based analysis only")

            # 5. Final risk assessment
            self._finalize_risk_assessment(analysis_result)

            # Calculate processing time
            analysis_result['processing_time'] = time.time() - start_time

            return analysis_result

        except Exception as e:
            logger.error(f"Text analysis failed: {e}")
            return {
                'success': False,
                'message': f'Text analysis failed: {str(e)}',
                'processing_time': time.time() - start_time
            }

    def _analyze_basic_properties(self, text: str) -> Dict[str, Any]:
        """Analyze basic text properties."""
        threats = []
        recommendations = []
        risk_score = 0

        # Text length analysis
        text_length = len(text)
        word_count = len(text.split())

        # Character analysis
        uppercase_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)
        special_char_count = sum(1 for c in text if c in string.punctuation)

        # Excessive uppercase (shouting)
        if uppercase_ratio > 0.3:
            threats.append("Excessive use of uppercase letters (aggressive tone)")
            risk_score += 15

        # Excessive punctuation
        if special_char_count > word_count * 0.5:
            threats.append("Excessive use of punctuation marks")
            risk_score += 10

        # Multiple exclamation marks
        if text.count('!') > 3:
            threats.append("Multiple exclamation marks (urgency manipulation)")
            risk_score += 10

        return {
            'threats_detected': threats,
            'recommendations': recommendations,
            'risk_score': risk_score,
            'text_properties': {
                'length': text_length,
                'word_count': word_count,
                'uppercase_ratio': uppercase_ratio,
                'special_char_count': special_char_count
            }
        }

    def _analyze_social_engineering_patterns(self, text: str) -> Dict[str, Any]:
        """Analyze social engineering tactics in text."""
        threats = []
        recommendations = []
        risk_score = 0
        text_lower = text.lower()

        # Urgency indicators
        urgency_found = [kw for kw in self.urgency_keywords if kw in text_lower]
        if urgency_found:
            threats.append(f"Urgency manipulation detected: {', '.join(urgency_found)}")
            risk_score += len(urgency_found) * 15
            recommendations.append("Be suspicious of messages creating false urgency")

        # Threat/fear tactics
        threats_found = [kw for kw in self.threat_keywords if kw in text_lower]
        if threats_found:
            threats.append(f"Fear-based manipulation: {', '.join(threats_found)}")
            risk_score += len(threats_found) * 20
            recommendations.append("Legitimate companies rarely threaten account suspension via email/text")

        # Reward/greed tactics
        rewards_found = [kw for kw in self.reward_keywords if kw in text_lower]
        if rewards_found:
            threats.append(f"Reward-based manipulation: {', '.join(rewards_found)}")
            risk_score += len(rewards_found) * 15
            recommendations.append("Be skeptical of unsolicited prizes or rewards")

        # Authority impersonation
        authority_found = [kw for kw in self.authority_keywords if kw in text_lower]
        if authority_found:
            threats.append(f"Authority impersonation detected: {', '.join(authority_found)}")
            risk_score += len(authority_found) * 10
            recommendations.append("Verify communications from authorities through official channels")

        # Information harvesting
        credentials_found = [kw for kw in self.credential_requests if kw in text_lower]
        if credentials_found:
            threats.append(f"Personal information requests: {', '.join(credentials_found)}")
            risk_score += len(credentials_found) * 25
            recommendations.append("Never provide personal/financial information via email or text")

        # Generic greetings (lack of personalization)
        generic_greetings = ['dear customer', 'dear user', 'dear sir/madam', 'valued customer']
        if any(greeting in text_lower for greeting in generic_greetings):
            threats.append("Generic greeting (lack of personalization)")
            risk_score += 5

        # Spelling and grammar errors
        common_errors = ['recieve', 'seperate', 'occured', 'mispelled', 'youre account']
        errors_found = [error for error in common_errors if error in text_lower]
        if errors_found:
            threats.append(f"Potential spelling/grammar errors: {', '.join(errors_found)}")
            risk_score += len(errors_found) * 5

        analysis_details = {
            'social_engineering_indicators': {
                'urgency_score': len(urgency_found),
                'threat_score': len(threats_found),
                'reward_score': len(rewards_found),
                'authority_score': len(authority_found),
                'credential_requests': len(credentials_found)
            },
            'detected_patterns': urgency_found + threats_found + rewards_found + authority_found + credentials_found
        }

        return {
            'threats_detected': threats,
            'recommendations': recommendations,
            'risk_score': risk_score,
            'analysis_details': analysis_details
        }

    def _analyze_embedded_urls(self, text: str) -> Dict[str, Any]:
        """Analyze URLs embedded in text."""
        threats = []
        recommendations = []
        risk_score = 0

        # Extract URLs using regex
        url_pattern = re.compile(
            r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        )
        urls = url_pattern.findall(text)

        if urls:
            # Check for suspicious URL patterns
            for url in urls:
                # Shortened URLs
                shortener_domains = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co']
                if any(domain in url for domain in shortener_domains):
                    threats.append("Shortened URL detected (hidden destination)")
                    risk_score += 20
                    recommendations.append("Verify shortened URL destinations before clicking")

                # Suspicious domains
                if any(tld in url for tld in ['.tk', '.ml', '.ga', '.cf']):
                    threats.append("URL uses suspicious domain extension")
                    risk_score += 15

                # IP addresses in URLs
                if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
                    threats.append("URL contains IP address instead of domain")
                    risk_score += 25

            # Multiple URLs might indicate spam
            if len(urls) > 2:
                threats.append(f"Multiple URLs detected ({len(urls)})")
                risk_score += 10

        return {
            'threats_detected': threats,
            'recommendations': recommendations,
            'risk_score': risk_score,
            'embedded_urls': urls
        }

    def _finalize_risk_assessment(self, analysis_result: Dict[str, Any]):
        """Finalize overall risk assessment for text."""
        total_threats = len(analysis_result.get('threats_detected', []))
        base_risk_score = analysis_result.get('risk_score', 0)

        # Adjust risk score based on number of threats
        final_risk_score = min(base_risk_score + (total_threats * 3), 100)

        # Determine risk level
        if final_risk_score >= 60:
            risk_level = 'HIGH'
        elif final_risk_score >= 30:
            risk_level = 'MEDIUM'
        elif final_risk_score >= 10:
            risk_level = 'LOW'
        else:
            risk_level = 'SAFE'

        # Calculate confidence score
        confidence_score = 80.0  # Base confidence for rule-based text analysis
        if analysis_result.get('ml_analysis'):
            confidence_score = max(confidence_score, analysis_result['ml_analysis'].get('confidence', 0) * 100)

        # Update analysis result
        analysis_result.update({
            'risk_score': final_risk_score,
            'risk_level': risk_level,
            'confidence_score': confidence_score
        })

        # Add final recommendations
        recommendations = analysis_result.get('recommendations', [])

        if risk_level == 'HIGH':
            recommendations.insert(0, "🚨 HIGH RISK - This appears to be a phishing or scam message")
        elif risk_level == 'MEDIUM':
            recommendations.insert(0, "⚠️ SUSPICIOUS - Exercise extreme caution with this message")
        elif risk_level == 'LOW':
            recommendations.append("ℹ️ Minor concerns detected - verify sender legitimacy")
        else:
            recommendations.append("✅ No significant phishing indicators detected")

        recommendations.append("Always verify suspicious messages through official channels")
        analysis_result['recommendations'] = recommendations
