import requests
import re
import time
import logging
from urllib.parse import urlparse, urljoin
from typing import Dict, Any, List, Optional
import socket
import ssl
from datetime import datetime

logger = logging.getLogger(__name__)

class URLAnalyzer:
    """Enhanced URL analyzer with ML integration, visual similarity, and browser automation."""

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })

    def analyze_url(self, url: str, enable_advanced_analysis: bool = True) -> Dict[str, Any]:
        """Comprehensive URL analysis with ML, visual similarity, and browser automation."""
        start_time = time.time()

        try:
            # Normalize URL
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url

            analysis_result = {
                'success': True,
                'original_url': url,
                'analysis_type': 'url',
                'timestamp': datetime.now().isoformat()
            }

            # 1. Basic URL analysis
            basic_analysis = self._analyze_basic_url_properties(url)
            analysis_result.update(basic_analysis)

            # 2. URL expansion and redirect analysis
            expansion_result = self._analyze_url_expansion(url)
            analysis_result.update(expansion_result)

            # 3. Domain and SSL analysis
            domain_analysis = self._analyze_domain_security(analysis_result.get('final_url', url))
            analysis_result.update(domain_analysis)

            # 4. Content analysis
            content_analysis = self._analyze_url_content(analysis_result.get('final_url', url))
            analysis_result.update(content_analysis)

            # 5. ML Analysis (if available)
            try:
                from ml_model_manager import get_ml_manager
                ml_manager = get_ml_manager()
                if ml_manager:
                    ml_result = ml_manager.predict_url(url)
                    if ml_result.get('success'):
                        analysis_result['ml_analysis'] = ml_result
                        # Update risk assessment based on ML prediction
                        if ml_result.get('prediction') == 1:  # Phishing
                            analysis_result['risk_score'] = max(analysis_result.get('risk_score', 0), 80)
                            analysis_result['risk_level'] = 'HIGH'
                            analysis_result['threats_detected'].append(f"🤖 ML Classifier identifies as phishing ({ml_result.get('confidence', 0)*100:.1f}% confidence)")
                            analysis_result['recommendations'].append("🤖 Machine Learning model identifies this as a PHISHING URL")
            except ImportError:
                logger.info("ML models not available, using rule-based analysis only")

            # 6. Advanced analysis (if enabled)
            if enable_advanced_analysis:
                # Visual similarity analysis
                try:
                    from .visual_similarity import VisualSimilarityAnalyzer
                    visual_analyzer = VisualSimilarityAnalyzer()
                    visual_result = visual_analyzer.analyze_url_visual_similarity(analysis_result.get('final_url', url))
                    if visual_result.get('success'):
                        analysis_result['visual_analysis'] = visual_result
                        if visual_result.get('phishing_detected'):
                            analysis_result['risk_score'] = max(analysis_result.get('risk_score', 0), 75)
                            analysis_result['risk_level'] = 'HIGH'
                            analysis_result['threats_detected'].append("🎭 Visual phishing impersonation detected")
                            analysis_result['recommendations'].append("🎭 VISUAL PHISHING DETECTED - Page mimics legitimate login")
                except ImportError:
                    logger.info("Visual similarity analyzer not available")

                # Browser automation analysis
                try:
                    from .browser_automation import BrowserAutomationAnalyzer
                    browser_analyzer = BrowserAutomationAnalyzer()
                    browser_result = browser_analyzer.analyze_url_behavior(analysis_result.get('final_url', url))
                    if browser_result.get('success'):
                        analysis_result['browser_analysis'] = browser_result
                        if browser_result.get('credential_harvesting_detected'):
                            analysis_result['risk_score'] = max(analysis_result.get('risk_score', 0), 90)
                            analysis_result['risk_level'] = 'HIGH'
                            analysis_result['threats_detected'].append("🔒 Credential harvesting behavior detected")
                            analysis_result['recommendations'].append("🔒 CREDENTIAL HARVESTING DETECTED - Do not enter personal information")
                except ImportError:
                    logger.info("Browser automation analyzer not available")

            # 7. Final risk assessment
            self._finalize_risk_assessment(analysis_result)

            # Calculate processing time
            analysis_result['processing_time'] = time.time() - start_time

            return analysis_result

        except Exception as e:
            logger.error(f"URL analysis failed: {e}")
            return {
                'success': False,
                'message': f'URL analysis failed: {str(e)}',
                'processing_time': time.time() - start_time
            }

    def _analyze_basic_url_properties(self, url: str) -> Dict[str, Any]:
        """Analyze basic URL properties and patterns."""
        threats = []
        recommendations = []
        risk_score = 0

        parsed_url = urlparse(url)

        # URL length analysis
        if len(url) > 100:
            threats.append("Unusually long URL detected")
            risk_score += 15

        # Protocol analysis
        if parsed_url.scheme != 'https':
            threats.append("Non-HTTPS URL (insecure connection)")
            risk_score += 20
            recommendations.append("Only visit HTTPS websites for secure communication")

        # Domain analysis
        domain = parsed_url.netloc.lower()

        # Suspicious TLD check
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.pw', '.top', '.click']
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            threats.append(f"Suspicious top-level domain: {domain}")
            risk_score += 25

        # IP address check
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
            threats.append("URL uses IP address instead of domain name")
            risk_score += 30

        # Subdomain analysis
        subdomains = domain.split('.')
        if len(subdomains) > 4:
            threats.append("Excessive subdomains detected")
            risk_score += 10

        # Suspicious keywords in URL
        suspicious_keywords = ['verify', 'secure', 'account', 'update', 'confirm', 'login', 'bank']
        path_query = f"{parsed_url.path}{parsed_url.query}".lower()
        found_keywords = [kw for kw in suspicious_keywords if kw in path_query]
        if found_keywords:
            threats.append(f"Suspicious keywords in URL: {', '.join(found_keywords)}")
            risk_score += len(found_keywords) * 5

        return {
            'threats_detected': threats,
            'recommendations': recommendations,
            'risk_score': risk_score,
            'url_properties': {
                'length': len(url),
                'scheme': parsed_url.scheme,
                'domain': domain,
                'path': parsed_url.path,
                'has_query': bool(parsed_url.query)
            }
        }

    def _analyze_url_expansion(self, url: str) -> Dict[str, Any]:
        """Analyze URL redirects and expansion."""
        try:
            response = self.session.head(url, allow_redirects=True, timeout=10)
            final_url = response.url
            redirect_count = len(response.history)

            expansion_details = {
                'final_url': final_url,
                'redirect_count': redirect_count,
                'redirects': [r.url for r in response.history]
            }

            threats = []
            if redirect_count > 3:
                threats.append(f"Multiple redirects detected ({redirect_count})")

            if final_url != url and urlparse(final_url).netloc != urlparse(url).netloc:
                threats.append("Cross-domain redirect detected")

            return {
                'expansion_details': expansion_details,
                'final_url': final_url,
                'threats_detected': threats
            }

        except Exception as e:
            logger.warning(f"URL expansion analysis failed: {e}")
            return {
                'expansion_details': {'error': str(e)},
                'final_url': url,
                'threats_detected': []
            }

    def _analyze_domain_security(self, url: str) -> Dict[str, Any]:
        """Analyze domain security properties."""
        threats = []
        domain_info = {}

        try:
            parsed_url = urlparse(url)
            hostname = parsed_url.hostname

            # SSL certificate analysis
            if parsed_url.scheme == 'https':
                try:
                    context = ssl.create_default_context()
                    with socket.create_connection((hostname, 443), timeout=5) as sock:
                        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                            cert = ssock.getpeercert()
                            domain_info['ssl_cert'] = {
                                'subject': dict(x[0] for x in cert['subject']),
                                'issuer': dict(x[0] for x in cert['issuer']),
                                'version': cert['version']
                            }
                except Exception as ssl_error:
                    threats.append("SSL certificate verification failed")
                    logger.warning(f"SSL analysis failed: {ssl_error}")

            # DNS resolution check
            try:
                ip_address = socket.gethostbyname(hostname)
                domain_info['ip_address'] = ip_address

                # Check for localhost/private IP ranges
                if ip_address.startswith(('127.', '10.', '192.168.', '172.')):
                    threats.append("Domain resolves to private/local IP address")

            except socket.gaierror:
                threats.append("Domain does not resolve to valid IP address")

        except Exception as e:
            logger.warning(f"Domain security analysis failed: {e}")

        return {
            'threats_detected': threats,
            'domain_info': domain_info
        }

    def _analyze_url_content(self, url: str) -> Dict[str, Any]:
        """Analyze URL content for suspicious elements."""
        threats = []
        content_info = {}

        try:
            response = self.session.get(url, timeout=10)
            content_info['status_code'] = response.status_code
            content_info['content_type'] = response.headers.get('content-type', '')

            if response.status_code != 200:
                threats.append(f"HTTP error: {response.status_code}")
                return {'threats_detected': threats, 'content_info': content_info}

            # Analyze HTML content if available
            if 'text/html' in content_info['content_type']:
                html_content = response.text.lower()

                # Check for suspicious forms
                if '<form' in html_content and any(field in html_content for field in ['password', 'login', 'email']):
                    if 'login' in html_content or 'signin' in html_content:
                        threats.append("Login form detected - verify legitimacy")

                # Check for suspicious JavaScript
                js_patterns = ['eval(', 'document.write(', 'iframe', 'popup']
                if any(pattern in html_content for pattern in js_patterns):
                    threats.append("Suspicious JavaScript patterns detected")

                # Check for phishing keywords in content
                phishing_keywords = ['verify account', 'suspended', 'urgent action', 'click here']
                found_phishing = [kw for kw in phishing_keywords if kw in html_content]
                if found_phishing:
                    threats.append(f"Phishing keywords detected: {', '.join(found_phishing)}")

        except Exception as e:
            logger.warning(f"Content analysis failed: {e}")
            content_info['error'] = str(e)

        return {
            'threats_detected': threats,
            'content_info': content_info
        }

    def _finalize_risk_assessment(self, analysis_result: Dict[str, Any]):
        """Finalize overall risk assessment."""
        total_threats = len(analysis_result.get('threats_detected', []))
        base_risk_score = analysis_result.get('risk_score', 0)

        # Adjust risk score based on number of threats
        final_risk_score = min(base_risk_score + (total_threats * 5), 100)

        # Determine risk level
        if final_risk_score >= 70:
            risk_level = 'HIGH'
        elif final_risk_score >= 40:
            risk_level = 'MEDIUM'
        elif final_risk_score >= 15:
            risk_level = 'LOW'
        else:
            risk_level = 'SAFE'

        # Calculate confidence score
        confidence_score = 75.0  # Base confidence for rule-based analysis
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
            recommendations.insert(0, "🚨 HIGH RISK DETECTED - DO NOT visit this URL")
        elif risk_level == 'MEDIUM':
            recommendations.insert(0, "⚠️ MEDIUM RISK - Exercise caution when visiting this URL")
        elif risk_level == 'LOW':
            recommendations.append("ℹ️ Low risk detected - standard precautions recommended")
        else:
            recommendations.append("✅ No significant security threats detected")

        analysis_result['recommendations'] = recommendations
