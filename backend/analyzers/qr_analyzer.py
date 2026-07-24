import cv2
import numpy as np
from pyzbar import pyzbar
import base64
import io
from PIL import Image
import re
import logging
from typing import Dict, Any, Optional
import requests
from urllib.parse import urlparse
import time

from .url_analyzer import URLAnalyzer

logger = logging.getLogger(__name__)

class QRAnalyzer:
    """QR Code analyzer with security threat detection."""

    def __init__(self):
        self.url_analyzer = URLAnalyzer()

    def analyze_qr_image(self, image_data: str) -> Dict[str, Any]:
        """Analyze QR code image for security threats."""
        start_time = time.time()

        try:
            # Decode base64 image
            image = self._decode_base64_image(image_data)
            if image is None:
                return {
                    'success': False,
                    'message': 'Invalid image format or unable to decode image'
                }

            # Extract QR codes from image
            qr_codes = self._extract_qr_codes(image)

            if not qr_codes:
                return {
                    'success': False,
                    'message': 'No QR codes found in the image'
                }

            # Process the first QR code found
            qr_content = qr_codes[0]

            # Analyze QR content
            analysis_result = self._analyze_qr_content(qr_content)

            # If QR contains URL, perform enhanced URL analysis
            if self._is_url(qr_content):
                try:
                    url_analysis = self.url_analyzer.analyze_url(qr_content, enable_advanced_analysis=True)
                    if url_analysis['success']:
                        # Merge URL analysis results
                        analysis_result.update({
                            'url_analysis': url_analysis,
                            'extracted_url': qr_content,
                            'threats_detected': analysis_result.get('threats_detected', []) + url_analysis.get('threats_detected', []),
                            'recommendations': analysis_result.get('recommendations', []) + url_analysis.get('recommendations', []),
                            'risk_score': max(analysis_result.get('risk_score', 0), url_analysis.get('risk_score', 0)),
                            'risk_level': url_analysis.get('risk_level', analysis_result.get('risk_level', 'SAFE'))
                        })

                        # Include ML analysis if available
                        if url_analysis.get('ml_analysis'):
                            analysis_result['ml_analysis'] = url_analysis['ml_analysis']

                        # Include visual analysis if available
                        if url_analysis.get('visual_analysis'):
                            analysis_result['visual_analysis'] = url_analysis['visual_analysis']

                        # Include browser analysis if available
                        if url_analysis.get('browser_analysis'):
                            analysis_result['browser_analysis'] = url_analysis['browser_analysis']

                except Exception as e:
                    logger.warning(f"URL analysis failed for QR content: {e}")

            # Calculate processing time
            processing_time = time.time() - start_time
            analysis_result['processing_time'] = processing_time

            # Add QR-specific metadata
            analysis_result.update({
                'success': True,
                'qr_content': qr_content,
                'qr_codes_found': len(qr_codes),
                'analysis_type': 'qr_code'
            })

            return analysis_result

        except Exception as e:
            logger.error(f"QR analysis failed: {e}")
            return {
                'success': False,
                'message': f'QR code analysis failed: {str(e)}',
                'processing_time': time.time() - start_time
            }

    def _decode_base64_image(self, image_data: str) -> Optional[np.ndarray]:
        """Decode base64 image data to OpenCV format."""
        try:
            # Handle data URL format
            if image_data.startswith('data:image/'):
                image_data = image_data.split(',', 1)[1]

            # Decode base64
            image_bytes = base64.b64decode(image_data)

            # Convert to PIL Image
            pil_image = Image.open(io.BytesIO(image_bytes))

            # Convert to OpenCV format
            opencv_image = cv2.cvtColor(np.array(pil_image), cv2.COLOR_RGB2BGR)

            return opencv_image

        except Exception as e:
            logger.error(f"Image decoding failed: {e}")
            return None

    def _extract_qr_codes(self, image: np.ndarray) -> list:
        """Extract QR codes from image using pyzbar."""
        try:
            # Convert to grayscale for better detection
            gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

            # Decode QR codes
            qr_codes = pyzbar.decode(gray)

            # Extract text data
            extracted_codes = []
            for qr_code in qr_codes:
                qr_data = qr_code.data.decode('utf-8')
                extracted_codes.append(qr_data)

            return extracted_codes

        except Exception as e:
            logger.error(f"QR code extraction failed: {e}")
            return []

    def _analyze_qr_content(self, content: str) -> Dict[str, Any]:
        """Analyze QR code content for security threats."""
        threats = []
        recommendations = []
        risk_score = 0

        # Basic content analysis
        if self._is_url(content):
            # URL-based threats
            if self._contains_suspicious_patterns(content):
                threats.append("QR code contains suspicious URL patterns")
                risk_score += 30

            if self._is_shortened_url(content):
                threats.append("QR code uses URL shortener (potential redirect)")
                risk_score += 20
                recommendations.append("Verify the final destination before visiting shortened URLs")

            if not content.startswith('https://'):
                threats.append("QR code URL is not using HTTPS")
                risk_score += 15
                recommendations.append("Only visit HTTPS websites for secure communication")

        elif self._is_phone_number(content):
            # Phone number analysis
            if self._is_premium_number(content):
                threats.append("QR code contains premium rate phone number")
                risk_score += 40
                recommendations.append("Be cautious of premium rate numbers that may incur charges")

        elif self._contains_personal_info_request(content):
            threats.append("QR code content requests personal information")
            risk_score += 25
            recommendations.append("Never provide personal information through QR codes")

        # Check for suspicious keywords
        suspicious_keywords = self._check_suspicious_keywords(content)
        if suspicious_keywords:
            threats.append(f"Contains suspicious keywords: {', '.join(suspicious_keywords)}")
            risk_score += len(suspicious_keywords) * 10

        # Determine risk level
        if risk_score >= 60:
            risk_level = 'HIGH'
        elif risk_score >= 30:
            risk_level = 'MEDIUM'
        elif risk_score > 0:
            risk_level = 'LOW'
        else:
            risk_level = 'SAFE'

        # Add general recommendations
        if risk_level != 'SAFE':
            recommendations.append("Verify QR code source before scanning")
            recommendations.append("Use a QR code scanner with preview functionality")

        return {
            'threats_detected': threats,
            'recommendations': recommendations,
            'risk_score': min(risk_score, 100),
            'risk_level': risk_level,
            'confidence_score': 85.0  # Base confidence for rule-based analysis
        }

    def _is_url(self, text: str) -> bool:
        """Check if text is a URL."""
        url_pattern = re.compile(
            r'^https?://'  # http:// or https://
            r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'  # domain...
            r'localhost|'  # localhost...
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or ip
            r'(?::\d+)?'  # optional port
            r'(?:/?|[/?]\S+)$', re.IGNORECASE)
        return url_pattern.match(text) is not None

    def _is_phone_number(self, text: str) -> bool:
        """Check if text is a phone number."""
        phone_pattern = re.compile(r'^(?:\+\d{1,3}\s?)?(?:\(?\d{3}\)?[\s.-]?)?\d{3}[\s.-]?\d{4}$')
        return phone_pattern.match(text.strip()) is not None

    def _is_shortened_url(self, url: str) -> bool:
        """Check if URL uses a URL shortener."""
        shortener_domains = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'short.link',
            'ow.ly', 'buff.ly', 'is.gd', 'tiny.cc', 'bl.ink'
        ]

        parsed_url = urlparse(url.lower())
        return any(domain in parsed_url.netloc for domain in shortener_domains)

    def _is_premium_number(self, phone: str) -> bool:
        """Check if phone number is premium rate."""
        # Common premium rate prefixes
        premium_prefixes = ['900', '976', '540']
        cleaned_phone = re.sub(r'[^\d]', '', phone)

        return any(cleaned_phone.startswith(prefix) for prefix in premium_prefixes)

    def _contains_suspicious_patterns(self, text: str) -> bool:
        """Check for suspicious URL patterns."""
        suspicious_patterns = [
            r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',  # IP addresses
            r'[a-zA-Z0-9]+\.(tk|ml|ga|cf)(?:/|$)',  # Suspicious TLDs
            r'[a-zA-Z0-9-]+\.(duckdns\.org|ngrok\.io)',  # Dynamic DNS
            r'localhost:|127\.0\.0\.1',  # Local addresses
        ]

        return any(re.search(pattern, text, re.IGNORECASE) for pattern in suspicious_patterns)

    def _contains_personal_info_request(self, text: str) -> bool:
        """Check if content requests personal information."""
        personal_keywords = [
            'password', 'ssn', 'social security', 'credit card',
            'bank account', 'pin', 'login', 'signin'
        ]

        return any(keyword in text.lower() for keyword in personal_keywords)

    def _check_suspicious_keywords(self, text: str) -> list:
        """Check for suspicious keywords in content."""
        suspicious_keywords = [
            'urgent', 'verify', 'suspended', 'expired', 'winner',
            'congratulations', 'claim', 'prize', 'lottery', 'bitcoin'
        ]

        found_keywords = []
        text_lower = text.lower()

        for keyword in suspicious_keywords:
            if keyword in text_lower:
                found_keywords.append(keyword)

        return found_keywords
