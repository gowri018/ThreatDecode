from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
import logging
import base64
import tempfile
import os
from datetime import datetime
import uuid

from analyzers.qr_analyzer import QRAnalyzer
from analyzers.url_analyzer import URLAnalyzer  
from analyzers.text_analyzer import TextAnalyzer
from database import get_db_manager

logger = logging.getLogger(__name__)

analysis_bp = Blueprint('analysis', __name__)

def generate_scan_id() -> str:
    """Generate unique scan ID."""
    return str(uuid.uuid4())[:12]

@analysis_bp.route('/qr', methods=['POST'])
@jwt_required()
def analyze_qr_code():
    """Analyze QR code from uploaded image with database storage."""
    try:
        current_user_id = get_jwt_identity()

        # Check if image data is provided
        data = request.get_json()
        if not data or 'image_data' not in data:
            return jsonify({
                'success': False,
                'message': 'Image data is required'
            }), 400

        image_data = data['image_data']

        # Validate base64 image data
        if not image_data.startswith('data:image/'):
            return jsonify({
                'success': False,
                'message': 'Invalid image data format. Expected base64 data URL.'
            }), 400

        # Generate scan ID
        scan_id = generate_scan_id()

        # Initialize QR analyzer
        qr_analyzer = QRAnalyzer()

        # Analyze QR code
        result = qr_analyzer.analyze_qr_image(image_data)

        if not result['success']:
            return jsonify(result), 400

        # Add metadata for database storage
        result['scan_id'] = scan_id
        result['analysis_type'] = 'qr_code'
        result['timestamp'] = datetime.now().isoformat()

        # Store result in database
        try:
            db_manager = get_db_manager()
            stored_scan_id = db_manager.save_analysis_result(current_user_id, result)
            result['scan_id'] = stored_scan_id

            logger.info(f"QR analysis result saved to database: {stored_scan_id}")
        except Exception as db_error:
            logger.error(f"Failed to save QR analysis to database: {db_error}")
            result['database_warning'] = 'Analysis completed but not saved to history'

        return jsonify(result), 200

    except Exception as e:
        logger.error(f"QR code analysis failed: {e}")
        return jsonify({
            'success': False,
            'message': f'QR code analysis failed: {str(e)}'
        }), 500

@analysis_bp.route('/url', methods=['POST'])
@jwt_required()
def analyze_url():
    """Analyze URL with ML classification, visual similarity, and browser automation with database storage."""
    try:
        current_user_id = get_jwt_identity()

        # Get URL from request
        data = request.get_json()
        if not data or 'url' not in data:
            return jsonify({
                'success': False,
                'message': 'URL is required'
            }), 400

        url = data['url'].strip()

        if not url:
            return jsonify({
                'success': False,
                'message': 'URL cannot be empty'
            }), 400

        # Generate scan ID
        scan_id = generate_scan_id()

        # Get advanced analysis options
        enable_advanced = data.get('enable_advanced_analysis', True)

        # Initialize URL analyzer
        url_analyzer = URLAnalyzer()

        # Analyze URL
        result = url_analyzer.analyze_url(url, enable_advanced_analysis=enable_advanced)

        if not result['success']:
            return jsonify(result), 400

        # Add metadata for database storage
        result['scan_id'] = scan_id
        result['analysis_type'] = 'url'
        result['timestamp'] = datetime.now().isoformat()
        result['original_url'] = url

        # Store result in database
        try:
            db_manager = get_db_manager()
            stored_scan_id = db_manager.save_analysis_result(current_user_id, result)
            result['scan_id'] = stored_scan_id

            logger.info(f"URL analysis result saved to database: {stored_scan_id}")
        except Exception as db_error:
            logger.error(f"Failed to save URL analysis to database: {db_error}")
            result['database_warning'] = 'Analysis completed but not saved to history'

        return jsonify(result), 200

    except Exception as e:
        logger.error(f"URL analysis failed: {e}")
        return jsonify({
            'success': False,
            'message': f'URL analysis failed: {str(e)}'
        }), 500

@analysis_bp.route('/text', methods=['POST'])
@jwt_required()  
def analyze_text():
    """Analyze text with ML classification for phishing intent detection with database storage."""
    try:
        current_user_id = get_jwt_identity()

        # Get text from request
        data = request.get_json()
        if not data or 'text' not in data:
            return jsonify({
                'success': False,
                'message': 'Text content is required'
            }), 400

        text = data['text'].strip()

        if not text:
            return jsonify({
                'success': False,
                'message': 'Text content cannot be empty'
            }), 400

        # Check text length limits
        if len(text) > 10000:  # 10K character limit
            return jsonify({
                'success': False,
                'message': 'Text content too long. Maximum 10,000 characters allowed.'
            }), 400

        # Generate scan ID
        scan_id = generate_scan_id()

        # Initialize text analyzer
        text_analyzer = TextAnalyzer()

        # Analyze text
        result = text_analyzer.analyze_text(text)

        if not result['success']:
            return jsonify(result), 400

        # Add metadata for database storage
        result['scan_id'] = scan_id
        result['analysis_type'] = 'text'
        result['timestamp'] = datetime.now().isoformat()
        result['content'] = text

        # Store result in database
        try:
            db_manager = get_db_manager()
            stored_scan_id = db_manager.save_analysis_result(current_user_id, result)
            result['scan_id'] = stored_scan_id

            logger.info(f"Text analysis result saved to database: {stored_scan_id}")
        except Exception as db_error:
            logger.error(f"Failed to save text analysis to database: {db_error}")
            result['database_warning'] = 'Analysis completed but not saved to history'

        return jsonify(result), 200

    except Exception as e:
        logger.error(f"Text analysis failed: {e}")
        return jsonify({
            'success': False,
            'message': f'Text analysis failed: {str(e)}'
        }), 500

@analysis_bp.route('/status', methods=['GET'])
@jwt_required()
def get_analysis_status():
    """Get analysis service status and capabilities."""
    try:
        # Check analyzer availability
        status = {
            'service_status': 'online',
            'timestamp': datetime.now().isoformat(),
            'analyzers': {
                'qr_code': {'available': True, 'description': 'QR code analysis with URL extraction'},
                'url': {'available': True, 'description': 'URL analysis with ML classification, visual similarity, and browser automation'},
                'text': {'available': True, 'description': 'Text analysis with ML phishing intent detection'}
            },
            'advanced_features': {
                'ml_classification': True,
                'visual_similarity_analysis': True,
                'browser_automation': True,
                'pdf_report_generation': True
            },
            'limits': {
                'text_max_length': 10000,
                'batch_max_size': 10,
                'supported_image_formats': ['PNG', 'JPEG', 'GIF', 'BMP'],
                'max_image_size_mb': 10
            }
        }

        return jsonify({
            'success': True,
            'status': status
        }), 200

    except Exception as e:
        logger.error(f"Error getting analysis status: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to get analysis status: {str(e)}'
        }), 500
