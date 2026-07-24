import os
import logging
from datetime import datetime, timezone
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_jwt_extended import JWTManager
import sys
from dotenv import load_dotenv

# Add project root to Python path
project_root = os.path.dirname(os.path.abspath(__file__))
sys.path.append(project_root)

env_path = os.path.join(project_root, '.env')
load_dotenv(dotenv_path=env_path)

# Ensure runtime directories exist before logging and app initialization
os.makedirs(os.path.join(project_root, 'logs'), exist_ok=True)

# Import configurations and database
from config import get_config
from database import init_database
from ml_model_manager import initialize_ml_models, get_ml_manager

# Import blueprints
from blueprints.auth_bp import auth_bp
from blueprints.analysis_bp import analysis_bp
from blueprints.report_bp import report_bp
from blueprints.history_bp import history_bp

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler('logs/threatdecode.log', mode='a')
    ]
)

logger = logging.getLogger(__name__)

def create_app(config_name=None):
    """Create and configure the Flask application with ML integration."""

    # Create Flask app
    app = Flask(__name__)

    # Load configuration
    config = get_config(config_name)
    app.config.from_object(config)

    # Setup CORS
    CORS(app, origins=app.config.get('CORS_ORIGINS', '*').split(','))

    # Setup JWT
    jwt = JWTManager(app)

    # Create necessary directories
    os.makedirs('logs', exist_ok=True)
    os.makedirs('uploads', exist_ok=True)
    os.makedirs('screenshots', exist_ok=True)
    os.makedirs('reference_images', exist_ok=True)
    os.makedirs('ml_models/url_classifier', exist_ok=True)
    os.makedirs('ml_models/text_classifier', exist_ok=True)
    os.makedirs('ml_models/training_data', exist_ok=True)

    # Initialize database
    try:
        init_database(app.config['DATABASE_URL'])
        logger.info("✅ Database initialized successfully")
    except Exception as e:
        logger.error(f"❌ Database initialization failed: {e}")
        raise

    # Initialize ML models
    try:
        logger.info("🤖 Initializing ML models...")
        ml_manager = initialize_ml_models()
        ml_status = ml_manager.get_model_status()

        logger.info(f"ML Models Status:")
        logger.info(f"  Models loaded: {ml_status['models_loaded']}")
        logger.info(f"  Models trained: {ml_status['models_trained']}")

        for model_name, status in ml_status['models'].items():
            if status['trained']:
                logger.info(f"  ✅ {model_name.upper()} ML classifier: READY")
            else:
                logger.warning(f"  ⚠️  {model_name.upper()} ML classifier: NOT TRAINED")

        # Store ML manager in app context
        app.ml_manager = ml_manager

    except Exception as e:
        logger.warning(f"⚠️  ML models initialization failed: {e}")
        logger.warning("Continuing without ML models - rule-based analysis will be used")
        app.ml_manager = None

    # Register blueprints
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(analysis_bp, url_prefix='/analyze')
    app.register_blueprint(report_bp, url_prefix='/report')
    app.register_blueprint(history_bp, url_prefix='/history')

    # JWT error handlers
    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return jsonify({
            'success': False,
            'message': 'Token has expired',
            'error': 'token_expired'
        }), 401

    @jwt.invalid_token_loader
    def invalid_token_callback(error):
        return jsonify({
            'success': False,
            'message': 'Invalid token',
            'error': 'invalid_token'
        }), 401

    @jwt.unauthorized_loader
    def missing_token_callback(error):
        return jsonify({
            'success': False,
            'message': 'Authorization token required',
            'error': 'missing_token'
        }), 401

    # Enhanced health check endpoint with ML status
    @app.route('/health', methods=['GET'])
    def health_check():
        """Enhanced health check including ML models status."""
        try:
            health_status = {
                'status': 'healthy',
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'version': '2.0.0-ml',
                'database': 'connected',
                'ml_models': {},
                'features': {
                    'visual_similarity': True,
                    'browser_automation': True,
                    'ml_classification': bool(app.ml_manager)
                }
            }

            # Check ML models status
            if app.ml_manager:
                ml_status = app.ml_manager.get_model_status()
                health_status['ml_models'] = ml_status['models']

                # Run quick ML health check
                ml_health = app.ml_manager.health_check()
                health_status['ml_health'] = ml_health['overall_status']

                if ml_health['total_issues'] > 0:
                    health_status['status'] = 'degraded'
                    health_status['ml_issues'] = ml_health['total_issues']
            else:
                health_status['ml_models'] = {'status': 'not_available'}
                health_status['status'] = 'degraded'

            return jsonify(health_status), 200

        except Exception as e:
            logger.error(f"Health check failed: {e}")
            return jsonify({
                'status': 'unhealthy',
                'error': str(e),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }), 500

    # ML models information endpoint
    @app.route('/ml/status', methods=['GET'])
    def ml_status():
        """Get detailed ML models status and information."""
        try:
            if not app.ml_manager:
                return jsonify({
                    'success': False,
                    'message': 'ML models not available',
                    'models_available': False
                }), 503

            # Get comprehensive ML status
            model_status = app.ml_manager.get_model_status()
            model_info = app.ml_manager.export_model_info()
            health_check = app.ml_manager.health_check()

            response = {
                'success': True,
                'models_available': True,
                'status': model_status,
                'detailed_info': model_info,
                'health_check': health_check,
                'capabilities': {
                    'url_classification': model_status['models'].get('url', {}).get('trained', False),
                    'text_classification': model_status['models'].get('text', {}).get('trained', False),
                    'feature_importance_analysis': True,
                    'confidence_scoring': True,
                    'real_time_prediction': True
                }
            }

            return jsonify(response), 200

        except Exception as e:
            logger.error(f"ML status check failed: {e}")
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500

    # Enhanced root endpoint with ML capabilities
    @app.route('/', methods=['GET'])
    def root():
        """Enhanced API root with ML capabilities information."""
        ml_info = {}
        if app.ml_manager:
            ml_status = app.ml_manager.get_model_status()
            ml_info = {
                'ml_models_available': True,
                'trained_models': ml_status['models_trained'],
                'total_models': ml_status['models_loaded'],
                'url_classifier': ml_status['models'].get('url', {}).get('trained', False),
                'text_classifier': ml_status['models'].get('text', {}).get('trained', False)
            }
        else:
            ml_info = {
                'ml_models_available': False,
                'fallback_mode': 'rule_based_analysis'
            }

        return jsonify({
            'message': 'ThreatDecode Security Analysis API with ML Classification',
            'version': '2.0.0-ml',
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'features': {
                'qr_code_analysis': True,
                'url_analysis': True,
                'text_analysis': True,
                'visual_similarity_detection': True,
                'browser_automation_testing': True,
                'ml_classification': ml_info['ml_models_available'],
                'advanced_phishing_detection': True
            },
            'ml_capabilities': ml_info,
            'endpoints': {
                'authentication': '/auth/*',
                'analysis': '/analyze/*',
                'reports': '/report/*',
                'history': '/history/*',
                'ml_status': '/ml/status',
                'health': '/health'
            }
        }), 200

    # Global error handlers
    @app.errorhandler(404)
    def not_found_error(error):
        return jsonify({
            'success': False,
            'message': 'Endpoint not found',
            'error': 'not_found'
        }), 404

    @app.errorhandler(500)
    def internal_error(error):
        logger.error(f"Internal server error: {error}")
        return jsonify({
            'success': False,
            'message': 'Internal server error',
            'error': 'internal_error'
        }), 500

    # Request logging middleware
    @app.before_request
    def log_request_info():
        if request.endpoint not in ['health_check', 'root']:
            logger.info(f"📥 {request.method} {request.path} from {request.remote_addr}")

    @app.after_request
    def log_response_info(response):
        if request.endpoint not in ['health_check', 'root']:
            logger.info(f"📤 {request.method} {request.path} -> {response.status_code}")
        return response

    logger.info(f"🚀 ThreatDecode API initialized successfully")

    return app

# Create application instance
app = create_app()

if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True
    )
