import os
from datetime import timedelta

class Config:
    """Base configuration class."""

    # Flask settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-secret-key-change-in-production'

    # JWT settings
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY') or 'jwt-secret-key-change-in-production'
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=24)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=30)

    # Database settings
    DATABASE_URL = os.environ.get('DATABASE_URL') or 'threatdecode.db'

    # CORS settings
    CORS_ORIGINS = os.environ.get('CORS_ORIGINS') or 'http://localhost:3000'

    # File upload settings
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max file size
    UPLOAD_FOLDER = 'uploads'

    # Analysis settings
    SCREENSHOT_FOLDER = 'screenshots'
    REFERENCE_IMAGES_FOLDER = 'reference_images'
    REPORTS_FOLDER = 'reports'

    # ML Model settings
    ML_MODELS_FOLDER = 'ml_models'
    ENABLE_ML_CLASSIFICATION = True

    # Browser automation settings
    BROWSER_TIMEOUT = 30
    ENABLE_BROWSER_AUTOMATION = True

    # Visual similarity settings
    ENABLE_VISUAL_SIMILARITY = True

class DevelopmentConfig(Config):
    """Development configuration."""
    DEBUG = True
    ENV = 'development'

class ProductionConfig(Config):
    """Production configuration."""
    DEBUG = False
    ENV = 'production'
    SECRET_KEY = os.environ.get('SECRET_KEY')
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY')

    #if not SECRET_KEY or not JWT_SECRET_KEY:
        #raise ValueError("SECRET_KEY and JWT_SECRET_KEY must be set in production")

class TestingConfig(Config):
    """Testing configuration."""
    TESTING = True
    DATABASE_URL = ':memory:'  # In-memory SQLite for testing

def get_config(config_name=None):
    """Get configuration based on environment."""
    config_map = {
        'development': DevelopmentConfig,
        'production': ProductionConfig,
        'testing': TestingConfig
    }

    config_name = config_name or os.environ.get('FLASK_ENV', 'development')
    return config_map.get(config_name, DevelopmentConfig)
