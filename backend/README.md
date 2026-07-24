# ThreatDecode Backend

Advanced Security Analysis Platform with Machine Learning Integration

## Features

- **QR Code Analysis**: Scan and analyze QR codes for security threats
- **URL Analysis**: Comprehensive URL security analysis with ML classification
- **Text Analysis**: Phishing detection in text messages and emails
- **Machine Learning**: Advanced ML classifiers for enhanced threat detection
- **Visual Similarity**: Brand impersonation detection
- **Browser Automation**: Credential harvesting detection
- **PDF Reports**: Professional security analysis reports
- **RESTful API**: Complete REST API with JWT authentication

## Quick Start

1. **Install Dependencies**
   ```bash
   pip install -r requirements.txt
   ```

2. **Train ML Models** (Optional but recommended)
   ```bash
   python train_all_models.py
   ```

3. **Start the Server**
   ```bash
   python app.py
   ```
   or
   ```bash
   python run.py
   ```

4. **API Endpoints**
   - Backend API: `http://localhost:5000`
   - Health Check: `http://localhost:5000/health`
   - ML Status: `http://localhost:5000/ml/status`

## API Documentation

### Authentication Endpoints
- `POST /auth/register` - User registration
- `POST /auth/login` - User login
- `POST /auth/refresh` - Refresh token
- `GET /auth/me` - Get current user

### Analysis Endpoints
- `POST /analyze/qr` - Analyze QR code image
- `POST /analyze/url` - Analyze URL for threats
- `POST /analyze/text` - Analyze text for phishing
- `GET /analyze/status` - Get analysis service status

### History Endpoints
- `GET /history/` - Get user's scan history
- `DELETE /history/<scan_id>` - Delete specific scan
- `GET /history/stats` - Get user statistics
- `GET /history/search` - Search scan history

### Report Endpoints
- `GET /report/<scan_id>` - Get detailed report
- `GET /report/<scan_id>/export` - Export report (PDF/JSON)
- `GET /report/<scan_id>/summary` - Get report summary

## Configuration

Create a `.env` file based on `.env.template`:

```bash
cp .env.template .env
```

Edit the configuration values as needed.

## Machine Learning Models

### Training Models
```bash
# Train all models
python train_all_models.py

# Train specific models
python train_url_ml.py
python train_text_ml.py
```

### Model Files
- URL Classifier: `ml_models/url_classifier/`
- Text Classifier: `ml_models/text_classifier/`

## Development

### Project Structure
```
backend/
├── app.py                 # Main Flask application
├── run.py                 # Development server
├── config.py              # Configuration settings
├── database.py            # Database management
├── auth.py                # Authentication
├── ml_model_manager.py    # ML model management
├── analyzers/             # Analysis engines
├── blueprints/            # API blueprints
├── ml_models/             # ML models and training
├── logs/                  # Log files
├── reports/               # Generated reports
└── screenshots/           # Analysis screenshots
```

### Adding New Analyzers
1. Create analyzer in `analyzers/` directory
2. Implement analysis logic
3. Add to blueprint endpoints
4. Update database schema if needed

## Production Deployment

1. Set environment variables:
   ```bash
   export FLASK_ENV=production
   export SECRET_KEY=your-secure-secret-key
   export JWT_SECRET_KEY=your-jwt-secret-key
   ```

2. Use production WSGI server:
   ```bash
   gunicorn --bind 0.0.0.0:5000 app:app
   ```

## License

ThreatDecode Backend - Advanced Security Analysis Platform
