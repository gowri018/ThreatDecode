# 🛡️ ThreatDecode - Advanced Security Analysis Platform

A comprehensive full-stack cybersecurity application for analyzing QR codes, URLs, and text content using advanced machine learning and threat intelligence.

## 🚀 Features

### 🔍 **Multi-Modal Analysis**
- **QR Code Scanner**: Analyze QR codes for malicious content and phishing links
- **URL Analyzer**: Comprehensive URL security analysis with ML classification  
- **Text Analyzer**: Phishing detection in text messages, emails, and content

### 🤖 **Advanced ML Detection**
- **Machine Learning Classifiers**: URL and text phishing detection with explainable AI
- **Visual Similarity Analysis**: Brand impersonation detection through screenshot comparison
- **Browser Automation**: Credential harvesting detection with form testing
- **Real-time Classification**: Live threat scoring with confidence metrics

### 📊 **Professional Reporting**
- **PDF Report Generation**: Comprehensive security analysis reports
- **Executive Summaries**: Quick threat assessment overviews
- **Historical Analytics**: Track threats and detection patterns over time
- **Export Options**: PDF, JSON, and CSV export capabilities

### 🎨 **Modern User Interface**
- **Dark/Light Theme**: Professional dark mode throughout the application
- **Responsive Design**: Mobile-friendly interface with Tailwind CSS
- **Real-time Updates**: Live analysis results with progress indicators
- **Interactive Dashboard**: Comprehensive statistics and activity monitoring

## 🏗️ Architecture

**Frontend**: React + Tailwind CSS + Dark Theme + Complete API Integration  
**Backend**: Flask + SQLite + ML (scikit-learn) + PDF (reportlab) + Advanced Analysis  
**Database**: Enhanced schema with full scan storage and user management  
**Security**: JWT authentication, ML-powered threat detection, comprehensive analysis  

## ⚡ Quick Start

### Prerequisites
- Python 3.8+
- Node.js 16+
- npm or yarn

### Backend Setup

1. **Navigate to backend directory**
   ```bash
   cd backend
   ```

2. **Install Python dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Train ML models** (Optional but recommended)
   ```bash
   python train_all_models.py
   ```

4. **Start backend server**
   ```bash
   python app.py
   ```
   Backend runs on: http://localhost:5000

### Frontend Setup

1. **Navigate to frontend directory**
   ```bash
   cd frontend
   ```

2. **Install Node.js dependencies**
   ```bash
   npm install
   ```

3. **Start frontend development server**
   ```bash
   npm start
   ```
   Frontend runs on: http://localhost:3000

## 🔧 Configuration

### Backend Configuration
Create `.env` file in backend directory:
```bash
cp backend/.env.template backend/.env
```

### Environment Variables
- `SECRET_KEY`: Flask secret key
- `JWT_SECRET_KEY`: JWT signing key  
- `DATABASE_URL`: Database file path
- `CORS_ORIGINS`: Allowed frontend origins

## 📈 Usage

1. **Access the Application**
   - Open http://localhost:3000 in your browser
   - Register a new account or login

2. **Analyze Threats**
   - **QR Scanner**: Upload QR code images for analysis
   - **URL Analyzer**: Enter URLs for comprehensive security checking
   - **Text Analyzer**: Paste text content for phishing detection

3. **View Results**
   - Real-time threat analysis with risk scoring
   - Detailed explanations and recommendations
   - ML-powered insights with confidence metrics

4. **Generate Reports**
   - Professional PDF reports for each analysis
   - Historical scan management and search
   - Export capabilities for compliance and documentation

## 🤖 Machine Learning

### Supported Models
- **URL Phishing Classifier**: Detects malicious URLs using 25+ features
- **Text Phishing Classifier**: Identifies phishing text using NLP techniques
- **Visual Similarity Engine**: Brand impersonation detection (placeholder)
- **Browser Automation**: Credential harvesting detection (placeholder)

### Training Custom Models
```bash
cd backend

# Train all models
python train_all_models.py

# Train specific models
python train_url_ml.py
python train_text_ml.py
```

## 📊 API Documentation

### Authentication
- `POST /auth/register` - User registration
- `POST /auth/login` - User authentication  
- `GET /auth/me` - Get current user info

### Analysis  
- `POST /analyze/qr` - QR code analysis
- `POST /analyze/url` - URL security analysis
- `POST /analyze/text` - Text phishing detection

### Reports & History
- `GET /history/` - Get scan history
- `GET /report/<scan_id>` - Get detailed report
- `GET /report/<scan_id>/export?format=pdf` - Download PDF report

## 🔒 Security Features

- **JWT Authentication**: Secure user authentication and session management
- **Input Validation**: Comprehensive input sanitization and validation
- **Rate Limiting**: API rate limiting to prevent abuse
- **Secure Headers**: Security headers and CORS configuration
- **Data Encryption**: Secure password hashing with bcrypt

## 🚀 Production Deployment

### Backend Deployment
```bash
cd backend
pip install gunicorn
gunicorn --bind 0.0.0.0:5000 app:app
```

### Frontend Deployment  
```bash
cd frontend
npm run build
# Serve build/ directory with nginx or Apache
```

### Environment Setup
```bash
export FLASK_ENV=production
export SECRET_KEY=your-production-secret-key
export JWT_SECRET_KEY=your-production-jwt-key
```

## 📁 Project Structure

```
ThreatDecode/
├── backend/                 # Flask backend application
│   ├── app.py              # Main application entry point
│   ├── analyzers/          # Security analysis engines
│   ├── blueprints/         # API route blueprints
│   ├── ml_models/          # Machine learning models
│   └── requirements.txt    # Python dependencies
├── frontend/               # React frontend application  
│   ├── src/
│   │   ├── components/     # Reusable React components
│   │   ├── pages/          # Page components
│   │   ├── contexts/       # React context providers
│   │   └── services/       # API integration services
│   └── package.json        # Node.js dependencies
└── README.md              # This file
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📝 License

ThreatDecode - Advanced Security Analysis Platform

## 🔗 Links

- **Backend API**: http://localhost:5000
- **Frontend App**: http://localhost:3000  
- **API Health**: http://localhost:5000/health
- **ML Status**: http://localhost:5000/ml/status

---

**ThreatDecode** - Protecting against phishing and security threats with advanced machine learning and comprehensive analysis capabilities.
