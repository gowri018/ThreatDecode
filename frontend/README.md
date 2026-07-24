# ThreatDecode Frontend

Modern React frontend application with dark theme support and complete API integration.

## Features

- **Modern UI**: Dark/Light theme with professional design
- **Real-time Analysis**: Live threat detection with progress indicators
- **Complete Integration**: Connected to all backend API endpoints
- **Responsive Design**: Mobile-friendly interface
- **Interactive Dashboard**: Comprehensive statistics and monitoring
- **PDF Downloads**: Generate and download security reports

## Quick Start

1. **Install Dependencies**
   ```bash
   npm install
   ```

2. **Start Development Server**
   ```bash
   npm start
   ```
   Opens http://localhost:3000

3. **Build for Production**
   ```bash
   npm run build
   ```

## Project Structure

```
src/
├── components/          # Reusable components
├── pages/              # Page components
├── contexts/           # React contexts
├── services/           # API integration
├── hooks/              # Custom hooks
├── utils/              # Utility functions
└── index.css          # Global styles
```

## Pages

- **Login/Register**: User authentication
- **Dashboard**: Overview and statistics
- **QR Scanner**: QR code analysis
- **URL Analyzer**: URL security analysis  
- **Text Analyzer**: Text phishing detection
- **History**: Scan history management
- **Report View**: Detailed analysis reports
- **Profile**: User profile management

## API Integration

All pages are connected to backend API endpoints:
- Authentication with JWT tokens
- Real-time analysis results
- Historical data management
- PDF report generation

## Dark Theme

Professional dark theme support throughout the application:
- System preference detection
- Manual theme switching
- Persistent theme storage
- Consistent styling across all components
