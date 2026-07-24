#!/bin/bash

echo "🚀 Setting up ThreatDecode Full-Stack Application"
echo "=================================================="

# Backend setup
echo "📁 Setting up backend..."
cd backend

echo "🐍 Installing Python dependencies..."
pip install -r requirements.txt

echo "🤖 Training ML models (optional but recommended)..."
python train_all_models.py

echo "✅ Backend setup complete!"
cd ..

# Frontend setup  
echo "📱 Setting up frontend..."
cd frontend

echo "📦 Installing Node.js dependencies..."
npm install

echo "✅ Frontend setup complete!"
cd ..

echo ""
echo "🎉 ThreatDecode setup complete!"
echo "================================="
echo ""
echo "🚀 To start the application:"
echo ""
echo "Backend (Terminal 1):"
echo "  cd backend"
echo "  python app.py"
echo ""
echo "Frontend (Terminal 2):"  
echo "  cd frontend"
echo "  npm start"
echo ""
echo "🌐 Then open: http://localhost:3000"
echo ""
echo "📊 API Endpoints:"
echo "  - Backend API: http://localhost:5000"
echo "  - Health Check: http://localhost:5000/health"
echo "  - ML Status: http://localhost:5000/ml/status"
