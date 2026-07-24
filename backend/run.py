#!/usr/bin/env python3
"""
Development server runner for ThreatDecode backend.
"""

from app import create_app

if __name__ == '__main__':
    app = create_app()
    print("🚀 Starting ThreatDecode development server...")
    print("📱 Frontend: http://localhost:3000")
    print("🔗 Backend API: http://localhost:5000") 
    print("📊 Health Check: http://localhost:5000/health")
    print("🤖 ML Status: http://localhost:5000/ml/status")

    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True,
        threaded=True
    )
