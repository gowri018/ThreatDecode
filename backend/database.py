import sqlite3
import logging
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
import os

logger = logging.getLogger(__name__)

def init_database(database_url: str = 'threatdecode.db'):
    """Initialize the ThreatDecode database with enhanced schema."""
    try:
        conn = sqlite3.connect(database_url)
        cursor = conn.cursor()

        # Enable foreign key support
        cursor.execute('PRAGMA foreign_keys = ON')

        # Create users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                full_name TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                is_active BOOLEAN DEFAULT 1,
                last_login DATETIME,
                scan_count INTEGER DEFAULT 0
            )
        ''')

        # Create enhanced analysis_results table for all scan types
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS analysis_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                analysis_type TEXT NOT NULL,  -- 'qr_code', 'url', 'text'

                -- Original content
                original_content TEXT NOT NULL,  -- QR data, URL, or text content
                final_url TEXT,  -- For QR codes that contain URLs

                -- Analysis results
                risk_level TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence_score REAL NOT NULL,
                threats_detected TEXT,  -- JSON array
                recommendations TEXT,  -- JSON array

                -- Processing info
                processing_time REAL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,

                -- Enhanced analysis data (JSON fields)
                expansion_details TEXT,  -- URL expansion data
                analysis_details TEXT,  -- Rule-based analysis details

                -- ML analysis results
                has_ml_analysis BOOLEAN DEFAULT 0,
                ml_prediction INTEGER,  -- 0 = legitimate, 1 = phishing
                ml_confidence REAL,
                ml_explanation TEXT,  -- JSON array
                ml_feature_contributions TEXT,  -- JSON object

                -- Visual similarity analysis
                has_visual_analysis BOOLEAN DEFAULT 0,
                screenshot_path TEXT,
                visual_similarity_score REAL,
                suspected_brand TEXT,
                visual_phishing_detected BOOLEAN DEFAULT 0,

                -- Browser automation analysis
                has_browser_analysis BOOLEAN DEFAULT 0,
                login_form_detected BOOLEAN DEFAULT 0,
                credentials_tested BOOLEAN DEFAULT 0,
                credential_harvesting_detected BOOLEAN DEFAULT 0,
                post_login_redirects TEXT,  -- JSON array
                browser_risk_score INTEGER,

                -- Full analysis data (for PDF reports)
                full_analysis_data TEXT,  -- Complete JSON response

                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
        ''')

        # Create visual_references table for brand reference images
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS visual_references (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                brand_name TEXT NOT NULL,
                reference_type TEXT NOT NULL,  -- 'login_page', 'logo', 'brand_colors'
                image_path TEXT NOT NULL,
                image_hash TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                is_active BOOLEAN DEFAULT 1
            )
        ''')

        # Create user_statistics table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_statistics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                total_scans INTEGER DEFAULT 0,
                qr_scans INTEGER DEFAULT 0,
                url_scans INTEGER DEFAULT 0,
                text_scans INTEGER DEFAULT 0,
                high_risk_detections INTEGER DEFAULT 0,
                phishing_detected INTEGER DEFAULT 0,
                last_scan_date DATETIME,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
                UNIQUE(user_id)
            )
        ''')

        # Create indexes for better performance
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_analysis_user_id ON analysis_results (user_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_analysis_timestamp ON analysis_results (timestamp)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_analysis_type ON analysis_results (analysis_type)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_analysis_risk_level ON analysis_results (risk_level)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_id ON analysis_results (scan_id)')

        conn.commit()
        logger.info("✅ Enhanced database schema created successfully")

        # Insert some sample visual references
        _insert_sample_visual_references(cursor)
        conn.commit()

        conn.close()

    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
        raise

def _insert_sample_visual_references(cursor):
    """Insert sample visual reference data."""
    try:
        # Check if references already exist
        cursor.execute('SELECT COUNT(*) FROM visual_references')
        if cursor.fetchone()[0] > 0:
            return

        # Sample brand references
        sample_references = [
            ('PayPal', 'login_page', 'reference_images/paypal_login.png'),
            ('Amazon', 'login_page', 'reference_images/amazon_login.png'),
            ('Google', 'login_page', 'reference_images/google_login.png'),
            ('Microsoft', 'login_page', 'reference_images/microsoft_login.png'),
            ('Apple', 'login_page', 'reference_images/apple_login.png'),
            ('Facebook', 'login_page', 'reference_images/facebook_login.png'),
        ]

        cursor.executemany('''
            INSERT INTO visual_references (brand_name, reference_type, image_path, image_hash)
            VALUES (?, ?, ?, ?)
        ''', [(name, ref_type, path, f"hash_{name.lower()}") for name, ref_type, path in sample_references])

        logger.info("Sample visual references inserted")

    except Exception as e:
        logger.warning(f"Failed to insert sample visual references: {e}")

class DatabaseManager:
    """Enhanced database manager for ThreatDecode operations."""

    def __init__(self, database_url: str = 'threatdecode.db'):
        self.database_url = database_url

    def get_connection(self):
        """Get database connection."""
        conn = sqlite3.connect(self.database_url)
        conn.row_factory = sqlite3.Row  # Enable column access by name
        return conn

    def save_analysis_result(self, user_id: int, analysis_data: Dict[str, Any]) -> str:
        """Save complete analysis result to database."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()

            # Extract core data
            scan_id = analysis_data.get('scan_id', self._generate_scan_id())
            analysis_type = analysis_data.get('analysis_type', 'unknown')

            # Determine original content based on analysis type
            if analysis_type == 'qr_code':
                original_content = analysis_data.get('qr_content', '')
                final_url = analysis_data.get('extracted_url')
            elif analysis_type == 'url':
                original_content = analysis_data.get('original_url', '')
                final_url = analysis_data.get('final_url')
            elif analysis_type == 'text':
                original_content = analysis_data.get('content', '')
                final_url = None
            else:
                original_content = str(analysis_data.get('content', ''))
                final_url = None

            # Extract analysis results
            risk_level = analysis_data.get('risk_level', 'UNKNOWN')
            risk_score = analysis_data.get('risk_score', 0)
            confidence_score = analysis_data.get('confidence_score', 0)
            threats_detected = json.dumps(analysis_data.get('threats_detected', []))
            recommendations = json.dumps(analysis_data.get('recommendations', []))
            processing_time = analysis_data.get('processing_time', 0)

            # Extract ML analysis data
            ml_analysis = analysis_data.get('ml_analysis', {})
            has_ml_analysis = ml_analysis.get('performed', False)
            ml_prediction = ml_analysis.get('ml_prediction') if has_ml_analysis else None
            ml_confidence = ml_analysis.get('ml_confidence') if has_ml_analysis else None
            ml_explanation = json.dumps(ml_analysis.get('ml_explanation', [])) if has_ml_analysis else None
            ml_feature_contributions = json.dumps(ml_analysis.get('feature_contributions', {})) if has_ml_analysis else None

            # Extract visual analysis data
            visual_analysis = analysis_data.get('visual_analysis', {})
            has_visual_analysis = bool(visual_analysis)
            screenshot_path = visual_analysis.get('screenshot_path')
            visual_similarity_score = visual_analysis.get('similarity_score')
            suspected_brand = visual_analysis.get('suspected_brand')
            visual_phishing_detected = visual_analysis.get('phishing_detected', False)

            # Extract browser analysis data
            browser_analysis = analysis_data.get('browser_analysis', {})
            has_browser_analysis = bool(browser_analysis)
            login_form_detected = browser_analysis.get('login_form_detected', False)
            credentials_tested = browser_analysis.get('credentials_tested', False)
            credential_harvesting_detected = browser_analysis.get('credential_harvesting_detected', False)
            post_login_redirects = json.dumps(browser_analysis.get('redirects', []))
            browser_risk_score = browser_analysis.get('risk_score')

            # Full analysis data for PDF reports
            full_analysis_data = json.dumps(analysis_data)

            # Insert analysis result
            cursor.execute('''
                INSERT INTO analysis_results (
                    scan_id, user_id, analysis_type, original_content, final_url,
                    risk_level, risk_score, confidence_score, threats_detected, recommendations,
                    processing_time, has_ml_analysis, ml_prediction, ml_confidence, ml_explanation, ml_feature_contributions,
                    has_visual_analysis, screenshot_path, visual_similarity_score, suspected_brand, visual_phishing_detected,
                    has_browser_analysis, login_form_detected, credentials_tested, credential_harvesting_detected,
                    post_login_redirects, browser_risk_score, full_analysis_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                scan_id, user_id, analysis_type, original_content, final_url,
                risk_level, risk_score, confidence_score, threats_detected, recommendations,
                processing_time, has_ml_analysis, ml_prediction, ml_confidence, ml_explanation, ml_feature_contributions,
                has_visual_analysis, screenshot_path, visual_similarity_score, suspected_brand, visual_phishing_detected,
                has_browser_analysis, login_form_detected, credentials_tested, credential_harvesting_detected,
                post_login_redirects, browser_risk_score, full_analysis_data
            ))

            # Update user statistics
            self._update_user_statistics(cursor, user_id, analysis_type, risk_level)

            conn.commit()
            conn.close()

            logger.info(f"Analysis result saved successfully: {scan_id}")
            return scan_id

        except Exception as e:
            logger.error(f"Error saving analysis result: {e}")
            raise

    def get_user_history(self, user_id: int, limit: int = 50, offset: int = 0, 
                        analysis_type: str = None) -> List[Dict[str, Any]]:
        """Get user's analysis history."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()

            # Build query with optional filtering
            query = '''
                SELECT scan_id, analysis_type, original_content, final_url, risk_level, 
                       risk_score, confidence_score, timestamp, has_ml_analysis,
                       has_visual_analysis, has_browser_analysis, visual_phishing_detected,
                       credential_harvesting_detected, suspected_brand
                FROM analysis_results 
                WHERE user_id = ?
            '''
            params = [user_id]

            if analysis_type:
                query += ' AND analysis_type = ?'
                params.append(analysis_type)

            query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])

            cursor.execute(query, params)
            results = cursor.fetchall()

            # Convert to list of dictionaries
            history = []
            for row in results:
                history.append({
                    'scan_id': row['scan_id'],
                    'analysis_type': row['analysis_type'],
                    'original_content': row['original_content'][:100] + '...' if len(row['original_content']) > 100 else row['original_content'],
                    'final_url': row['final_url'],
                    'risk_level': row['risk_level'],
                    'risk_score': row['risk_score'],
                    'confidence_score': row['confidence_score'],
                    'timestamp': row['timestamp'],
                    'has_ml_analysis': bool(row['has_ml_analysis']),
                    'has_visual_analysis': bool(row['has_visual_analysis']),
                    'has_browser_analysis': bool(row['has_browser_analysis']),
                    'visual_phishing_detected': bool(row['visual_phishing_detected']),
                    'credential_harvesting_detected': bool(row['credential_harvesting_detected']),
                    'suspected_brand': row['suspected_brand']
                })

            conn.close()
            return history

        except Exception as e:
            logger.error(f"Error getting user history: {e}")
            raise

    def get_analysis_result(self, scan_id: str, user_id: int = None) -> Optional[Dict[str, Any]]:
        """Get specific analysis result by scan_id."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()

            query = 'SELECT * FROM analysis_results WHERE scan_id = ?'
            params = [scan_id]

            if user_id:
                query += ' AND user_id = ?'
                params.append(user_id)

            cursor.execute(query, params)
            row = cursor.fetchone()

            if not row:
                return None

            # Parse JSON fields and build result
            result = {
                'scan_id': row['scan_id'],
                'user_id': row['user_id'],
                'analysis_type': row['analysis_type'],
                'original_content': row['original_content'],
                'final_url': row['final_url'],
                'risk_level': row['risk_level'],
                'risk_score': row['risk_score'],
                'confidence_score': row['confidence_score'],
                'threats_detected': json.loads(row['threats_detected']) if row['threats_detected'] else [],
                'recommendations': json.loads(row['recommendations']) if row['recommendations'] else [],
                'processing_time': row['processing_time'],
                'timestamp': row['timestamp'],
                'full_analysis_data': json.loads(row['full_analysis_data']) if row['full_analysis_data'] else {}
            }

            # Add ML analysis if available
            if row['has_ml_analysis']:
                result['ml_analysis'] = {
                    'performed': True,
                    'ml_prediction': row['ml_prediction'],
                    'ml_confidence': row['ml_confidence'],
                    'ml_explanation': json.loads(row['ml_explanation']) if row['ml_explanation'] else [],
                    'feature_contributions': json.loads(row['ml_feature_contributions']) if row['ml_feature_contributions'] else {}
                }

            # Add visual analysis if available
            if row['has_visual_analysis']:
                result['visual_analysis'] = {
                    'screenshot_path': row['screenshot_path'],
                    'similarity_score': row['visual_similarity_score'],
                    'suspected_brand': row['suspected_brand'],
                    'phishing_detected': bool(row['visual_phishing_detected'])
                }

            # Add browser analysis if available
            if row['has_browser_analysis']:
                result['browser_analysis'] = {
                    'login_form_detected': bool(row['login_form_detected']),
                    'credentials_tested': bool(row['credentials_tested']),
                    'credential_harvesting_detected': bool(row['credential_harvesting_detected']),
                    'redirects': json.loads(row['post_login_redirects']) if row['post_login_redirects'] else [],
                    'risk_score': row['browser_risk_score']
                }

            conn.close()
            return result

        except Exception as e:
            logger.error(f"Error getting analysis result: {e}")
            raise

    def get_user_statistics(self, user_id: int) -> Dict[str, Any]:
        """Get user statistics."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()

            # Get or create user statistics
            cursor.execute('SELECT * FROM user_statistics WHERE user_id = ?', (user_id,))
            stats_row = cursor.fetchone()

            if not stats_row:
                # Create initial statistics and recalculate
                cursor.execute('INSERT INTO user_statistics (user_id) VALUES (?)', (user_id,))
                conn.commit()
                self._recalculate_user_statistics(cursor, user_id)
                conn.commit()
                cursor.execute('SELECT * FROM user_statistics WHERE user_id = ?', (user_id,))
                stats_row = cursor.fetchone()

            # Get recent activity
            cursor.execute('''
                SELECT risk_level, COUNT(*) as count
                FROM analysis_results 
                WHERE user_id = ? AND timestamp >= datetime('now', '-30 days')
                GROUP BY risk_level
            ''', (user_id,))
            recent_activity = dict(cursor.fetchall())

            statistics = {
                'overview': {
                    'total_scans': stats_row['total_scans'],
                    'last_scan_date': stats_row['last_scan_date'],
                    'risk_detection_rate': (stats_row['phishing_detected'] / max(1, stats_row['total_scans'])) * 100,
                    'high_risk_rate': (stats_row['high_risk_detections'] / max(1, stats_row['total_scans'])) * 100
                },
                'scan_types': {
                    'qr_scans': stats_row['qr_scans'],
                    'url_scans': stats_row['url_scans'],
                    'text_scans': stats_row['text_scans']
                },
                'risk_detection': {
                    'total_phishing_detected': stats_row['phishing_detected'],
                    'high_risk_detections': stats_row['high_risk_detections']
                },
                'recent_activity': recent_activity
            }

            conn.close()
            return statistics

        except Exception as e:
            logger.error(f"Error getting user statistics: {e}")
            raise

    def delete_analysis_result(self, scan_id: str, user_id: int) -> bool:
        """Delete analysis result."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()

            cursor.execute('DELETE FROM analysis_results WHERE scan_id = ? AND user_id = ?', (scan_id, user_id))
            deleted = cursor.rowcount > 0

            if deleted:
                self._recalculate_user_statistics(cursor, user_id)

            conn.commit()
            conn.close()

            return deleted

        except Exception as e:
            logger.error(f"Error deleting analysis result: {e}")
            raise

    def _generate_scan_id(self) -> str:
        """Generate unique scan ID."""
        import uuid
        return str(uuid.uuid4())[:12]

    def _update_user_statistics(self, cursor, user_id: int, analysis_type: str, risk_level: str):
        """Update user statistics after new analysis."""
        try:
            cursor.execute('''
                INSERT INTO user_statistics (user_id, total_scans, qr_scans, url_scans, text_scans, high_risk_detections, phishing_detected, last_scan_date)
                VALUES (?, 1, ?, ?, ?, ?, ?, datetime('now'))
                ON CONFLICT(user_id) DO UPDATE SET
                    total_scans = total_scans + 1,
                    qr_scans = qr_scans + ?,
                    url_scans = url_scans + ?,
                    text_scans = text_scans + ?,
                    high_risk_detections = high_risk_detections + ?,
                    phishing_detected = phishing_detected + ?,
                    last_scan_date = datetime('now'),
                    updated_at = datetime('now')
            ''', (
                user_id,
                1 if analysis_type == 'qr_code' else 0,
                1 if analysis_type == 'url' else 0,
                1 if analysis_type == 'text' else 0,
                1 if risk_level == 'HIGH' else 0,
                1 if risk_level in ['HIGH', 'MEDIUM'] else 0,
                1 if analysis_type == 'qr_code' else 0,
                1 if analysis_type == 'url' else 0,
                1 if analysis_type == 'text' else 0,
                1 if risk_level == 'HIGH' else 0,
                1 if risk_level in ['HIGH', 'MEDIUM'] else 0
            ))

        except Exception as e:
            logger.warning(f"Failed to update user statistics: {e}")

    def _recalculate_user_statistics(self, cursor, user_id: int):
        """Recalculate user statistics from analysis_results."""
        try:
            cursor.execute('''
                SELECT 
                    COUNT(*) as total_scans,
                    SUM(CASE WHEN analysis_type = 'qr_code' THEN 1 ELSE 0 END) as qr_scans,
                    SUM(CASE WHEN analysis_type = 'url' THEN 1 ELSE 0 END) as url_scans,
                    SUM(CASE WHEN analysis_type = 'text' THEN 1 ELSE 0 END) as text_scans,
                    SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END) as high_risk_detections,
                    SUM(CASE WHEN risk_level IN ('HIGH', 'MEDIUM') THEN 1 ELSE 0 END) as phishing_detected,
                    MAX(timestamp) as last_scan_date
                FROM analysis_results 
                WHERE user_id = ?
            ''', (user_id,))

            result = cursor.fetchone()

            if result and result['total_scans'] > 0:
                cursor.execute('''
                    UPDATE user_statistics SET
                        total_scans = ?,
                        qr_scans = ?,
                        url_scans = ?,
                        text_scans = ?,
                        high_risk_detections = ?,
                        phishing_detected = ?,
                        last_scan_date = ?,
                        updated_at = datetime('now')
                    WHERE user_id = ?
                ''', (
                    result['total_scans'],
                    result['qr_scans'],
                    result['url_scans'], 
                    result['text_scans'],
                    result['high_risk_detections'],
                    result['phishing_detected'],
                    result['last_scan_date'],
                    user_id
                ))

        except Exception as e:
            logger.warning(f"Failed to recalculate user statistics: {e}")

# Global database manager instance
db_manager = None

def get_db_manager() -> DatabaseManager:
    """Get the global database manager instance."""
    global db_manager
    if db_manager is None:
        db_manager = DatabaseManager()
    return db_manager
