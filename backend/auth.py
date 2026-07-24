import bcrypt
from flask_jwt_extended import create_access_token, create_refresh_token
import sqlite3
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

class AuthManager:
    """Authentication manager for user operations."""

    def __init__(self, database_url='threatdecode.db'):
        self.database_url = database_url

    def hash_password(self, password: str) -> str:
        """Hash a password using bcrypt."""
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    def verify_password(self, password: str, password_hash: str) -> bool:
        """Verify a password against its hash."""
        return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))

    def register_user(self, username: str, email: str, password: str, full_name: str = None) -> dict:
        """Register a new user."""
        try:
            conn = sqlite3.connect(self.database_url)
            cursor = conn.cursor()

            # Check if user already exists
            cursor.execute('SELECT id FROM users WHERE username = ? OR email = ?', (username, email))
            if cursor.fetchone():
                return {'success': False, 'message': 'Username or email already exists'}

            # Hash password and create user
            password_hash = self.hash_password(password)

            cursor.execute('''
                INSERT INTO users (username, email, password_hash, full_name, created_at)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, email, password_hash, full_name, datetime.now().isoformat()))

            user_id = cursor.lastrowid
            conn.commit()
            conn.close()

            logger.info(f"New user registered: {username} (ID: {user_id})")
            return {'success': True, 'user_id': user_id, 'message': 'User registered successfully'}

        except Exception as e:
            logger.error(f"Registration error: {e}")
            return {'success': False, 'message': 'Registration failed'}

    def authenticate_user(self, username: str, password: str) -> dict:
        """Authenticate a user and return tokens."""
        try:
            conn = sqlite3.connect(self.database_url)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Get user by username or email
            cursor.execute('''
                SELECT id, username, email, password_hash, full_name, is_active
                FROM users 
                WHERE (username = ? OR email = ?) AND is_active = 1
            ''', (username, username))

            user = cursor.fetchone()

            if not user:
                return {'success': False, 'message': 'Invalid credentials'}

            # Verify password
            if not self.verify_password(password, user['password_hash']):
                return {'success': False, 'message': 'Invalid credentials'}

            # Update last login
            cursor.execute('UPDATE users SET last_login = ? WHERE id = ?', 
                         (datetime.now().isoformat(), user['id']))
            conn.commit()
            conn.close()

            # Create tokens
            access_token = create_access_token(identity=user['id'])
            refresh_token = create_refresh_token(identity=user['id'])

            user_data = {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'full_name': user['full_name']
            }

            logger.info(f"User authenticated: {username} (ID: {user['id']})")

            return {
                'success': True,
                'access_token': access_token,
                'refresh_token': refresh_token,
                'user': user_data
            }

        except Exception as e:
            logger.error(f"Authentication error: {e}")
            return {'success': False, 'message': 'Authentication failed'}

    def get_user_by_id(self, user_id: int) -> dict:
        """Get user information by ID."""
        try:
            conn = sqlite3.connect(self.database_url)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT id, username, email, full_name, created_at, last_login, scan_count, is_active
                FROM users WHERE id = ? AND is_active = 1
            ''', (user_id,))

            user = cursor.fetchone()
            conn.close()

            if not user:
                return {'success': False, 'message': 'User not found'}

            return {
                'success': True,
                'user': {
                    'id': user['id'],
                    'username': user['username'],
                    'email': user['email'],
                    'full_name': user['full_name'],
                    'created_at': user['created_at'],
                    'last_login': user['last_login'],
                    'scan_count': user['scan_count']
                }
            }

        except Exception as e:
            logger.error(f"Get user error: {e}")
            return {'success': False, 'message': 'Failed to get user information'}
