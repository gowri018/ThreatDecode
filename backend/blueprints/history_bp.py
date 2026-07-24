from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required, get_jwt_identity
import logging
from datetime import datetime, timedelta

from database import get_db_manager

logger = logging.getLogger(__name__)

history_bp = Blueprint('history', __name__)

@history_bp.route('/', methods=['GET'])
@jwt_required()
def get_user_history():
    """Get user's analysis history with filtering and pagination."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get query parameters
        limit = min(int(request.args.get('limit', 20)), 100)  # Max 100 items
        offset = int(request.args.get('offset', 0))
        analysis_type = request.args.get('type')  # 'qr_code', 'url', 'text'
        risk_level = request.args.get('risk_level')  # 'HIGH', 'MEDIUM', 'LOW', 'SAFE'
        days = request.args.get('days')  # Filter by last N days

        # Get history from database
        history = db_manager.get_user_history(
            user_id=current_user_id,
            limit=limit,
            offset=offset,
            analysis_type=analysis_type
        )

        # Apply additional filters
        if risk_level:
            history = [h for h in history if h['risk_level'] == risk_level.upper()]

        if days:
            cutoff_date = datetime.now() - timedelta(days=int(days))
            history = [h for h in history if datetime.fromisoformat(h['timestamp'].replace('Z', '+00:00')) >= cutoff_date]

        # Add summary statistics
        total_count = len(history) if not (risk_level or days) else None

        return jsonify({
            'success': True,
            'history': history,
            'pagination': {
                'limit': limit,
                'offset': offset,
                'returned_count': len(history),
                'total_count': total_count
            },
            'filters_applied': {
                'analysis_type': analysis_type,
                'risk_level': risk_level,
                'days': days
            }
        }), 200

    except Exception as e:
        logger.error(f"Error getting user history: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to get user history: {str(e)}'
        }), 500

@history_bp.route('/<scan_id>', methods=['DELETE'])
@jwt_required()
def delete_analysis(scan_id):
    """Delete specific analysis from user's history."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Delete analysis result
        deleted = db_manager.delete_analysis_result(scan_id, current_user_id)

        if not deleted:
            return jsonify({
                'success': False,
                'message': 'Analysis not found or already deleted'
            }), 404

        return jsonify({
            'success': True,
            'message': 'Analysis deleted successfully',
            'scan_id': scan_id
        }), 200

    except Exception as e:
        logger.error(f"Error deleting analysis: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to delete analysis: {str(e)}'
        }), 500

@history_bp.route('/stats', methods=['GET'])
@jwt_required()
def get_user_statistics():
    """Get user's analysis statistics and trends."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get user statistics
        stats = db_manager.get_user_statistics(current_user_id)

        return jsonify({
            'success': True,
            'statistics': stats
        }), 200

    except Exception as e:
        logger.error(f"Error getting user statistics: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to get user statistics: {str(e)}'
        }), 500

@history_bp.route('/export', methods=['GET'])
@jwt_required()
def export_user_history():
    """Export user's complete analysis history."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get complete history (up to 1000 items)
        history = db_manager.get_user_history(
            user_id=current_user_id,
            limit=1000,
            offset=0
        )

        # Get user statistics
        stats = db_manager.get_user_statistics(current_user_id)

        # Prepare export data
        export_data = {
            'export_info': {
                'exported_at': datetime.now().isoformat(),
                'user_id': current_user_id,
                'total_records': len(history)
            },
            'statistics': stats,
            'analysis_history': history
        }

        return jsonify({
            'success': True,
            'export_data': export_data,
            'note': 'Use the /report/<scan_id>/export endpoint to get detailed reports for individual scans'
        }), 200

    except Exception as e:
        logger.error(f"Error exporting user history: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to export user history: {str(e)}'
        }), 500

@history_bp.route('/search', methods=['GET'])
@jwt_required()
def search_history():
    """Search user's analysis history."""
    try:
        current_user_id = get_jwt_identity()

        # Get search query
        query = request.args.get('q', '').strip()
        if not query:
            return jsonify({
                'success': False,
                'message': 'Search query parameter "q" is required'
            }), 400

        db_manager = get_db_manager()

        # Get all history for searching (in production, this would be optimized with database search)
        all_history = db_manager.get_user_history(
            user_id=current_user_id,
            limit=1000,
            offset=0
        )

        # Simple text search in content and URLs
        query_lower = query.lower()
        matching_results = []

        for item in all_history:
            # Search in original content
            if query_lower in item.get('original_content', '').lower():
                matching_results.append(item)
                continue

            # Search in final URL
            if item.get('final_url') and query_lower in item['final_url'].lower():
                matching_results.append(item)
                continue

            # Search in suspected brand
            if item.get('suspected_brand') and query_lower in item['suspected_brand'].lower():
                matching_results.append(item)
                continue

        return jsonify({
            'success': True,
            'query': query,
            'results': matching_results,
            'total_matches': len(matching_results)
        }), 200

    except Exception as e:
        logger.error(f"Error searching history: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to search history: {str(e)}'
        }), 500

@history_bp.route('/recent', methods=['GET'])
@jwt_required()
def get_recent_scans():
    """Get user's most recent scans (quick overview)."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get last 10 scans
        recent_history = db_manager.get_user_history(
            user_id=current_user_id,
            limit=10,
            offset=0
        )

        # Summarize recent activity
        if recent_history:
            risk_levels = [item['risk_level'] for item in recent_history]
            analysis_types = [item['analysis_type'] for item in recent_history]

            summary = {
                'total_recent_scans': len(recent_history),
                'latest_scan_timestamp': recent_history[0]['timestamp'],
                'risk_level_distribution': {
                    'HIGH': risk_levels.count('HIGH'),
                    'MEDIUM': risk_levels.count('MEDIUM'),
                    'LOW': risk_levels.count('LOW'),
                    'SAFE': risk_levels.count('SAFE')
                },
                'scan_type_distribution': {
                    'qr_code': analysis_types.count('qr_code'),
                    'url': analysis_types.count('url'),
                    'text': analysis_types.count('text')
                }
            }
        else:
            summary = {
                'total_recent_scans': 0,
                'latest_scan_timestamp': None,
                'risk_level_distribution': {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'SAFE': 0},
                'scan_type_distribution': {'qr_code': 0, 'url': 0, 'text': 0}
            }

        return jsonify({
            'success': True,
            'recent_scans': recent_history,
            'summary': summary
        }), 200

    except Exception as e:
        logger.error(f"Error getting recent scans: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to get recent scans: {str(e)}'
        }), 500
