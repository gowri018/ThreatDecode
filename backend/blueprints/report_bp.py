from flask import Blueprint, jsonify, request, send_file
from flask_jwt_extended import jwt_required, get_jwt_identity
import logging
import os
from datetime import datetime
import tempfile
import json

from database import get_db_manager
from analyzers.pdf_report_generator import PDFReportGenerator

logger = logging.getLogger(__name__)

report_bp = Blueprint('report', __name__)

@report_bp.route('/<scan_id>', methods=['GET'])
@jwt_required()
def get_analysis_report(scan_id):
    """Get detailed analysis report by scan_id."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get analysis result from database
        result = db_manager.get_analysis_result(scan_id, current_user_id)

        if not result:
            return jsonify({
                'success': False,
                'message': 'Analysis report not found'
            }), 404

        # Check format parameter
        format_type = request.args.get('format', 'json')

        if format_type == 'detailed':
            # Return detailed report with full analysis data
            detailed_result = result.copy()
            detailed_result.update(result.get('full_analysis_data', {}))

            return jsonify({
                'success': True,
                'scan_id': scan_id,
                'report': detailed_result
            }), 200

        else:
            # Return standard report format
            return jsonify({
                'success': True,
                'scan_id': scan_id,
                'report': result
            }), 200

    except Exception as e:
        logger.error(f"Error getting analysis report: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to get analysis report: {str(e)}'
        }), 500

@report_bp.route('/<scan_id>/export', methods=['GET'])
@jwt_required()
def export_report(scan_id):
    """Export analysis report in various formats."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get analysis result
        result = db_manager.get_analysis_result(scan_id, current_user_id)

        if not result:
            return jsonify({
                'success': False,
                'message': 'Analysis report not found'
            }), 404

        # Get export format
        export_format = request.args.get('format', 'json').lower()

        if export_format == 'pdf':
            return _export_pdf_report(result, scan_id)
        elif export_format == 'json':
            return _export_json_report(result, scan_id)
        else:
            return jsonify({
                'success': False,
                'message': f'Unsupported export format: {export_format}. Supported: pdf, json'
            }), 400

    except Exception as e:
        logger.error(f"Error exporting report: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to export report: {str(e)}'
        }), 500

def _export_pdf_report(result: dict, scan_id: str):
    """Export report as PDF."""
    try:
        # Prepare data for PDF generation
        pdf_data = result.copy()
        pdf_data.update(result.get('full_analysis_data', {}))
        pdf_data['scan_id'] = scan_id

        # Generate PDF
        pdf_generator = PDFReportGenerator()
        pdf_path = pdf_generator.generate_report_pdf(pdf_data)

        # Generate download filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        download_name = f"ThreatDecode_Report_{scan_id}_{timestamp}.pdf"

        # Send PDF file
        return send_file(
            pdf_path,
            as_attachment=True,
            download_name=download_name,
            mimetype='application/pdf'
        )

    except Exception as e:
        logger.error(f"Error generating PDF report: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to generate PDF report: {str(e)}'
        }), 500

def _export_json_report(result: dict, scan_id: str):
    """Export report as JSON file."""
    try:
        # Prepare JSON data
        json_data = result.copy()
        json_data.update(result.get('full_analysis_data', {}))
        json_data['scan_id'] = scan_id
        json_data['exported_at'] = datetime.now().isoformat()

        # Create temporary file
        temp_file = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
        json.dump(json_data, temp_file, indent=2, default=str)
        temp_file.close()

        # Generate download filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        download_name = f"ThreatDecode_Report_{scan_id}_{timestamp}.json"

        # Send JSON file
        return send_file(
            temp_file.name,
            as_attachment=True,
            download_name=download_name,
            mimetype='application/json'
        )

    except Exception as e:
        logger.error(f"Error generating JSON report: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to generate JSON report: {str(e)}'
        }), 500

@report_bp.route('/<scan_id>/summary', methods=['GET'])
@jwt_required()
def get_report_summary(scan_id):
    """Get executive summary of analysis report."""
    try:
        current_user_id = get_jwt_identity()
        db_manager = get_db_manager()

        # Get analysis result
        result = db_manager.get_analysis_result(scan_id, current_user_id)

        if not result:
            return jsonify({
                'success': False,
                'message': 'Analysis report not found'
            }), 404

        # Create executive summary
        summary = {
            'scan_id': scan_id,
            'analysis_type': result.get('analysis_type'),
            'timestamp': result.get('timestamp'),
            'risk_assessment': {
                'risk_level': result.get('risk_level'),
                'risk_score': result.get('risk_score'),
                'confidence_score': result.get('confidence_score')
            },
            'key_findings': {
                'total_threats': len(result.get('threats_detected', [])),
                'ml_prediction': result.get('ml_analysis', {}).get('ml_prediction'),
                'visual_phishing_detected': result.get('visual_analysis', {}).get('phishing_detected', False),
                'credential_harvesting_detected': result.get('browser_analysis', {}).get('credential_harvesting_detected', False)
            },
            'content_info': {
                'original_content': result.get('original_content', '')[:100] + '...' if len(result.get('original_content', '')) > 100 else result.get('original_content', ''),
                'final_url': result.get('final_url'),
                'suspected_brand': result.get('visual_analysis', {}).get('suspected_brand')
            },
            'analysis_capabilities': {
                'ml_analysis_performed': bool(result.get('ml_analysis')),
                'visual_analysis_performed': bool(result.get('visual_analysis')),
                'browser_analysis_performed': bool(result.get('browser_analysis'))
            },
            'top_recommendations': result.get('recommendations', [])[:3]
        }

        return jsonify({
            'success': True,
            'scan_id': scan_id,
            'summary': summary
        }), 200

    except Exception as e:
        logger.error(f"Error getting report summary: {e}")
        return jsonify({
            'success': False,
            'message': f'Failed to get report summary: {str(e)}'
        }), 500
