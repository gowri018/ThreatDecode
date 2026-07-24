import json
import logging
from typing import Dict, Any, List
from datetime import datetime

logger = logging.getLogger(__name__)

class ReportGenerator:
    """Generate comprehensive analysis reports."""

    def __init__(self):
        pass

    def generate_comprehensive_report(self, analysis_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive analysis report."""
        try:
            report = {
                'report_metadata': {
                    'generated_at': datetime.now().isoformat(),
                    'report_version': '2.0.0',
                    'analysis_engine': 'ThreatDecode'
                },
                'scan_information': {
                    'scan_id': analysis_data.get('scan_id'),
                    'analysis_type': analysis_data.get('analysis_type'),
                    'content': analysis_data.get('original_content', analysis_data.get('content')),
                    'timestamp': analysis_data.get('timestamp')
                },
                'risk_assessment': {
                    'risk_level': analysis_data.get('risk_level'),
                    'risk_score': analysis_data.get('risk_score'),
                    'confidence_score': analysis_data.get('confidence_score'),
                    'processing_time': analysis_data.get('processing_time')
                },
                'threat_analysis': {
                    'threats_detected': analysis_data.get('threats_detected', []),
                    'threat_count': len(analysis_data.get('threats_detected', [])),
                    'recommendations': analysis_data.get('recommendations', [])
                },
                'technical_details': {}
            }

            # Add ML analysis if available
            if analysis_data.get('ml_analysis'):
                report['ml_analysis'] = analysis_data['ml_analysis']
                report['technical_details']['ml_enhanced'] = True

            # Add visual analysis if available
            if analysis_data.get('visual_analysis'):
                report['visual_analysis'] = analysis_data['visual_analysis']
                report['technical_details']['visual_analysis_performed'] = True

            # Add browser analysis if available
            if analysis_data.get('browser_analysis'):
                report['browser_analysis'] = analysis_data['browser_analysis']
                report['technical_details']['browser_testing_performed'] = True

            # Add URL-specific details
            if analysis_data.get('expansion_details'):
                report['url_analysis'] = {
                    'expansion_details': analysis_data['expansion_details'],
                    'final_url': analysis_data.get('final_url')
                }

            return report

        except Exception as e:
            logger.error(f"Report generation failed: {e}")
            raise

    def generate_summary_report(self, analysis_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate summary report for quick overview."""
        return {
            'scan_id': analysis_data.get('scan_id'),
            'analysis_type': analysis_data.get('analysis_type'),
            'risk_level': analysis_data.get('risk_level'),
            'risk_score': analysis_data.get('risk_score'),
            'threat_count': len(analysis_data.get('threats_detected', [])),
            'ml_enhanced': bool(analysis_data.get('ml_analysis')),
            'timestamp': analysis_data.get('timestamp')
        }
