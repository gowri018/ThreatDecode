import io
import os
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, Image, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from typing import Dict, Any, Optional, List
import json
import logging

logger = logging.getLogger(__name__)

class PDFReportGenerator:
    """Generate PDF reports for ThreatDecode analysis results."""

    def __init__(self):
        self.styles = getSampleStyleSheet()

        # Custom styles for ThreatDecode reports
        self.title_style = ParagraphStyle(
            'CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.HexColor('#1a365d'),
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )

        self.heading_style = ParagraphStyle(
            'CustomHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceAfter=12,
            spaceBefore=20,
            textColor=colors.HexColor('#2d3748'),
            fontName='Helvetica-Bold'
        )

        self.normal_style = ParagraphStyle(
            'CustomNormal',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=6,
            alignment=TA_JUSTIFY,
            fontName='Helvetica'
        )

    def generate_report_pdf(self, analysis_data: Dict[str, Any], filename: str = None) -> str:
        """Generate a complete PDF report from analysis data."""
        try:
            if not filename:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                scan_id = analysis_data.get('scan_id', 'unknown')
                filename = f"ThreatDecode_Report_{scan_id}_{timestamp}.pdf"

            # Ensure reports directory exists
            os.makedirs('reports', exist_ok=True)
            filepath = os.path.join('reports', filename)

            # Create PDF document
            doc = SimpleDocTemplate(filepath, pagesize=A4, topMargin=1*inch, bottomMargin=1*inch)
            story = []

            # Add title and header
            story.extend(self._create_header(analysis_data))

            # Add executive summary
            story.extend(self._create_executive_summary(analysis_data))

            # Add detailed analysis
            story.extend(self._create_detailed_analysis(analysis_data))

            # Add ML analysis if available
            if analysis_data.get('ml_analysis', {}).get('performed'):
                story.extend(self._create_ml_analysis_section(analysis_data))

            # Add recommendations
            story.extend(self._create_recommendations_section(analysis_data))

            # Add technical details
            story.extend(self._create_technical_details_section(analysis_data))

            # Add footer
            story.extend(self._create_footer(analysis_data))

            # Build PDF
            doc.build(story)

            logger.info(f"PDF report generated successfully: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"Error generating PDF report: {e}")
            raise

    def _create_header(self, data: Dict[str, Any]) -> List:
        """Create report header."""
        elements = []

        # Title
        elements.append(Paragraph("ThreatDecode Security Analysis Report", self.title_style))
        elements.append(Spacer(1, 20))

        # Basic info table
        scan_info = [
            ['Scan ID:', data.get('scan_id', 'N/A')],
            ['Analysis Type:', data.get('analysis_type', 'N/A').upper()],
            ['Timestamp:', data.get('timestamp', datetime.now().isoformat())],
            ['Risk Level:', data.get('risk_level', 'UNKNOWN')],
            ['Risk Score:', f"{data.get('risk_score', 0)}/100"],
            ['Confidence:', f"{data.get('confidence_score', 0):.1f}%"]
        ]

        info_table = Table(scan_info, colWidths=[2*inch, 4*inch])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f7fafc')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
        ]))

        elements.append(info_table)
        elements.append(Spacer(1, 20))

        return elements

    def _create_executive_summary(self, data: Dict[str, Any]) -> List:
        """Create executive summary section."""
        elements = []

        elements.append(Paragraph("Executive Summary", self.heading_style))

        # Risk assessment
        risk_level = data.get('risk_level', 'UNKNOWN')
        risk_score = data.get('risk_score', 0)

        summary_text = f"Security analysis completed with risk level: {risk_level} ({risk_score}/100)"
        elements.append(Paragraph(summary_text, self.normal_style))

        # Key findings
        threats = data.get('threats_detected', [])
        if threats:
            elements.append(Paragraph("Key Security Findings:", self.heading_style))
            for i, threat in enumerate(threats[:5], 1):
                elements.append(Paragraph(f"{i}. {threat}", self.normal_style))

        elements.append(Spacer(1, 15))
        return elements

    def _create_detailed_analysis(self, data: Dict[str, Any]) -> List:
        """Create detailed analysis section."""
        elements = []

        elements.append(Paragraph("Detailed Analysis", self.heading_style))

        # Content information
        original_content = data.get('original_content', 'N/A')
        elements.append(Paragraph(f"Analyzed Content: {original_content[:200]}...", self.normal_style))

        elements.append(Spacer(1, 10))
        return elements

    def _create_ml_analysis_section(self, data: Dict[str, Any]) -> List:
        """Create ML analysis section."""
        elements = []

        ml_analysis = data.get('ml_analysis', {})
        if not ml_analysis.get('performed'):
            return elements

        elements.append(Paragraph("Machine Learning Analysis", self.heading_style))

        # ML prediction
        ml_prediction = ml_analysis.get('ml_prediction', 0)
        ml_confidence = ml_analysis.get('ml_confidence', 0)

        prediction_text = "PHISHING" if ml_prediction == 1 else "LEGITIMATE"
        confidence_text = f"{ml_confidence:.1%}"

        elements.append(Paragraph(f"ML Prediction: {prediction_text}", self.normal_style))
        elements.append(Paragraph(f"Confidence: {confidence_text}", self.normal_style))

        elements.append(Spacer(1, 15))
        return elements

    def _create_recommendations_section(self, data: Dict[str, Any]) -> List:
        """Create recommendations section."""
        elements = []

        recommendations = data.get('recommendations', [])
        if not recommendations:
            return elements

        elements.append(Paragraph("Security Recommendations", self.heading_style))

        for i, recommendation in enumerate(recommendations[:5], 1):
            clean_recommendation = recommendation.replace('🚨', 'WARNING:').replace('⚠️', 'CAUTION:')
            elements.append(Paragraph(f"{i}. {clean_recommendation}", self.normal_style))

        elements.append(Spacer(1, 15))
        return elements

    def _create_technical_details_section(self, data: Dict[str, Any]) -> List:
        """Create technical details section."""
        elements = []

        elements.append(Paragraph("Technical Details", self.heading_style))

        processing_time = data.get('processing_time', 0)
        elements.append(Paragraph(f"Processing Time: {processing_time:.3f} seconds", self.normal_style))

        elements.append(Spacer(1, 15))
        return elements

    def _create_footer(self, data: Dict[str, Any]) -> List:
        """Create report footer."""
        elements = []

        elements.append(Spacer(1, 30))
        elements.append(Paragraph("Report generated by ThreatDecode Security Analysis Platform", self.normal_style))
        elements.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", self.normal_style))

        return elements
