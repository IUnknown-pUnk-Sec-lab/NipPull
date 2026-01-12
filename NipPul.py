#!/usr/bin/env python3
"""
Nipper Output to Spreadsheet Converter
Parses Nipper security audit output (HTML/XML) and creates an Excel report
"""

import argparse
import re
from pathlib import Path
from bs4 import BeautifulSoup
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter


class NipperParser:
    """Parse Nipper output files"""
    
    SEVERITY_COLORS = {
        'Critical': 'C00000',
        'High': 'FF0000',
        'Medium': 'FFC000',
        'Low': 'FFFF00',
        'Informational': '92D050'
    }
    
    def __init__(self, input_file):
        self.input_file = Path(input_file)
        self.findings = []
        
    def parse(self):
        """Parse the Nipper output file"""
        if self.input_file.suffix.lower() in ['.html', '.htm']:
            return self._parse_html()
        elif self.input_file.suffix.lower() == '.xml':
            return self._parse_xml()
        else:
            raise ValueError(f"Unsupported file format: {self.input_file.suffix}")
    
    def _parse_html(self):
        """Parse HTML Nipper output"""
        with open(self.input_file, 'r', encoding='utf-8', errors='ignore') as f:
            soup = BeautifulSoup(f.read(), 'html.parser')
        
        # Find all findings sections
        # Nipper typically uses specific class names or section headings
        findings_sections = soup.find_all(['div', 'section'], class_=re.compile(r'finding|vulnerability', re.I))
        
        if not findings_sections:
            # Alternative: look for table rows with findings
            findings_sections = soup.find_all('tr', class_=re.compile(r'finding|issue', re.I))
        
        if not findings_sections:
            # Fallback: parse any structured content with severity indicators
            self._parse_generic_html(soup)
        else:
            for section in findings_sections:
                finding = self._extract_finding_from_html(section)
                if finding:
                    self.findings.append(finding)
        
        return self.findings
    
    def _parse_generic_html(self, soup):
        """Generic HTML parsing for Nipper reports"""
        # Look for tables that contain findings
        tables = soup.find_all('table')
        
        for table in tables:
            headers = []
            header_row = table.find('tr')
            if header_row:
                headers = [th.get_text(strip=True) for th in header_row.find_all(['th', 'td'])]
            
            # Check if this looks like a findings table
            if any(keyword in ' '.join(headers).lower() for keyword in ['severity', 'rating', 'issue', 'finding']):
                rows = table.find_all('tr')[1:]  # Skip header
                
                for row in rows:
                    cells = [td.get_text(strip=True) for td in row.find_all('td')]
                    if len(cells) >= 2:
                        # Extract title, removing severity if it's in the title
                        title = cells[0] if len(cells) > 0 else ''
                        title = self._clean_title(title)
                        
                        # Extract severity from appropriate field or title
                        severity = self._extract_severity(cells[1] if len(cells) > 1 else '', title)
                        
                        finding = {
                            'title': title,
                            'severity': severity,
                            'description': cells[2] if len(cells) > 2 else '',
                            'rules_affected': cells[3] if len(cells) > 3 else '',
                            'devices_affected': cells[4] if len(cells) > 4 else '',
                            'recommendation': self._extract_recommendation(cells[2] if len(cells) > 2 else '')
                        }
                        self.findings.append(finding)
    
    def _extract_finding_from_html(self, section):
        """Extract finding details from HTML section"""
        finding = {
            'title': '',
            'severity': '',
            'description': '',
            'rules_affected': '',
            'devices_affected': '',
            'recommendation': ''
        }
        
        # Extract title
        title_elem = section.find(['h1', 'h2', 'h3', 'h4', 'strong'], class_=re.compile(r'title|name', re.I))
        if title_elem:
            title = title_elem.get_text(strip=True)
            finding['title'] = self._clean_title(title)
            # Check if severity is in the title
            finding['severity'] = self._extract_severity('', title)
        
        # Extract severity from dedicated element
        severity_elem = section.find(class_=re.compile(r'severity|rating|risk', re.I))
        if severity_elem:
            severity = self._extract_severity(severity_elem.get_text(strip=True), finding['title'])
            if severity != 'Unknown':
                finding['severity'] = severity
        
        # Extract description
        desc_elem = section.find(class_=re.compile(r'description|detail', re.I))
        if desc_elem:
            desc_text = desc_elem.get_text(strip=True)
            finding['description'] = desc_text
            finding['recommendation'] = self._extract_recommendation(desc_text)
        
        # Extract rules affected
        rules_elem = section.find(class_=re.compile(r'rule|policy|acl', re.I))
        if rules_elem:
            finding['rules_affected'] = rules_elem.get_text(strip=True)
        
        # Extract devices affected
        devices_elem = section.find(class_=re.compile(r'affected|device|host', re.I))
        if devices_elem:
            finding['devices_affected'] = devices_elem.get_text(strip=True)
        
        # Extract recommendation if not already found
        if not finding['recommendation']:
            rec_elem = section.find(class_=re.compile(r'recommendation|remediation|fix|solution', re.I))
            if rec_elem:
                finding['recommendation'] = rec_elem.get_text(strip=True)
        
        return finding if finding['title'] else None
    
    def _parse_xml(self):
        """Parse XML Nipper output"""
        with open(self.input_file, 'r', encoding='utf-8', errors='ignore') as f:
            soup = BeautifulSoup(f.read(), 'xml')
        
        # Find all finding/issue elements
        findings_elements = soup.find_all(['finding', 'issue', 'vulnerability'])
        
        for elem in findings_elements:
            title = self._get_xml_value(elem, ['title', 'name', 'issue'])
            desc = self._get_xml_value(elem, ['description', 'detail', 'summary'])
            
            finding = {
                'title': self._clean_title(title),
                'severity': self._extract_severity(
                    self._get_xml_value(elem, ['severity', 'rating', 'risk']), 
                    title
                ),
                'description': desc,
                'rules_affected': self._get_xml_value(elem, ['rules', 'rule', 'policy', 'acl']),
                'devices_affected': self._get_xml_value(elem, ['affected', 'devices', 'hosts', 'device']),
                'recommendation': self._extract_recommendation(
                    self._get_xml_value(elem, ['recommendation', 'remediation', 'solution', 'fix']) or desc
                )
            }
            self.findings.append(finding)
        
        return self.findings
    
    def _get_xml_value(self, element, tag_names):
        """Get value from XML element by trying multiple tag names"""
        for tag in tag_names:
            found = element.find(tag)
            if found:
                return found.get_text(strip=True)
        return ''
    
    def _normalize_severity(self, severity):
        """Normalize severity ratings"""
        severity_lower = severity.lower()
        
        if 'crit' in severity_lower or severity_lower == '5':
            return 'Critical'
        elif 'high' in severity_lower or severity_lower == '4':
            return 'High'
        elif 'med' in severity_lower or severity_lower == '3':
            return 'Medium'
        elif 'low' in severity_lower or severity_lower == '2':
            return 'Low'
        elif 'info' in severity_lower or severity_lower == '1':
            return 'Informational'
        
        return severity.capitalize() if severity else 'Unknown'
    
    def _clean_title(self, title):
        """Remove severity indicators from title"""
        # Remove severity prefixes like "High: ", "Medium - ", etc.
        cleaned = re.sub(r'^(Critical|High|Medium|Low|Informational)[\s:\-]+', '', title, flags=re.I)
        return cleaned.strip()
    
    def _extract_severity(self, severity_field, title):
        """Extract severity from field or title"""
        # First try the dedicated severity field
        if severity_field:
            normalized = self._normalize_severity(severity_field)
            if normalized != 'Unknown':
                return normalized
        
        # Try to extract from title
        title_lower = title.lower()
        if title_lower.startswith('critical') or 'critical:' in title_lower:
            return 'Critical'
        elif title_lower.startswith('high') or 'high:' in title_lower:
            return 'High'
        elif title_lower.startswith('medium') or 'medium:' in title_lower:
            return 'Medium'
        elif title_lower.startswith('low') or 'low:' in title_lower:
            return 'Low'
        elif title_lower.startswith('info') or 'informational:' in title_lower:
            return 'Informational'
        
        return 'Unknown'
    
    def _extract_recommendation(self, text):
        """Extract recommendation from description text"""
        if not text:
            return ''
        
        # Look for common recommendation indicators
        patterns = [
            r'Recommendation[s]?:\s*(.+?)(?=\n\n|\Z)',
            r'Remediation:\s*(.+?)(?=\n\n|\Z)',
            r'Fix:\s*(.+?)(?=\n\n|\Z)',
            r'Solution:\s*(.+?)(?=\n\n|\Z)',
            r'To resolve:\s*(.+?)(?=\n\n|\Z)',
            r'To fix:\s*(.+?)(?=\n\n|\Z)'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, text, re.I | re.DOTALL)
            if match:
                return match.group(1).strip()
        
        # If no specific recommendation section found, look for imperative sentences
        # that typically indicate recommendations
        sentences = text.split('.')
        for sentence in sentences:
            sentence = sentence.strip()
            # Look for sentences starting with action verbs
            if re.match(r'^(Configure|Enable|Disable|Set|Use|Ensure|Remove|Update|Change|Apply|Install)', sentence, re.I):
                # Return this and subsequent sentences as recommendation
                idx = text.find(sentence)
                if idx != -1:
                    return text[idx:].strip()
        
        return ''


class SpreadsheetGenerator:
    """Generate Excel spreadsheet from findings"""
    
    def __init__(self, findings, output_file):
        self.findings = findings
        self.output_file = Path(output_file)
        self.workbook = openpyxl.Workbook()
        
    def generate(self):
        """Generate the Excel spreadsheet"""
        # Remove default sheet and create new ones
        if 'Sheet' in self.workbook.sheetnames:
            self.workbook.remove(self.workbook['Sheet'])
        
        # Create findings sheet
        self._create_findings_sheet()
        
        # Create summary sheet
        self._create_summary_sheet()
        
        # Save workbook
        self.workbook.save(self.output_file)
        print(f"[+] Spreadsheet saved to: {self.output_file}")
    
    def _create_findings_sheet(self):
        """Create the detailed findings sheet"""
        ws = self.workbook.create_sheet('Findings', 0)
        
        # Headers
        headers = ['#', 'Severity', 'Title', 'Description', 'Rules Affected', 'Devices Affected', 'Recommendation']
        ws.append(headers)
        
        # Style headers
        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(bold=True, color='FFFFFF', size=11)
        
        for cell in ws[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center', vertical='center')
        
        # Sort findings by severity
        severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Informational': 4, 'Unknown': 5}
        sorted_findings = sorted(self.findings, key=lambda x: severity_order.get(x['severity'], 5))
        
        # Add findings
        for idx, finding in enumerate(sorted_findings, 1):
            row = [
                idx,
                finding['severity'],
                finding['title'],
                finding['description'],
                finding.get('rules_affected', ''),
                finding.get('devices_affected', ''),
                finding['recommendation']
            ]
            ws.append(row)
            
            # Style severity cell
            severity_cell = ws.cell(row=idx+1, column=2)
            severity = finding['severity']
            if severity in NipperParser.SEVERITY_COLORS:
                severity_cell.fill = PatternFill(
                    start_color=NipperParser.SEVERITY_COLORS[severity],
                    end_color=NipperParser.SEVERITY_COLORS[severity],
                    fill_type='solid'
                )
                severity_cell.font = Font(bold=True)
            
            # Align cells
            for col in range(1, 8):
                cell = ws.cell(row=idx+1, column=col)
                cell.alignment = Alignment(vertical='top', wrap_text=True)
        
        # Set column widths
        ws.column_dimensions['A'].width = 5
        ws.column_dimensions['B'].width = 15
        ws.column_dimensions['C'].width = 40
        ws.column_dimensions['D'].width = 45
        ws.column_dimensions['E'].width = 25
        ws.column_dimensions['F'].width = 25
        ws.column_dimensions['G'].width = 45
        
        # Add borders
        thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )
        
        for row in ws.iter_rows(min_row=1, max_row=len(sorted_findings)+1, min_col=1, max_col=7):
            for cell in row:
                cell.border = thin_border
        
        # Freeze header row
        ws.freeze_panes = 'A2'
    
    def _create_summary_sheet(self):
        """Create summary sheet with statistics"""
        ws = self.workbook.create_sheet('Summary', 0)
        
        # Title
        ws['A1'] = 'Nipper Audit Summary'
        ws['A1'].font = Font(bold=True, size=16)
        ws.merge_cells('A1:B1')
        
        # Count findings by severity
        severity_counts = {}
        for finding in self.findings:
            severity = finding['severity']
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Add statistics
        row = 3
        ws[f'A{row}'] = 'Severity'
        ws[f'B{row}'] = 'Count'
        ws[f'A{row}'].font = Font(bold=True)
        ws[f'B{row}'].font = Font(bold=True)
        
        row += 1
        for severity in ['Critical', 'High', 'Medium', 'Low', 'Informational']:
            count = severity_counts.get(severity, 0)
            ws[f'A{row}'] = severity
            ws[f'B{row}'] = count
            
            # Color code
            ws[f'A{row}'].fill = PatternFill(
                start_color=NipperParser.SEVERITY_COLORS.get(severity, 'FFFFFF'),
                end_color=NipperParser.SEVERITY_COLORS.get(severity, 'FFFFFF'),
                fill_type='solid'
            )
            ws[f'A{row}'].font = Font(bold=True)
            row += 1
        
        # Total
        row += 1
        ws[f'A{row}'] = 'Total Findings'
        ws[f'B{row}'] = len(self.findings)
        ws[f'A{row}'].font = Font(bold=True)
        ws[f'B{row}'].font = Font(bold=True)
        
        # Set column widths
        ws.column_dimensions['A'].width = 20
        ws.column_dimensions['B'].width = 15


def main():
    parser = argparse.ArgumentParser(
        description='Convert Nipper security audit output to Excel spreadsheet',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s nipper_report.html -o findings.xlsx
  %(prog)s audit_output.xml -o security_findings.xlsx
        '''
    )
    
    parser.add_argument('input', help='Input Nipper file (HTML or XML)')
    parser.add_argument('-o', '--output', default='nipper_findings.xlsx',
                       help='Output Excel file (default: nipper_findings.xlsx)')
    
    args = parser.parse_args()
    
    print(f"[*] Parsing Nipper output: {args.input}")
    
    # Parse input file
    nipper_parser = NipperParser(args.input)
    findings = nipper_parser.parse()
    
    if not findings:
        print("[!] No findings extracted. Check the input file format.")
        return
    
    print(f"[+] Extracted {len(findings)} findings")
    
    # Generate spreadsheet
    print(f"[*] Generating spreadsheet: {args.output}")
    generator = SpreadsheetGenerator(findings, args.output)
    generator.generate()
    
    print("[+] Done!")


if __name__ == '__main__':
    main()
