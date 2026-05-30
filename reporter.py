from fpdf import FPDF
import os

def generate_pdf(target, scan_results):
    pdf = FPDF()
    pdf.add_page()
    
    # Title Layout
    pdf.set_font("Arial", 'B', 20)
    pdf.set_text_color(30, 41, 59) # Slate color
    pdf.cell(0, 15, "Automated Network Security Report", ln=True, align='C')
    pdf.ln(5)
    
    # Metadata
    pdf.set_font("Arial", size=11)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(0, 8, f"Target Host IP: {target}", ln=True)
    pdf.cell(0, 8, "Scan Scope: Common Services & Port Grabbing", ln=True)
    pdf.ln(10)
    
    # Table Header
    pdf.set_font("Arial", 'B', 11)
    pdf.set_text_color(255, 255, 255)
    pdf.set_fill_color(16, 185, 129) # Emerald Green Header
    
    pdf.cell(25, 10, "Port", border=1, fill=True)
    pdf.cell(40, 10, "Service", border=1, fill=True)
    pdf.cell(25, 10, "Severity", border=1, fill=True)
    pdf.cell(100, 10, "Vulnerability / Recommendation", border=1, fill=True, ln=True)
    
    # Table Body Rows
    pdf.set_font("Arial", size=10)
    pdf.set_text_color(51, 65, 85)
    
    if not scan_results:
        pdf.cell(190, 10, "No open vulnerabilities discovered on basic ports.", border=1, ln=True, align='C')
    else:
        for item in scan_results:
            pdf.cell(25, 10, str(item['port']), border=1)
            pdf.cell(40, 10, item['service'], border=1)
            pdf.cell(25, 10, item['severity'], border=1)
            pdf.cell(100, 10, item['vulnerability'], border=1, ln=True)
            
    # Save file temporarily
    filename = f"report_{target.replace('.', '_')}.pdf"
    pdf.output(filename)
    return filename