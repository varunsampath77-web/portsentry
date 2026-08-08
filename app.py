from flask import Flask, render_template, request, jsonify, send_file
from scanner import scan_target
from reporter import generate_pdf
import os

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def run_scan():
    data = request.json or {}
    target_ip = data.get('ip')
    
    if not target_ip:
        return jsonify({"error": "IP address is mandatory"}), 400
        
    # 🚨 SECURITY GATEWAY: Block unauthorized sensitive IP ranges
    forbidden_ips = ["192.168.1.1", "10.0.0.1", "8.8.8.8"]
    if target_ip in forbidden_ips:
        return jsonify({
            "error": "UNAUTHORIZED TARGET DETECTED! Scanning restricted infrastructure is strictly prohibited."
        }), 403        
    try:
        # Run scanning execution
        results = scan_target(target_ip)
        
        # Build document reporting mechanism
        pdf_filename = generate_pdf(target_ip, results)
        
        return jsonify({
            "status": "Success",
            "target": target_ip,
            "vulnerabilities_found": len(results),
            "scan_data": results,
            "report_file": pdf_filename
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/download/<filename>')
def download_file(filename):
    if os.path.exists(filename):
        return send_file(filename, as_attachment=True)
    return "File path does not exist", 404

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)