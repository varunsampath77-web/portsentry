# 🛡️ PortSentry Portal


PortSentry Portal is a lightweight, automated **Vulnerability Assessment and Penetration Testing (VAPT)** web platform designed to map network attack surfaces and auto-generate compliance documentation.

## 🌐 Live Deployment
Experience the live platform here: [Launch PortSentry Portal](https://portsentry-portal.onrender.com)

## 🚀 Core Features
* **Network Attack Surface Mapping:** Scans critical standard infrastructure ports (SSH, HTTP, HTTPS, FTP) to identify active exposures.
* **Threat Intelligence Engine:** Evaluates active port states and dynamically maps threat vectors to risk metrics (Low/Medium/High severity flags).
* **Instant VAPT Asset Generation:** Automatically compiles scan findings into a clean, downloadable, client-ready PDF security report.
* **Security Guardrails:** Features built-in infrastructure protection filters to block unauthorized scanning vectors against restricted IPs.

## 🛠️ Tech Stack & Architecture
* **Backend processing:** Python 3 (Flask)
* **Network Diagnostics:** Low-level `socket` programming for efficient TCP port auditing
* **Document Automation:** `FPDF` engine for dynamic PDF generation
* **UI/UX Dashboard:** Modern, responsive single-page portal using Tailwind CSS

## 💻 Local Installation & Setup
  ## 🗺️ Future Roadmap
* **Asynchronous Scanning:** Integrating Celery or background worker threads to handle large-scale, multi-IP asynchronous scanning without blocking the main web thread.
* **Database Integration:** Adding a PostgreSQL layer to log historical scan reports, allowing users to track infrastructure changes over time.
* **Expanded Signature Engine:** Moving beyond basic socket handshakes to implement banner grabbing, uncovering specific software versions and matching them against known CVE databases.

1. Clone the repository:
   ```bash
  git clone [https://github.com/varunsampath77-web/Portsentry-portal.git](https://github.com/varunsampath77-web/Portsentry-portal.git)
