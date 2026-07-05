# 🛡️URL Analyzer

A simple Python-based command-line tool that analyzes URLs and identifies potentially malicious websites using heuristic security checks.

## 📌 Features

- 🔒 Detects HTTP instead of HTTPS
- 🌐 Detects IP addresses used as domains
- ⚠️ Identifies suspicious keywords
- 🌍 Detects suspicious domain extensions (TLDs)
- 🔗 Detects URL shortening services
- 📏 Checks for unusually long URLs
- 📌 Detects excessive subdomains and hyphens
- 🔢 Detects excessive numeric characters
- 📊 Generates a Risk Score (0–100)
- 🚨 Classifies URLs as **SAFE**, **MEDIUM**, or **HIGH** risk
- 💡 Provides security recommendations

---

## 📂 Project Structure

```
URL-analyzer/
│── main.py
│── analyzer.py
└── .gitignore
```

---

## 🚀 Getting Started

### Clone the repository

```bash
git clone https://github.com/mowlishwar07/URL-analyzer.git
```

### Navigate to the project

```bash
cd URL-analyzer
```

### Run the application

```bash
python main.py
```

---

## 💻 Example Output

```
==================================================
         URL ANALYZER
==================================================

1. Analyze URL
2. Exit

Enter your choice: 1

Enter URL:
http://paypal-login-secure.xyz/login

==================================================
ANALYSIS REPORT
==================================================

Risk Score   : 75/100

Threat Level : HIGH

Reasons

• Uses HTTP instead of HTTPS
• Suspicious keyword detected: paypal
• Suspicious keyword detected: login
• Suspicious domain extension: .xyz

Recommendation

Avoid visiting this URL.

==================================================
```

---

## 🛠️ Technologies Used

- Python 3
- Regular Expressions (Regex)
- urllib.parse
- Command Line Interface (CLI)

---

## 🔮 Future Enhancements

- VirusTotal API Integration
- Google Safe Browsing API
- Export reports to PDF
- Batch URL analysis
- Scan history
- Machine Learning-based URL classification

---

## 👨‍💻 Author

**Mowlishwar T**

---

## ⭐ Support

If you found this project useful, consider giving it a ⭐ on GitHub!
