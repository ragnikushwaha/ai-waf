# AI-Powered Web Application Firewall (WAF)

A production-ready WAF that uses Machine Learning (Logistic Regression with character n-gram features) to detect and block malicious HTTP requests including SQL Injection, XSS, Path Traversal, and Command Injection attacks. Includes a real-time monitoring dashboard with traffic analytics.

## Features

- **AI-Based Detection**: ML model trained on 50+ malicious/benign request patterns
- **Real-time Blocking**: Analyzes every request before it reaches your application
- **Interactive Dashboard**: Live metrics, traffic trends, and attack visualization
- **Comprehensive Logging**: SQLite database with full request/response logging
- **High Accuracy**: TF-IDF vectorization with character n-grams (2-5) + Logistic Regression

## Installation

```bash
# Clone or create project directory
mkdir ai-waf && cd ai-waf

# Create virtual environment (Python 3.12+ recommended)
python3.12 -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# Run the WAF
python app.py
