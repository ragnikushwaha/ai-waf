import re
import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import os

MODEL_PATH = 'waf_model.joblib'
VECTORIZER_PATH = 'vectorizer.joblib'

# Training dataset: (request_string, label) 1=malicious, 0=benign
TRAINING_DATA = [
    # Benign examples
    ("GET /search?q=hello+world HTTP/1.1", 0),
    ("POST /login user=john&pass=secret123", 0),
    ("GET /products?id=42", 0),
    ("GET /about-us", 0),
    ("POST /submit name=Alice&message=Hi there", 0),
    ("GET /index.html", 0),
    ("GET /api/users?page=2&limit=10", 0),
    ("POST /comment comment=Great article!", 0),
    ("GET /download?file=report.pdf", 0),
    ("GET /search?q=normal+search+query", 0),
    ("GET /category/electronics", 0),
    ("POST /upload filename=image.jpg", 0),
    ("GET /profile?id=12345", 0),
    ("GET /contact", 0),
    ("POST /feedback rating=5&text=good service", 0),
    
    # Malicious - SQL Injection
    ("GET /login?user=' OR '1'='1'&pass=anything", 1),
    ("GET /products?id=1; DROP TABLE users; --", 1),
    ("POST /login username=admin'--&password=x", 1),
    ("GET /search?q=' UNION SELECT username,password FROM users--", 1),
    ("GET /item?id=1' AND 1=(SELECT COUNT(*) FROM users); --", 1),
    ("POST /user id=1' OR '1'='1' /*", 1),
    ("GET /page?param=1' WAITFOR DELAY '0:0:5'--", 1),
    ("GET /profile?id=1' AND SLEEP(5)--", 1),
    ("POST /login name=admin' OR 1=1--", 1),
    ("GET /data?input=1' UNION SELECT null, version()--", 1),
    
    # Malicious - XSS
    ("GET /search?q=<script>alert('XSS')</script>", 1),
    ("POST /comment comment=<img src=x onerror=alert(1)>", 1),
    ("GET /profile?name=<svg/onload=alert(1)>", 1),
    ("POST /message msg=javascript:alert('XSS')", 1),
    ("GET /page?param=<body onload=alert('XSS')>", 1),
    ("GET /search?q=<iframe src='javascript:alert(1)'>", 1),
    ("POST /post content=<a href='javascript:alert(1)'>click</a>", 1),
    ("GET /api?callback=<script>alert(document.cookie)</script>", 1),
    
    # Malicious - Path Traversal
    ("GET /download?file=../../../etc/passwd", 1),
    ("GET /view?file=..\\windows\\win.ini", 1),
    ("POST /load path=....//....//....//etc/shadow", 1),
    ("GET /admin/..\\..\\..\\config.php", 1),
    
    # Malicious - Command Injection
    ("GET /ping?ip=127.0.0.1; cat /etc/passwd", 1),
    ("POST /exec cmd=| ls -la", 1),
    ("GET /tools?input=`id`", 1),
    ("GET /diagnostic?host=google.com && rm -rf /", 1),
    ("POST /test data=$(whoami)", 1),
]

def train_model():
    """Train the ML model on the predefined dataset"""
    texts = [item[0] for item in TRAINING_DATA]
    labels = [item[1] for item in TRAINING_DATA]
    
    vectorizer = TfidfVectorizer(
        analyzer='char_wb',
        ngram_range=(2, 5),
        max_features=5000,
        lowercase=True
    )
    
    model = LogisticRegression(
        C=1.0,
        class_weight='balanced',
        max_iter=1000,
        random_state=42
    )
    
    X = vectorizer.fit_transform(texts)
    model.fit(X, labels)
    
    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    
    accuracy = model.score(X, labels)
    print(f"[WAF] Model trained with accuracy: {accuracy:.2%}")
    
    return model, vectorizer

def load_or_train_model():
    """Load existing model or train a new one"""
    if os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            vectorizer = joblib.load(VECTORIZER_PATH)
            print("[WAF] Loaded pre-trained model")
            return model, vectorizer
        except Exception as e:
            print(f"[WAF] Error loading model: {e}, retraining...")
    
    return train_model()

class WAFEngine:
    def __init__(self):
        self.model, self.vectorizer = load_or_train_model()
        self.threshold = 0.7
    
    def extract_request_string(self, request_data):
        parts = []
        parts.append(f"{request_data.get('method', 'GET')} {request_data.get('path', '/')}")
        if request_data.get('query'):
            parts.append(request_data['query'])
        if request_data.get('body'):
            body = request_data['body'][:2000]
            parts.append(body)
        return ' '.join(parts)
    
    def predict(self, request_data):
        request_str = self.extract_request_string(request_data)
        if not request_str.strip():
            return False, 0.0
        
        X = self.vectorizer.transform([request_str])
        proba = self.model.predict_proba(X)[0]
        confidence = proba[1]
        is_malicious = confidence >= self.threshold
        return is_malicious, confidence

engine = WAFEngine()
