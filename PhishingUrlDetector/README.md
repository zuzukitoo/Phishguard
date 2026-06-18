1. Project Title
Phishing URL Detector
2. Description
This project detects phishing URLs using rule-based analysis and simple ML logic.
3. Features
URL scanning
Risk score
Phishing detection
WHOIS analysis
4. How to Run
cd backend
uvicorn main:app --reload
5. Tech Stack
Python
FastAPI
HTML/JS
6. Example
Input: http://fake-paypal-login.com  
Output: PHISHING (Risk 85%)