# Phishing URL Guard

A Phishing URL Detection project built with Python, Flask, Machine Learning (MLPClassifier), and a Chrome Extension.

## Features
- Single URL Scan: Checks if a website link is Safe or Phishing with probability score and reasons.
- SMS / Message Scan: Extracts links from text messages and scans them.
- Batch CSV Scan: Scans multiple URLs from a CSV file and downloads results.
- Recent Scan History: Shows the last 10 scanned URLs in the web interface.
- Chrome Extension: Shows real-time phishing/safe warnings on web pages.

## Project Folders
- src/ : Python code (features.py, train.py, predict.py, api.py)
- extension/ : Chrome extension files
- models/ : Trained ML model (phishing_model.joblib)
- data/ : Dataset and sample CSV files

## How to Run
1. Activate virtual environment:
   venv\Scripts\activate
2. Install required libraries:
   pip install -r requirements.txt
3. Run the Flask server:
   python src/api.py
4. Open browser and go to:
   http://127.0.0.1:5000/

## How to Load Chrome Extension
1. Open chrome://extensions/ in Google Chrome.
2. Turn ON Developer mode.
3. Click "Load unpacked" and select the "extension" folder.