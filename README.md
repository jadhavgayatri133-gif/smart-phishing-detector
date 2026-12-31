# smart-phishing-detector
# 🛡️ Smart Phishing Detector

A Streamlit web app that checks whether a website link is safe or a likely phishing link, using a machine learning model, live website checks and threat intelligence.

## Features

- **Single URL check** with a result, confidence score and top reasons
- **Batch scan** of URLs from a CSV file, with downloadable results
- **Live checks:** domain age, DNS record, SSL certificate, favicon, redirects and iframes
- **Brand impersonation check** that can override the model's result
- **Threat intelligence** verification, including the OpenPhish feed
- **Check history and statistics** stored in SQLite
- **English and Hindi** interface

## Tech Stack

Python, Streamlit, scikit-learn, pandas, SQLite, Requests, BeautifulSoup, python-whois, dnspython

## How It Works

1. The URL is validated and cleaned.
2. Features are extracted from the URL and live checks.
3. The trained model predicts Safe or Phishing.
4. Brand and threat intelligence checks are applied.
5. The app shows the result with reasons.

## Run Locally

```bash
git clone https://github.com/jadhavgayatri133-gif/smart-phishing-detector.git
cd smart-phishing-detector
pip install -r requirements.txt
streamlit run app.py
```

## Project Structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit application |
| `phishing_model.pkl` | Trained model |
| `feature_columns.pkl` | Feature names used by the model |
| `requirements.txt` | Dependencies |

## Limitations

The result is a prediction and can be wrong. Do not rely on it alone before entering passwords or payment details.

## Future Scope

- Publish model accuracy, precision and recall
- Add automated tests
- Build a browser extension

## Author

**Gayatri Jadhav**, Computer Engineering student, SVIT Sinnar
