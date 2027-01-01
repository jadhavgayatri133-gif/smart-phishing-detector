🛡️ Smart Phishing Detector

A Streamlit web app that checks whether a website link is safe or a likely phishing link, using a machine learning model, live website checks and threat intelligence.

Features
Single URL check with a Safe, Phishing or Unsure result; details open on click
Brand spelling check for typos, swapped letters and look-alikes such as paypa1
Message and QR check for links and warning words
Batch scan of URLs from a CSV file
Live checks: DNS, domain age, SSL, favicon, redirects and iframes
OpenPhish threat feed verification
Downloadable report and wrong-result reporting
Admin page: dashboard, check history, reports and accuracy testing
English, Hindi and Marathi (partly translated)
Tech Stack

Python, Streamlit, scikit-learn, pandas, OpenCV, SQLite, Requests, BeautifulSoup, python-whois, dnspython

How It Works
The URL is validated and cleaned.
Features are extracted from the URL and live checks.
The trained model predicts Safe or Phishing.
Brand and threat intelligence checks are applied.
The app shows the result with reasons.
Run Locally
bash
git clone https://github.com/jadhavgayatri133-gif/smart-phishing-detector.git
cd smart-phishing-detector
pip install -r requirements.txt
streamlit run app.py

Use Python 3.13. For the Admin page, create .streamlit/secrets.toml with ADMIN_PASSWORD = "your-password".

Project Structure
File	Purpose
app.py	Streamlit application
phishing_model.pkl	Trained model
feature_columns.pkl	Feature names used by the model
requirements.txt	Dependencies
test_urls.csv	Small demo file, not an accuracy benchmark
Limitations

The result is a prediction and can be wrong. The spelling check covers only listed brands. Do not rely on it alone before entering passwords or payment details.

Future Scope
Publish accuracy on a larger test set
Add automated tests
Build a browser extension
Author

Gayatri Jadhav, Computer Engineering student, SVIT Sinnar
