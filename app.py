import streamlit as st
import pandas as pd
import pickle
import re
import socket
import ssl
import sqlite3
import time
from datetime import datetime
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor
import io
import cv2
import numpy as np

import whois
import dns.resolver
import requests
from bs4 import BeautifulSoup

# ================== PAGE CONFIG ==================
st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="centered"
)

# ================== ADMIN PASSWORD (change this to your own) ==================
try:
    ADMIN_PASSWORD = st.secrets["ADMIN_PASSWORD"]
except Exception:
    ADMIN_PASSWORD = None

# ================== CUSTOM CSS ==================
# NOTE: har custom box ab explicit text `color` bhi set karta hai, taaki
# Streamlit ka light theme use karne par bhi text saaf dikhe (pehle sirf
# background color set tha, text color theme se aata tha — light theme mein
# dark background + dark text ban jata tha, isliye padhna mushkil hota tha).
st.markdown("""
<style>
    .title-text { font-size: 42px; font-weight: 800; text-align: center; color: #00d4ff; margin-bottom: 0px; }
    .subtitle-text { font-size: 16px; text-align: center; color: #9ca3af; margin-bottom: 20px; }
    .stTextInput input { border-radius: 10px; border: 2px solid #00d4ff; padding: 12px; font-size: 16px; }
    .stButton button { width: 100%; border-radius: 10px; background: linear-gradient(90deg, #00d4ff, #0072ff);
        color: white; font-weight: bold; font-size: 18px; padding: 12px; border: none; }
    .result-safe { background-color: #064e3b; border-left: 6px solid #10b981; padding: 20px; border-radius: 10px;
        font-size: 20px; font-weight: bold; color: #d1fae5; text-align: center; }
    .result-phishing { background-color: #7f1d1d; border-left: 6px solid #ef4444; padding: 20px; border-radius: 10px;
        font-size: 20px; font-weight: bold; color: #fecaca; text-align: center; }
    .reason-box { background-color: #1f2937; border-radius: 8px; padding: 12px 16px; margin-bottom: 8px;
        font-size: 15px; color: #f3f4f6 !important; }
    .verified-badge { background-color: #1e3a8a; border-left: 6px solid #3b82f6; padding: 10px 16px; border-radius: 8px;
        font-size: 14px; margin-top: 10px; color: #dbeafe !important; }
    .brand-alert { background-color: #78350f; border-left: 6px solid #f59e0b; padding: 12px 16px; border-radius: 8px;
        font-size: 15px; margin-top: 10px; margin-bottom: 10px; color: #fef3c7 !important; }
    .reason-box b, .verified-badge b, .brand-alert b { color: inherit; }
</style>
""", unsafe_allow_html=True)

# ================== TRANSLATIONS ==================
TEXT = {
    'en': {
        'title': "🛡️ Phishing URL Detector",
        'subtitle': "AI-powered tool to check whether a website link is safe or malicious",
        'lang_label': "🌐 Language",
        'stat_total': "📊 Total Checks",
        'stat_phishing': "⚠️ Phishing",
        'stat_safe': "✅ Safe",
        'stat_verified': "🔒 Threat-Intel Verified",
        'tab_single': "🔍 Single URL Check",
        'tab_batch': "📂 Batch Scan (CSV)",
        'url_input_label': "🔗 Enter a URL:",
        'url_placeholder': "e.g. example-login-verify.com",
        'check_button': "🔍 Check",
        'rate_limit': "⏳ Please wait — only one check every {n} seconds.",
        'empty_input': "Please enter a URL first!",
        'too_long': "This URL is too long — enter a valid URL.",
        'has_spaces': "URL cannot contain spaces — check your copy-paste.",
        'invalid_format': "This doesn't look like a valid URL/domain — check the format (e.g. example.com).",
        'checked_as': "ℹ️ Checked as:",
        'phishing_title': "⚠️ PHISHING DETECTED",
        'phishing_msg': "Do not click this link or enter any personal information!",
        'safe_title': "✅ SAFE / LEGITIMATE URL",
        'safe_msg': "This URL looks safe, but always stay cautious.",
        'check_time': "⏱️ Check complete in {t} seconds",
        'brand_alert': "🚨 Brand Impersonation Alert: This URL uses the name \"{brand}\" but doesn't match {brand}'s official domain ({domain}). This is a common phishing tactic (e.g. fake login pages on free hosting platforms).",
        'brand_override_note': "ℹ️ The model alone said '{label}' ({conf:.1f}%), but the brand-check rule overrode it.",
        'verified_confirmed': "🔒 Threat Intelligence Confirmed: According to {source}, this URL is {label} —",
        'verified_agree': "✅ matches our model",
        'verified_disagree': "⚠️ DIFFERS from our model",
        'why_heading': "#### 🧠 Why This Decision?",
        'no_signal': "No major suspicious signal was found.",
        'live_heading': "#### 🔍 Live Domain & Page Checks",
        'dns_found': "✅ Found", 'dns_not_found': "❌ Not Found",
        'ssl_valid': "✅ Valid", 'ssl_invalid': "❌ Invalid/None",
        'domain_age': "Domain Age", 'unknown': "Unknown", 'days': "days",
        'favicon_same': "✅ Same domain", 'favicon_diff': "⚠️ Different/None",
        'redirect_normal': "✅ Normal", 'redirect_some': "⚠️ Some", 'redirect_many': "❌ Many",
        'iframe_none': "✅ None", 'iframe_present': "⚠️ Present",
        'page_fetch_fail': "⚠️ Page content could not be fetched — Favicon/Redirect/Iframe kept neutral.",
        'features_expander': "🔎 See all features",
        'history_heading': "#### 🕘 Recent Checks (From Database — Permanent)",
        'clear_history_expander': "🔒 Clear History (Admin only)",
        'admin_password_label': "Enter admin password to clear history:",
        'admin_password_button': "🗑️ Confirm Delete",
        'admin_password_wrong': "❌ Incorrect password — history was NOT cleared.",
        'admin_password_success': "✅ History cleared.",
        'batch_intro': "Upload a CSV file with a column named **`url`** — all URLs will be checked at once.",
        'batch_upload': "Choose a CSV file",
        'batch_bad_csv': "⚠️ Could not read the CSV file. Check the format.",
        'batch_no_col': "⚠️ No 'url' column found in the CSV. Columns found:",
        'batch_found': "📋 Found {n} URLs (max 50 processed at once).",
        'batch_run': "🚀 Check All URLs",
        'batch_starting': "Starting...",
        'batch_progress': "{i}/{n} URLs checked...",
        'batch_done': "✅ Batch scan complete!",
        'batch_phishing_found': "⚠️ Phishing Found",
        'batch_safe_found': "✅ Safe Found",
        'batch_download': "📥 Download Results CSV",
        'error_generic': "⚠️ Something went wrong checking this URL. Try another URL.",
        'technical_detail': "Technical detail:",
        'footer': "Built with Random Forest (91.95%) — Hybrid ML + Rule-Based Brand Detection + Threat Intel | Seminar Project",
    },
    'hi': {
        'title': "🛡️ फिशिंग URL डिटेक्टर",
        'subtitle': "यह AI टूल बताता है कि कोई वेबसाइट लिंक सुरक्षित है या नुकसानदायक",
        'lang_label': "🌐 भाषा",
        'stat_total': "📊 कुल जांचें",
        'stat_phishing': "⚠️ फिशिंग",
        'stat_safe': "✅ सुरक्षित",
        'stat_verified': "🔒 थ्रेट-इंटेल पुष्टि",
        'tab_single': "🔍 एक URL जांचें",
        'tab_batch': "📂 बैच स्कैन (CSV)",
        'url_input_label': "🔗 URL डालें:",
        'url_placeholder': "जैसे example-login-verify.com",
        'check_button': "🔍 जांचें",
        'rate_limit': "⏳ थोड़ा रुकिए — हर {n} सेकंड में एक ही जांच करें।",
        'empty_input': "पहले कोई URL डालें!",
        'too_long': "यह URL बहुत लंबा है — कोई सही URL डालें।",
        'has_spaces': "URL में स्पेस नहीं होने चाहिए — कॉपी-पेस्ट सही से हुआ है या नहीं देखें।",
        'invalid_format': "यह सही URL/डोमेन नहीं लग रहा — फॉर्मेट जांचें (जैसे example.com)।",
        'checked_as': "ℹ️ इस रूप में जांचा गया:",
        'phishing_title': "⚠️ फिशिंग मिला",
        'phishing_msg': "इस लिंक पर क्लिक न करें और कोई भी व्यक्तिगत जानकारी न डालें!",
        'safe_title': "✅ सुरक्षित / असली URL",
        'safe_msg': "यह URL सुरक्षित लगता है, फिर भी हमेशा सतर्क रहें।",
        'check_time': "⏱️ जांच {t} सेकंड में पूरी हुई",
        'brand_alert': "🚨 ब्रांड नकल चेतावनी: यह URL \"{brand}\" नाम का उपयोग कर रहा है लेकिन {brand} के असली डोमेन ({domain}) से मेल नहीं खाता। यह एक आम फिशिंग तरीका है (जैसे मुफ्त होस्टिंग पर नकली लॉगिन पेज बनाना)।",
        'brand_override_note': "ℹ️ मॉडल ने अकेले '{label}' कहा था ({conf:.1f}%), लेकिन ब्रांड-जांच नियम ने इसे बदल दिया।",
        'verified_confirmed': "🔒 थ्रेट इंटेलिजेंस पुष्टि: {source} के अनुसार यह URL {label} है —",
        'verified_agree': "✅ हमारे मॉडल से मेल खाता है",
        'verified_disagree': "⚠️ हमारे मॉडल से अलग है",
        'why_heading': "#### 🧠 यह फैसला क्यों आया?",
        'no_signal': "कोई बड़ा संदिग्ध संकेत नहीं मिला।",
        'live_heading': "#### 🔍 लाइव डोमेन और पेज जांच",
        'dns_found': "✅ मिला", 'dns_not_found': "❌ नहीं मिला",
        'ssl_valid': "✅ मान्य", 'ssl_invalid': "❌ अमान्य/नहीं है",
        'domain_age': "डोमेन की उम्र", 'unknown': "अज्ञात", 'days': "दिन",
        'favicon_same': "✅ वही डोमेन", 'favicon_diff': "⚠️ अलग/नहीं है",
        'redirect_normal': "✅ सामान्य", 'redirect_some': "⚠️ कुछ", 'redirect_many': "❌ बहुत ज़्यादा",
        'iframe_none': "✅ नहीं है", 'iframe_present': "⚠️ मौजूद है",
        'page_fetch_fail': "⚠️ पेज कंटेंट लोड नहीं हो पाया — Favicon/Redirect/Iframe न्यूट्रल रखे गए।",
        'features_expander': "🔎 सभी फीचर्स देखें",
        'history_heading': "#### 🕘 हाल की जांचें (डेटाबेस से — स्थायी)",
        'clear_history_expander': "🔒 हिस्ट्री हटाएं (केवल एडमिन)",
        'admin_password_label': "हिस्ट्री हटाने के लिए एडमिन पासवर्ड डालें:",
        'admin_password_button': "🗑️ हटाना पक्का करें",
        'admin_password_wrong': "❌ गलत पासवर्ड — हिस्ट्री नहीं हटाई गई।",
        'admin_password_success': "✅ हिस्ट्री हटा दी गई।",
        'batch_intro': "एक CSV फाइल अपलोड करें जिसमें **`url`** नाम का कॉलम हो — सभी URLs एक साथ जांचे जाएंगे।",
        'batch_upload': "CSV फाइल चुनें",
        'batch_bad_csv': "⚠️ CSV फाइल पढ़ी नहीं जा सकी। फॉर्मेट जांचें।",
        'batch_no_col': "⚠️ CSV में 'url' नाम का कॉलम नहीं मिला। मिले कॉलम:",
        'batch_found': "📋 {n} URLs मिले (एक बार में अधिकतम 50 प्रोसेस होंगे)।",
        'batch_run': "🚀 सभी URLs जांचें",
        'batch_starting': "शुरू हो रहा है...",
        'batch_progress': "{i}/{n} URLs जांचे गए...",
        'batch_done': "✅ बैच स्कैन पूरा हुआ!",
        'batch_phishing_found': "⚠️ फिशिंग मिले",
        'batch_safe_found': "✅ सुरक्षित मिले",
        'batch_download': "📥 रिजल्ट्स CSV डाउनलोड करें",
        'error_generic': "⚠️ इस URL को जांचते समय कुछ गलत हो गया। दूसरा URL आज़माएं।",
        'technical_detail': "तकनीकी जानकारी:",
        'footer': "Random Forest (91.95%) से बना — हाइब्रिड ML + रूल-बेस्ड ब्रांड डिटेक्शन + थ्रेट इंटेल | सेमिनार प्रोजेक्ट",
    }
}

FEATURE_EXPLANATIONS = {
    'having_IP_Address': {
        'en': ("The URL uses a raw IP address instead of a domain name", "A domain name is used, not an IP address"),
        'hi': ("URL में डोमेन नाम की जगह सीधे IP एड्रेस का इस्तेमाल हुआ है", "डोमेन नाम इस्तेमाल हो रहा है, IP एड्रेस नहीं"),
    },
    'URL_Length': {
        'en': ("The URL is quite long, which can be suspicious", "The URL length is normal"),
        'hi': ("URL काफी लंबा है, जो संदिग्ध हो सकता है", "URL की लंबाई सामान्य है"),
    },
    'Shortining_Service': {
        'en': ("A URL-shortening service is used (the real link is hidden)", "No URL shortener is used"),
        'hi': ("कोई URL-shortening सर्विस इस्तेमाल हुई है (असली लिंक छुपा है)", "कोई URL शॉर्टनर इस्तेमाल नहीं हुआ"),
    },
    'having_At_Symbol': {
        'en': ("The URL contains an '@' symbol, which can trick browsers", "No suspicious '@' symbol found"),
        'hi': ("URL में '@' चिन्ह है, जो ब्राउज़र को धोखा दे सकता है", "कोई संदिग्ध '@' चिन्ह नहीं मिला"),
    },
    'double_slash_redirecting': {
        'en': ("'//' appears in the wrong place — a possible redirect trick", "URL structure looks normal"),
        'hi': ("URL में गलत जगह '//' है, जो रीडायरेक्ट ट्रिक हो सकता है", "URL संरचना सामान्य है"),
    },
    'Prefix_Suffix': {
        'en': ("The domain name contains a hyphen (e.g. 'paypal-secure')", "The domain name is clean, no hyphen trick"),
        'hi': ("डोमेन नाम में हाइफ़न (-) है (जैसे 'paypal-secure')", "डोमेन नाम साफ है, कोई हाइफ़न ट्रिक नहीं"),
    },
    'having_Sub_Domain': {
        'en': ("There are many subdomains, which can hide the real domain", "The subdomain structure is normal"),
        'hi': ("कई सबडोमेन हैं, जो असली डोमेन को छुपा सकते हैं", "सबडोमेन संरचना सामान्य है"),
    },
    'HTTPS_token': {
        'en': ("The word 'https' is inside the domain name itself (fake trust trick)", "No fake 'https' trick in the domain name"),
        'hi': ("डोमेन नाम के अंदर ही 'https' शब्द लिखा है (नकली भरोसा बनाने की कोशिश)", "डोमेन नाम में कोई नकली 'https' ट्रिक नहीं है"),
    },
    'DNSRecord': {
        'en': ("No DNS record found for this domain — it may not actually exist", "The domain's DNS record was found properly"),
        'hi': ("इस डोमेन का कोई DNS रिकॉर्ड नहीं मिला — डोमेन शायद असल में मौजूद ही नहीं है", "डोमेन का DNS रिकॉर्ड सही से मिला"),
    },
    'age_of_domain': {
        'en': ("The domain is very new (under 6 months) — phishing sites are often new", "The domain is fairly old, which builds trust"),
        'hi': ("डोमेन बहुत नया है (6 महीने से कम पुराना) — फिशिंग साइटें अक्सर नई होती हैं", "डोमेन काफी पुराना है, जो भरोसा बढ़ाता है"),
    },
    'SSLfinal_State': {
        'en': ("The website's SSL certificate is invalid or missing", "The SSL certificate is valid (secure connection)"),
        'hi': ("वेबसाइट का SSL सर्टिफिकेट अमान्य है या मिला ही नहीं", "SSL सर्टिफिकेट मान्य है (सुरक्षित कनेक्शन)"),
    },
    'Favicon': {
        'en': ("The site's icon (favicon) loads from a different domain", "The favicon loads from the same domain"),
        'hi': ("वेबसाइट का आइकन (favicon) किसी दूसरे डोमेन से लोड हो रहा है", "Favicon इसी डोमेन से लोड हो रहा है"),
    },
    'Redirect': {
        'en': ("This URL redirected quite a few times before reaching the final page", "The redirect count is normal"),
        'hi': ("यह URL अंतिम पेज तक पहुंचने में काफी बार रीडायरेक्ट हुआ", "रीडायरेक्ट की संख्या सामान्य है"),
    },
    'Iframe': {
        'en': ("The page uses a hidden iframe (a way to hide content)", "No suspicious iframe found"),
        'hi': ("पेज में छुपा हुआ iframe इस्तेमाल हो रहा है (कंटेंट छुपाने का तरीका)", "कोई संदिग्ध iframe नहीं मिला"),
    },
}

# ================== EXTRA TEXT + MARATHI ==================
TEXT['en'].update({'unsure_msg': "⚠️ UNSURE: some live checks failed. Do not enter passwords or OTPs.",
    'download_report': "📥 Download report", 'tab_msg': "💬 Message / QR", 'tab_report': "🚩 Report",
    'msg_label': "Paste an SMS or WhatsApp message:", 'qr_label': "Or upload a QR code image",
    'scan': "Scan", 'no_link': "No website link found.", 'scam_words': "Warning words found:",
    'report_label': "Which URL got a wrong result?", 'send': "Send report", 'thanks': "Report saved.",
    'brand_alert': "🚨 Likely FAKE: this URL looks like {brand} but is not in its official domain list ({domain})."})
TEXT['hi'].update({'unsure_msg': "⚠️ पक्का नहीं: कुछ जांच पूरी नहीं हुईं। पासवर्ड या OTP न डालें।"})
TEXT['mr'] = {**TEXT['en'], **{
    'title': "🛡️ फिशिंग URL डिटेक्टर", 'subtitle': "वेबसाइट लिंक सुरक्षित आहे का ते तपासा",
    'lang_label': "🌐 भाषा", 'stat_total': "📊 एकूण तपासण्या", 'stat_phishing': "⚠️ फिशिंग",
    'stat_safe': "✅ सुरक्षित", 'stat_verified': "🔒 थ्रेट-इंटेल पुष्टी",
    'tab_single': "🔍 एक URL तपासा", 'tab_batch': "📂 अनेक URL (CSV)", 'url_input_label': "🔗 URL टाका:",
    'check_button': "🔍 तपासा", 'empty_input': "आधी URL टाका!", 'checked_as': "ℹ️ असे तपासले:",
    'phishing_title': "⚠️ फिशिंग आढळले", 'phishing_msg': "या लिंकवर क्लिक करू नका आणि माहिती भरू नका!",
    'safe_title': "✅ सुरक्षित URL", 'safe_msg': "ही लिंक सुरक्षित वाटते, तरीही सावध राहा.",
    'unsure_msg': "⚠️ खात्री नाही: काही तपासण्या पूर्ण झाल्या नाहीत. पासवर्ड किंवा OTP टाकू नका.",
    'brand_alert': "🚨 कदाचित बनावट: ही URL {brand} सारखी दिसते पण अधिकृत डोमेन यादीत नाही ({domain}).",
    'why_heading': "#### 🧠 हा निर्णय का?", 'live_heading': "#### 🔍 लाइव्ह तपासणी",
    'tab_msg': "💬 मेसेज / QR", 'tab_report': "🚩 तक्रार", 'msg_label': "SMS किंवा WhatsApp मेसेज पेस्ट करा:",
    'qr_label': "किंवा QR कोडचा फोटो अपलोड करा", 'scan': "स्कॅन करा", 'no_link': "लिंक सापडली नाही.",
    'scam_words': "धोक्याचे शब्द:", 'report_label': "कोणत्या URL चा निकाल चुकला?",
    'send': "पाठवा", 'thanks': "तक्रार नोंदवली.", 'download_report': "📥 रिपोर्ट डाउनलोड करा"}}
for item in FEATURE_EXPLANATIONS.values():
    item.setdefault('mr', item['en'])
for key, text in {'SSLfinal_State': "SSL प्रमाणपत्र अवैध किंवा नाही", 'age_of_domain': "डोमेन खूप नवीन आहे",
                  'DNSRecord': "DNS रेकॉर्ड सापडला नाही", 'Redirect': "अनेक वेळा रीडायरेक्ट झाले",
                  'Prefix_Suffix': "डोमेन नावात हायफन (-) आहे"}.items():
    if key in FEATURE_EXPLANATIONS:
        FEATURE_EXPLANATIONS[key]['mr'] = (text, FEATURE_EXPLANATIONS[key]['en'][1])

BRAND_DOMAINS = {
    'facebook': ['facebook.com', 'fb.com'], 'instagram': ['instagram.com'], 'whatsapp': ['whatsapp.com'],
    'google': ['google.com', 'accounts.google.com'], 'gmail': ['gmail.com', 'google.com'],
    'paypal': ['paypal.com'], 'amazon': ['amazon.com', 'amazon.in'],
    'microsoft': ['microsoft.com', 'live.com', 'office.com'], 'apple': ['apple.com', 'icloud.com'],
    'netflix': ['netflix.com'], 'linkedin': ['linkedin.com'], 'twitter': ['twitter.com', 'x.com'],
    'sbi': ['sbi.co.in', 'onlinesbi.sbi'], 'hdfcbank': ['hdfcbank.com'], 'icicibank': ['icicibank.com'],
    'paytm': ['paytm.com'], 'flipkart': ['flipkart.com'],
}

# ================== DATABASE (SQLite) ==================
DB_PATH = 'phishing_checks.db'


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, url TEXT, result TEXT, confidence REAL,
            dns_found INTEGER, ssl_valid INTEGER, domain_age_days INTEGER,
            verified_label TEXT, verified_source TEXT, brand_override TEXT
        )
    ''')
    conn.commit()
    conn.close()


def insert_check(url, result, confidence, dns_found, ssl_valid, domain_age_days,
                  verified_label=None, verified_source=None, brand_override=None):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        'INSERT INTO checks (timestamp, url, result, confidence, dns_found, ssl_valid, '
        'domain_age_days, verified_label, verified_source, brand_override) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), url, result, confidence,
         int(bool(dns_found)), int(bool(ssl_valid)), domain_age_days if domain_age_days is not None else -1,
         verified_label, verified_source, brand_override)
    )
    conn.commit()
    conn.close()


def get_recent_checks(limit=20):
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query(
        f'SELECT timestamp AS Time, url AS URL, result AS Result, '
        f'brand_override AS Brand, confidence AS Confidence FROM checks ORDER BY id DESC LIMIT {limit}', conn
    )
    conn.close()
    if not df.empty:
        df['Confidence'] = df['Confidence'].apply(lambda x: f"{x:.1f}%")
        df['Brand'] = df['Brand'].fillna('—')
    return df


def get_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(*), SUM(CASE WHEN result="Phishing" THEN 1 ELSE 0 END), '
              'SUM(CASE WHEN result="Safe" THEN 1 ELSE 0 END), '
              'SUM(CASE WHEN verified_label IS NOT NULL THEN 1 ELSE 0 END) FROM checks')
    total, phishing, safe, verified = c.fetchone()
    conn.close()
    return total or 0, phishing or 0, safe or 0, verified or 0


def clear_history():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('DELETE FROM checks')
    conn.commit()
    conn.close()


init_db()

# ================== LANGUAGE SELECTOR ==================
if 'lang' not in st.session_state:
    st.session_state.lang = 'en'

LANGS = {'English': 'en', 'हिन्दी': 'hi', 'मराठी': 'mr'}
lang_choice = st.selectbox(
    "🌐 Language / भाषा", list(LANGS),
    index=list(LANGS.values()).index(st.session_state.lang),
    label_visibility="collapsed"
)
if LANGS[lang_choice] != st.session_state.lang:
    st.session_state.lang = LANGS[lang_choice]
    st.rerun()
L = st.session_state.lang
t = TEXT[L]

# ================== HEADER ==================
st.markdown(f'<p class="title-text">{t["title"]}</p>', unsafe_allow_html=True)
st.markdown(f'<p class="subtitle-text">{t["subtitle"]}</p>', unsafe_allow_html=True)

# ================== LOAD MODEL ==================
@st.cache_resource
def load_model():
    with open('phishing_model.pkl', 'rb') as f:
        model = pickle.load(f)
    with open('feature_columns.pkl', 'rb') as f:
        columns = pickle.load(f)
    return model, columns

try:
    model, feature_columns = load_model()
except FileNotFoundError:
    st.error("⚠️ Model files not found. / मॉडल फाइलें नहीं मिलीं।")
    st.stop()

SHORTENING_SERVICES = r"bit\.ly|goo\.gl|shorte\.st|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|" \
    r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|" \
    r"short\.to|budurl\.com|ping\.fm|post\.ly|just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us"

CACHE_TTL = 60
MIN_SECONDS_BETWEEN_CHECKS = 2


BRAND_DOMAINS.update({
    'yahoo': ['yahoo.com', 'yahoo.co.in', 'yahoo.in'], 'youtube': ['youtube.com'],
    'outlook': ['outlook.com', 'live.com'], 'snapchat': ['snapchat.com'],
    'telegram': ['telegram.org'], 'reddit': ['reddit.com'], 'dropbox': ['dropbox.com'],
    'adobe': ['adobe.com'], 'spotify': ['spotify.com'], 'ebay': ['ebay.com'],
    'walmart': ['walmart.com'], 'myntra': ['myntra.com'], 'meesho': ['meesho.com'],
    'snapdeal': ['snapdeal.com'], 'zomato': ['zomato.com'], 'swiggy': ['swiggy.com'],
    'phonepe': ['phonepe.com'], 'irctc': ['irctc.co.in'],
    'axisbank': ['axisbank.com', 'axis.bank.in'], 'kotak': ['kotak.com', 'kotak.bank.in'],
    'sbi': ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in'],
})
# real websites that only look similar to a brand
SAFE_DOMAINS = ['apply.com', 'mail.com', 'microsoftonline.com']
LOOKALIKES = str.maketrans({'0': 'o', '1': 'l', '3': 'e', '5': 's'})


def one_letter_off(a, b):
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i+1:] == b[i+1:] or a[i+1:] == b[i:] or a[i:] == b[i+1:]


def letters_swapped(a, b):
    return len(a) == len(b) and any(
        a[:i] + a[i+1] + a[i] + a[i+2:] == b for i in range(len(a) - 1))


def check_brand_impersonation(url, clean_domain):
    domain = clean_domain.lower()
    official = SAFE_DOMAINS + [d for ds in BRAND_DOMAINS.values() for d in ds]
    if any(domain == d or domain.endswith('.' + d) for d in official):
        return None
    words = re.split(r'[.\-]', domain)
    for brand in BRAND_DOMAINS:
        if brand in url.lower():
            return brand
        for word in words:
            fixed = word.translate(LOOKALIKES).replace('rn', 'm').replace('vv', 'w')
            if fixed == brand:
                return brand
            if len(brand) >= 4 and (one_letter_off(word, brand) or letters_swapped(word, brand)):
                return brand
            # spelling mistake inside a joined name, e.g. "mymicrosftlogin"
            n = len(brand)
            if n >= 6 and any(one_letter_off(word[i:i+k], brand) or letters_swapped(word[i:i+k], brand)
                              for k in (n - 1, n, n + 1) for i in range(len(word) - k + 1)):
                return brand
    return None


@st.cache_data(ttl=3600, show_spinner=False)
def fetch_openphish_feed():
    try:
        resp = requests.get("https://openphish.com/feed.txt", timeout=6)
        if resp.status_code == 200:
            return set(line.strip() for line in resp.text.splitlines() if line.strip())
        return set()
    except Exception:
        return set()


def check_threat_intel(url, clean_domain):
    def key(u):
        x = urlparse(u)
        return ((x.hostname or '').removeprefix('www.'), x.path.rstrip('/'), x.query)

    host, path, query = key(url)
    for entry in fetch_openphish_feed():
        e_host, e_path, e_query = key(entry)
        # same link, or the feed lists the whole website
        if host == e_host and ((path, query) == (e_path, e_query) or (not e_path and not e_query)):
            return "Phishing", "OpenPhish"
    return None, None


def validate_and_clean_url(raw_input):
    text = raw_input.strip()
    if not text:
        return None, t['empty_input']
    if len(text) > 2000:
        return None, t['too_long']
    if ' ' in text:
        return None, t['has_spaces']
    if not re.match(r'^https?://', text, re.IGNORECASE):
        text = 'http://' + text
    domain_part = text.split('//')[-1].split('/')[0].split('@')[-1].split(':')[0]
    is_ip = re.match(r'^(\d{1,3}\.){3}\d{1,3}$', domain_part)
    if not is_ip and '.' not in domain_part:
        return None, t['invalid_format']
    return text, None


def get_domain_age_days(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation is None:
            return None
        return (datetime.now() - creation).days
    except Exception:
        return None


def check_dns_record(domain):
    try:
        dns.resolver.resolve(domain, 'A')
        return True
    except Exception:
        try:
            socket.gethostbyname(domain)
            return True
        except Exception:
            return False


def check_ssl_valid(domain, timeout=4):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                return ssock.getpeercert() is not None
    except Exception:
        return False


def fetch_page(url, timeout=5):
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Phishing-Detector-Seminar-Project)'}
        return requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
    except Exception:
        return None


def check_favicon(resp, base_domain):
    if resp is None:
        return 1
    try:
        soup = BeautifulSoup(resp.text, 'html.parser')
        icon_link = soup.find('link', rel=lambda x: x and 'icon' in x.lower())
        if icon_link and icon_link.get('href'):
            favicon_url = urljoin(resp.url, icon_link['href'])
            favicon_domain = urlparse(favicon_url).netloc
            return -1 if favicon_domain and base_domain not in favicon_domain else 1
        return 1
    except Exception:
        return 1


def check_redirect(resp):
    if resp is None:
        return 1
    count = len(resp.history)
    if count <= 1:
        return 1
    elif count < 4:
        return 0
    else:
        return -1


def check_iframe(resp):
    if resp is None:
        return 1
    try:
        soup = BeautifulSoup(resp.text, 'html.parser')
        return -1 if soup.find_all('iframe') else 1
    except Exception:
        return 1


@st.cache_data(ttl=CACHE_TTL, show_spinner=False)
def run_live_checks(url, clean_domain):
    with ThreadPoolExecutor(max_workers=2) as executor:
        dns_future = executor.submit(check_dns_record, clean_domain)
        age_future = executor.submit(get_domain_age_days, clean_domain)
        dns_ok = dns_future.result()
        age_days = age_future.result()

    ssl_ok = False
    resp = None
    if dns_ok:
        with ThreadPoolExecutor(max_workers=2) as executor:
            ssl_future = executor.submit(check_ssl_valid, clean_domain)
            page_future = executor.submit(fetch_page, url)
            ssl_ok = ssl_future.result()
            resp = page_future.result()

    return {
        'dns_ok': dns_ok, 'age_days': age_days, 'ssl_ok': ssl_ok,
        'favicon': check_favicon(resp, clean_domain), 'redirect': check_redirect(resp),
        'iframe': check_iframe(resp), 'page_fetched': resp is not None
    }


def extract_features(url):
    f = {}
    f['having_IP_Address'] = -1 if re.search(r'(\d{1,3}\.){3}\d{1,3}', url) else 1
    length = len(url)
    f['URL_Length'] = 1 if length < 54 else (0 if length <= 75 else -1)
    f['Shortining_Service'] = -1 if re.search(SHORTENING_SERVICES, url) else 1
    f['having_At_Symbol'] = -1 if '@' in url else 1
    f['double_slash_redirecting'] = -1 if url.rfind('//') > 7 else 1

    domain_part = url.split('//')[-1].split('/')[0].split('@')[-1]
    clean_domain = domain_part.split(':')[0]
    f['Prefix_Suffix'] = -1 if '-' in domain_part else 1

    dots = domain_part.count('.')
    f['having_Sub_Domain'] = 1 if dots == 1 else (0 if dots == 2 else -1)
    f['HTTPS_token'] = -1 if 'https' in domain_part.lower() else 1
    f['port'] = 1
    f['Abnormal_URL'] = 1

    live_info = run_live_checks(url, clean_domain)
    f['DNSRecord'] = 1 if live_info['dns_ok'] else -1
    f['age_of_domain'] = 1 if (live_info['age_days'] is not None and live_info['age_days'] >= 180) else -1
    f['SSLfinal_State'] = 1 if live_info['ssl_ok'] else -1
    f['Favicon'] = live_info['favicon']
    f['Redirect'] = live_info['redirect']
    f['Iframe'] = live_info['iframe']

    row = {col: f.get(col, 1) for col in feature_columns}
    return pd.DataFrame([row]), live_info, f, clean_domain


def get_top_reasons(feature_values, live_info_age, top_n=4):
    importances = model.feature_importances_
    scored = []
    for i, col in enumerate(feature_columns):
        val = feature_values.get(col, 1)
        if val != 1:
            scored.append((col, importances[i]))
    scored.sort(key=lambda x: x[1], reverse=True)
    top = scored[:top_n]
    reasons = []
    for col, importance in top:
        if col in FEATURE_EXPLANATIONS and not (col == 'age_of_domain' and live_info_age is None):
            suspicious_text, _ = FEATURE_EXPLANATIONS[col][L]
            reasons.append(suspicious_text)
    if not reasons:
        idx_sorted = sorted(range(len(feature_columns)), key=lambda i: importances[i], reverse=True)[:top_n]
        for i in idx_sorted:
            col = feature_columns[i]
            if col in FEATURE_EXPLANATIONS:
                _, safe_text = FEATURE_EXPLANATIONS[col][L]
                reasons.append(safe_text)
    return reasons


def predict_url(clean_url):
    features_df, live_info, feature_values, clean_domain = extract_features(clean_url)
    prediction = model.predict(features_df)[0]
    probability = model.predict_proba(features_df)[0]
    classes = list(model.classes_)
    phishing_idx = classes.index(-1)
    legit_idx = classes.index(1)
    model_confidence = probability[phishing_idx] * 100 if prediction == -1 else probability[legit_idx] * 100
    model_label = "Phishing" if prediction == -1 else "Safe"
    reasons = get_top_reasons(feature_values, live_info['age_days'])
    verified_label, verified_source = check_threat_intel(clean_url, clean_domain)
    brand = check_brand_impersonation(clean_url, clean_domain)

    final_label, final_confidence = model_label, model_confidence
    if verified_label == "Phishing":
        final_label, final_confidence = "Phishing", 99.0
    elif brand:
        final_label, final_confidence = "Phishing", max(model_confidence, 85.0)
    elif final_label == "Safe" and not (live_info['ssl_ok'] and live_info['page_fetched']):
        final_label = "Unsure"

    return final_label, final_confidence, reasons, live_info, verified_label, verified_source, brand, model_label, model_confidence, features_df


# ================== SESSION STATE ==================
if 'last_check_time' not in st.session_state:
    st.session_state.last_check_time = 0

# ================== STYLE ==================
st.markdown("""<style>
.block-container {max-width: 760px; padding-top: 2.5rem;}
.stButton > button, .stDownloadButton > button {border-radius: 10px; border: 0; background: #1d4ed8; color: #fff; font-weight: 600; padding: .6rem 1.4rem;}
.stButton > button:hover, .stDownloadButton > button:hover {background: #1e40af; color: #fff;}
.stTextInput input {padding: .8rem; font-size: 1.05rem;}
[data-testid="stExpander"] summary {background: rgba(59,130,246,.14); border-radius: 10px; font-weight: 600; padding: .7rem 1rem;}
.result-safe, .result-phishing {font-size: 1.5rem; border-radius: 14px; padding: 1.4rem; text-align: center;}
</style>""", unsafe_allow_html=True)

# ================== PAGE SWITCH ==================
page = st.radio("Page", ["🔍 Checker", "🔐 Admin"], horizontal=True, label_visibility="collapsed")

if page == "🔐 Admin":
    pwd = st.text_input("Admin password", type="password")
    if not ADMIN_PASSWORD or pwd != ADMIN_PASSWORD:
        if pwd:
            st.error(t['admin_password_wrong'])
        st.stop()
    dash, history, reports, accuracy = st.tabs(["📊 Dashboard", "🕘 Recent checks", "🚩 Reports", "🎯 Accuracy"])
    with accuracy:
        st.write("Upload a CSV with columns url and label (safe or phishing). First 100 rows are tested.")
        test_file = st.file_uploader("Test CSV", type=['csv'])
        if test_file is not None and st.button("Run test"):
            data = pd.read_csv(test_file).head(100)
            data.columns = [c.strip().lower() for c in data.columns]
            if not {'url', 'label'} <= set(data.columns):
                st.error("The CSV needs url and label columns.")
                st.stop()
            rows = []
            with st.spinner("Testing..."):
                for raw, label in zip(data['url'].astype(str), data['label'].astype(str)):
                    url, error = validate_and_clean_url(raw)
                    actual = label.strip().lower()
                    if error or actual not in ('safe', 'phishing'):
                        continue
                    try:
                        result = predict_url(url)
                    except Exception:
                        continue
                    # threat feed left out, so this measures the model and brand rule
                    guess = 'phishing' if result[6] or result[7] == 'Phishing' else 'safe'
                    rows.append({'url': url, 'actual': actual, 'predicted': guess})
            if rows:
                r = pd.DataFrame(rows)
                hit = ((r.actual == 'phishing') & (r.predicted == 'phishing')).sum()
                said = (r.predicted == 'phishing').sum()
                real = (r.actual == 'phishing').sum()
                m1, m2, m3 = st.columns(3)
                m1.metric("Accuracy", f"{(r.actual == r.predicted).mean():.1%}")
                m2.metric("Precision", f"{hit / said:.1%}" if said else "-")
                m3.metric("Recall", f"{hit / real:.1%}" if real else "-")
                st.caption(f"{len(r)} of {len(data)} rows tested. Wrong results are listed below.")
                st.dataframe(r[r.actual != r.predicted], hide_index=True)
    with dash:
        total_checks, total_phishing, total_safe, total_verified = get_stats()
        s1, s2, s3, s4 = st.columns(4)
        s1.metric(t['stat_total'], total_checks)
        s2.metric(t['stat_phishing'], total_phishing)
        s3.metric(t['stat_safe'], total_safe)
        s4.metric(t['stat_verified'], total_verified)
    with history:
        hist_df = get_recent_checks(50)
        st.dataframe(hist_df, hide_index=True)
        sure = st.checkbox("I want to delete all history")
        if st.button("🗑️ Delete history", disabled=not sure):
            clear_history()
            st.rerun()
    with reports:
        conn = sqlite3.connect(DB_PATH)
        conn.execute('CREATE TABLE IF NOT EXISTS reports (url TEXT, created TEXT)')
        st.dataframe(pd.read_sql_query('SELECT * FROM reports', conn), hide_index=True)
        conn.close()
    st.stop()

# ================== TABS ==================
tab1, tab2, tab3, tab4 = st.tabs([t['tab_single'], t['tab_batch'], t['tab_msg'], t['tab_report']])

# ---------------------------------------------------------------
# TAB 1: SINGLE URL CHECK
# ---------------------------------------------------------------
with tab1:
    url_input = st.text_input(t['url_input_label'], placeholder=t['url_placeholder'])

    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        check_button = st.button(t['check_button'])

    if check_button:
        now = time.time()
        if now - st.session_state.last_check_time < MIN_SECONDS_BETWEEN_CHECKS:
            st.warning(t['rate_limit'].format(n=MIN_SECONDS_BETWEEN_CHECKS))
            st.stop()
        st.session_state.last_check_time = now

        clean_url, error = validate_and_clean_url(url_input)
        if error:
            st.warning(f"⚠️ {error}")
            st.stop()

        try:
            start_time = time.time()
            with st.spinner("..."):
                (final_label, final_confidence, reasons, live_info, verified_label,
                 verified_source, brand, model_label, model_confidence, features_df) = predict_url(clean_url)
            elapsed = time.time() - start_time

            st.markdown("---")
            if clean_url != url_input.strip():
                st.caption(f"{t['checked_as']} `{clean_url}`")

            if final_label == "Phishing":
                st.markdown(f'<div class="result-phishing">{t["phishing_title"]}<br>{final_confidence:.1f}%</div>', unsafe_allow_html=True)
                st.error(t['phishing_msg'])
            elif final_label == "Unsure":
                st.warning(t['unsure_msg'])
            else:
                st.markdown(f'<div class="result-safe">{t["safe_title"]}<br>{final_confidence:.1f}%</div>', unsafe_allow_html=True)
                st.success(t['safe_msg'])

            st.caption(t['check_time'].format(t=f"{elapsed:.1f}"))

            if brand:
                st.markdown(f'<div class="brand-alert">{t["brand_alert"].format(brand=brand, domain=clean_url)}</div>', unsafe_allow_html=True)
                if model_label != final_label:
                    st.caption(t['brand_override_note'].format(label=model_label, conf=model_confidence))

            if verified_label:
                agree_text = t['verified_agree'] if verified_label == model_label else t['verified_disagree']
                st.markdown(
                    f'<div class="verified-badge">{t["verified_confirmed"].format(source=verified_source, label=verified_label)} {agree_text}</div>',
                    unsafe_allow_html=True
                )

            insert_check(clean_url, final_label, final_confidence, live_info['dns_ok'], live_info['ssl_ok'],
                         live_info['age_days'], verified_label, verified_source, brand)

            report = (f"URL: {clean_url}\nResult: {final_label}\nModel confidence: {model_confidence:.1f}%\n"
                      f"Brand warning: {brand or '-'}\n" + "\n".join(reasons))
            st.download_button(t['download_report'], report, file_name="url_report.txt", on_click="ignore")

            with st.expander("🧠 " + t['why_heading'].replace('#', '').replace('🧠', '').strip()):
                for r in reasons or [t['no_signal']]:
                    st.markdown(f'<div class="reason-box">• {r}</div>', unsafe_allow_html=True)

            with st.expander("🔍 " + t['live_heading'].replace('#', '').replace('🔍', '').strip()):
                c1, c2, c3 = st.columns(3)
                c1.metric("DNS", t['dns_found'] if live_info['dns_ok'] else t['dns_not_found'])
                c2.metric(t['domain_age'], f"{live_info['age_days']} {t['days']}" if live_info['age_days'] else t['unknown'])
                c3.metric("SSL", t['ssl_valid'] if live_info['ssl_ok'] else t['ssl_invalid'])
                c4, c5, c6 = st.columns(3)
                c4.metric("Favicon", t['favicon_same'] if live_info['favicon'] == 1 else t['favicon_diff'])
                c5.metric("Redirect", t['redirect_normal'] if live_info['redirect'] == 1 else (t['redirect_some'] if live_info['redirect'] == 0 else t['redirect_many']))
                c6.metric("Iframe", t['iframe_none'] if live_info['iframe'] == 1 else t['iframe_present'])
                if not live_info['page_fetched']:
                    st.caption(t['page_fetch_fail'])

            with st.expander(t['features_expander']):
                st.dataframe(features_df.T.rename(columns={0: 'Value'}))

        except Exception as e:
            st.error(t['error_generic'])
            st.caption(f"{t['technical_detail']} {type(e).__name__}")

# ---------------------------------------------------------------
# TAB 2: BATCH SCAN
# ---------------------------------------------------------------
with tab2:
    st.markdown(t['batch_intro'])
    uploaded_csv = st.file_uploader(t['batch_upload'], type=['csv'])

    if uploaded_csv is not None:
        try:
            batch_df = pd.read_csv(uploaded_csv)
        except Exception:
            st.error(t['batch_bad_csv'])
            batch_df = None

        if batch_df is not None:
            url_col = next((c for c in batch_df.columns if c.strip().lower() == 'url'), None)
            if url_col is None:
                st.warning(f"{t['batch_no_col']} " + ", ".join(batch_df.columns))
            else:
                urls_to_check = batch_df[url_col].dropna().astype(str).tolist()[:50]
                st.info(t['batch_found'].format(n=len(urls_to_check)))

                if st.button(t['batch_run']):
                    results = []
                    progress = st.progress(0, text=t['batch_starting'])

                    for i, raw_url in enumerate(urls_to_check):
                        clean_url, error = validate_and_clean_url(raw_url)
                        if error:
                            results.append({'URL': raw_url, 'Result': 'Invalid', 'Confidence': '-', 'Brand': '-'})
                        else:
                            try:
                                (final_label, final_confidence, _, live_info, verified_label,
                                 verified_source, brand, *_ ) = predict_url(clean_url)
                                results.append({'URL': clean_url, 'Result': final_label,
                                                 'Confidence': f"{final_confidence:.1f}%", 'Brand': brand or '—'})
                                insert_check(clean_url, final_label, final_confidence, live_info['dns_ok'],
                                             live_info['ssl_ok'], live_info['age_days'], verified_label, verified_source, brand)
                            except Exception:
                                results.append({'URL': clean_url, 'Result': 'Error', 'Confidence': '-', 'Brand': '-'})

                        progress.progress((i + 1) / len(urls_to_check), text=t['batch_progress'].format(i=i+1, n=len(urls_to_check)))

                    progress.empty()
                    st.success(t['batch_done'])

                    results_df = pd.DataFrame(results)
                    st.dataframe(results_df, use_container_width=True, hide_index=True)

                    m1, m2 = st.columns(2)
                    m1.metric(t['batch_phishing_found'], (results_df['Result'] == 'Phishing').sum())
                    m2.metric(t['batch_safe_found'], (results_df['Result'] == 'Safe').sum())

                    csv_buffer = io.StringIO()
                    results_df.to_csv(csv_buffer, index=False)
                    st.download_button(t['batch_download'], data=csv_buffer.getvalue(),
                                        file_name="phishing_scan_results.csv", mime="text/csv")

# ================== FOOTER ==================
st.markdown("---")
st.markdown(f"<p style='text-align:center; color:#6b7280; font-size:13px;'>{t['footer']}</p>", unsafe_allow_html=True)

# ---------------------------------------------------------------
# TAB 3: MESSAGE AND QR CHECK
# ---------------------------------------------------------------
with tab3:
    message = st.text_area(t['msg_label'])
    qr_file = st.file_uploader(t['qr_label'], type=['png', 'jpg', 'jpeg'])
    if st.button(t['scan']):
        if qr_file is not None:
            img = cv2.imdecode(np.frombuffer(qr_file.getvalue(), np.uint8), cv2.IMREAD_COLOR)
            if img is not None:
                message += " " + cv2.QRCodeDetector().detectAndDecode(img)[0]
        found = [w for w in ['urgent', 'otp', 'kyc', 'blocked', 'lottery', 'prize', 'verify']
                 if re.search(rf'\b{w}\b', message.lower())]
        if found:
            st.warning(f"{t['scam_words']} {', '.join(found)}")
        links = re.findall(r'(?<![@\w])(?:https?://)?(?:[\w-]+\.)+[a-zA-Z]{2,}(?:/\S*)?', message)
        if not links:
            st.info(t['no_link'])
        for link in links[:5]:
            url, error = validate_and_clean_url(link.rstrip('.,)'))
            if error:
                st.warning(f"{link}: {error}")
                continue
            try:
                label, _, _, _, _, _, brand, *_ = predict_url(url)
                st.write(f"`{url}` → **{label}**" + (f" ({brand}?)" if brand else ""))
            except Exception:
                st.error(t['error_generic'])

# ---------------------------------------------------------------
# TAB 4: REPORT A WRONG RESULT
# ---------------------------------------------------------------
with tab4:
    conn = sqlite3.connect(DB_PATH)
    conn.execute('CREATE TABLE IF NOT EXISTS reports (url TEXT, created TEXT)')
    wrong = st.text_input(t['report_label'])
    if st.button(t['send']) and wrong.strip():
        conn.execute('INSERT INTO reports VALUES (?, ?)', (wrong.strip()[:500], str(datetime.now())))
        conn.commit()
        st.success(t['thanks'])
    conn.close()
