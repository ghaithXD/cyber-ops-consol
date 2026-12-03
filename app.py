import base64
import hashlib
import re
import urllib.parse

from flask import Flask, render_template, request
from jinja2 import DictLoader

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 65536
app.jinja_env.autoescape = True
TEMPLATES = {}
app.jinja_loader = DictLoader(TEMPLATES)

def analyze_url_heuristics(url):
    if not url.startswith('http'): url = 'http://' + url
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return {"risk": "Invalid URL", "color": "#ffea00", "score": 0, "reasons": ["Check the URL format."]}
    domain = parsed.netloc.lower()
    score = 0; reasons = []
    if re.match(r'\d+\.\d+\.\d+\.\d+', domain): score += 3; reasons.append("🚨 IP address used instead of domain.")
    if '@' in parsed.netloc: score += 3; reasons.append("🚨 Contains '@' to trick users.")
    if parsed.scheme == 'http': score += 1; reasons.append("⚠️ Uses unencrypted HTTP connection.")
    if any(short in domain for short in ['bit.ly', 'goo.gl', 'tinyurl.com', 'is.gd']): score += 2; reasons.append("⚠️ Uses URL shortener.")
    if len(domain.replace('www.', '').split('.')) > 3: score += 2; reasons.append("⚠️ Too many subdomains.")
    if any(domain.endswith(tld) for tld in ['.xyz', '.top', '.club', '.tk', '.ml']): score += 2; reasons.append("⚠️ Suspicious Top Level Domain (TLD).")
    
    if score == 0: risk, color = "No listed indicators", "#00e676"
    elif score <= 2: risk, color = "SUSPICIOUS ⚠️", "#ffea00"
    else: risk, color = "Multiple risk indicators", "#ff1744"
    if not reasons: reasons.append("No listed URL indicators detected.")
    return {"score": score, "reasons": reasons, "risk": risk, "color": color, "domain": domain}

def ai_phishing_agent(text):
    score = 0; flags = []
    lower_text = text.lower()
    for word in ['urgent', 'password', 'bank', 'verify', 'account', 'login', 'click here', 'update', 'suspended', 'wallet', 'win']:
        if word in lower_text: score += 15; flags.append(f"Suspicious keyword: '{word}'")
    if re.search(r'http[s]?://[^\s]+', text): score += 20; flags.append("Contains embedded URLs/links")
    if "!" * 3 in text or "immediately" in lower_text: score += 10; flags.append("High sense of urgency detected")
    prob = min(score, 99)
    if prob > 60: risk, color = "High Risk", "#ff1744"
    elif prob > 30: risk, color = "Medium Risk", "#ffea00"
    else: risk, color = "Low Risk", "#00e676"
    return {"probability": prob, "risk_level": risk, "flags": flags if flags else ["No suspicious patterns detected."], "color": color}

# =================================================================

@app.get("/")
def home():
    return render_template("home_page")

@app.route("/url-scan", methods=["GET", "POST"])
def url_scan():
    url, result = "", None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = analyze_url_heuristics(url)
    return render_template("url_scan_template", url=url, result=result)

@app.route("/crypto-tool", methods=["GET", "POST"])
def crypto_tool():
    input_text, output_text, algo, mode, key = "", "", "base64", "encrypt", 3
    if request.method == "POST":
        input_text = request.form.get("input_text", "")
        algo = request.form.get("algo", "base64")
        mode = request.form.get("mode", "encrypt")
        key = request.form.get("key", 3)
        try:
            if algo == "caesar":
                k = int(key) % 26 if mode == 'encrypt' else -(int(key) % 26)
                output_text = "".join(chr((ord(c) - ord('A') + k) % 26 + ord('A')) if 'A'<=c<='Z' else chr((ord(c) - ord('a') + k) % 26 + ord('a')) if 'a'<=c<='z' else c for c in input_text)
            elif algo == "base64": 
                output_text = base64.b64encode(input_text.encode()).decode() if mode == "encrypt" else base64.b64decode(input_text.encode()).decode()
            elif algo == "md5": 
                output_text = hashlib.md5(input_text.encode()).hexdigest()
            elif algo == "sha256": 
                output_text = hashlib.sha256(input_text.encode()).hexdigest()
        except Exception as e: output_text = f"Error: {e}"
    return render_template("crypto_tool_template", input_text=input_text, output_text=output_text, algo=algo, mode=mode, key=key)

@app.route("/ai-agent", methods=["GET", "POST"])
def ai_agent():
    input_text, result = "", None
    if request.method == "POST":
        input_text = request.form.get("input_text", "").strip()
        if input_text:
            result = ai_phishing_agent(input_text)
    return render_template("ai_agent_template", input_text=input_text, result=result)
TEMPLATES['base_template'] = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% block title %}Cyberops.com{% endblock %}</title>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root { 
            --bg-color: #0b1121; --sidebar-bg: #111827; --card-bg: #1e293b;
            --text-main: #f8fafc; --text-muted: #94a3b8; --accent-green: #00e676;
            --border-color: #334155; --hover-bg: #1f2937;
        }
        
        * { box-sizing: border-box; }
        body { margin: 0; font-family: 'Poppins', sans-serif; background: var(--bg-color); color: var(--text-main); display: flex; height: 100vh; overflow: hidden; }
        
        /* Animations */
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
        @keyframes pulseGlow { 0% { box-shadow: 0 0 5px rgba(0, 230, 118, 0.2); } 50% { box-shadow: 0 0 20px rgba(0, 230, 118, 0.6); } 100% { box-shadow: 0 0 5px rgba(0, 230, 118, 0.2); } }

        .fade-in { animation: fadeIn 0.5s ease-out forwards; }
        
        /* Loader Overlay */
        #loader-overlay {
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(11, 17, 33, 0.85); backdrop-filter: blur(5px);
            display: none; justify-content: center; align-items: center; flex-direction: column;
            z-index: 9999;
        }
        .spinner {
            width: 60px; height: 60px; border: 5px solid var(--border-color);
            border-top: 5px solid var(--accent-green); border-radius: 50%;
            animation: spin 1s linear infinite, pulseGlow 2s infinite;
        }
        .loader-text { margin-top: 20px; font-family: monospace; color: var(--accent-green); font-size: 16px; letter-spacing: 2px;}

        /* Sidebar Styles */
        .sidebar { width: 260px; background: var(--sidebar-bg); border-right: 1px solid var(--border-color); display: flex; flex-direction: column; z-index: 100; }
        .sidebar-logo { padding: 25px 20px; font-size: 20px; font-weight: 800; color: var(--accent-green); text-shadow: 0 0 10px rgba(0, 230, 118, 0.4); display: flex; align-items: center; justify-content: center; gap: 10px; letter-spacing: 1.5px; text-transform: uppercase; border-bottom: 1px solid var(--border-color); }
        .nav-links { flex: 1; padding: 10px 0; overflow-y: auto; }
        .nav-category { color: #64748b; font-size: 11px; font-weight: 700; letter-spacing: 1px; text-transform: uppercase; padding: 15px 25px 5px 25px; margin-top: 5px; }
        .nav-links a { padding: 12px 25px; color: var(--text-muted); text-decoration: none; display: flex; align-items: center; gap: 15px; font-size: 14px; font-weight: 500; transition: all 0.2s; border-left: 3px solid transparent; }
        .nav-links a i { width: 20px; text-align: center; font-size: 16px; }
        .nav-links a:hover, .nav-links a.active { background: rgba(0, 230, 118, 0.05); color: var(--accent-green); border-left-color: var(--accent-green); }
        .sidebar-footer { padding: 20px; text-align: center; border-top: 1px solid var(--border-color); font-size: 12px; color: var(--text-muted); }
        .sidebar-footer strong { color: var(--text-main); font-weight: 600;}

        /* Main Content Styles */
        .main-content { flex: 1; overflow-y: auto; padding: 30px 40px; }
        .top-bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; padding-bottom: 20px; border-bottom: 1px solid var(--border-color); }
        .top-bar h1 { margin: 0; font-weight: 700; font-size: 24px; display: flex; align-items: center; gap: 10px; }
        .user-badge { background: rgba(0, 230, 118, 0.1); border: 1px solid var(--accent-green); padding: 8px 16px; border-radius: 20px; color: var(--accent-green); font-size: 13px; font-weight: 600; display: flex; align-items: center; gap: 8px; }

        /* Generic Forms/Containers */
        .container { background: var(--card-bg); padding: 30px; border-radius: 12px; border: 1px solid var(--border-color); max-width: 800px; margin-bottom: 20px; position: relative;}
        label { display: block; margin-bottom: 8px; font-weight: 500; color: var(--text-muted); font-size: 14px; margin-top: 20px; }
        input[type="text"], select { width: 100%; padding: 12px; background: #0b1120; border: 1px solid var(--border-color); border-radius: 8px; color: #fff; outline: none; transition: 0.3s; font-family: 'Poppins', sans-serif;}
        input:focus, select:focus { border-color: var(--accent-green); box-shadow: 0 0 8px rgba(0, 230, 118, 0.2);}
        button.action-btn { width: 100%; padding: 14px; margin-top: 25px; background: var(--accent-green); color: #000; border: none; border-radius: 8px; font-weight: 700; cursor: pointer; transition: 0.3s; text-transform: uppercase; letter-spacing: 1px;}
        button.action-btn:hover { background: #00c853; transform: translateY(-2px); box-shadow: 0 4px 12px rgba(0, 230, 118, 0.3);}
        
        /* Tables */
        table { width: 100%; border-collapse: collapse; margin-top: 20px; background: var(--card-bg); border-radius: 8px; overflow: hidden;}
        th, td { padding: 15px; text-align: left; border-bottom: 1px solid var(--border-color); font-size: 13px;}
        th { color: var(--accent-green); background: rgba(0, 230, 118, 0.05); font-weight: 600;}
        tr:hover td { background: var(--hover-bg); }

        /* Copy Button */
        .copy-btn { position: absolute; top: 15px; right: 15px; background: #334155; color: #fff; border: none; padding: 5px 10px; border-radius: 4px; cursor: pointer; font-size: 12px; transition: 0.2s; }
        .copy-btn:hover { background: var(--accent-green); color: #000; }

        ::-webkit-scrollbar { width: 8px; }
        ::-webkit-scrollbar-track { background: var(--bg-color); }
        ::-webkit-scrollbar-thumb { background: var(--border-color); border-radius: 4px; }
    @media(max-width:760px){body{display:block}.sidebar{position:static;width:auto;height:auto}.main-content{margin-left:0;width:auto;padding:16px}.sidebar-footer,.user-badge{display:none}.nav-links{display:flex;flex-wrap:wrap}.nav-category{display:none}}
    </style>
</head>
<body>

    <div id="loader-overlay">
        <div class="spinner"></div>
        <div class="loader-text" id="loader-msg">INITIALIZING MODULE...</div>
    </div>

    <div class="sidebar">
        <div class="sidebar-logo">
            <i class="fas fa-shield-halved"></i> Cyberops.com
        </div>
        <div class="nav-links">
            <a href="/"><i class="fas fa-chart-line"></i> Dashboard</a>
            
            
            <div class="nav-category">WEB & APP SEC</div>
            <a href="/url-scan"><i class="fas fa-link"></i> URL Analyzer</a>
            
            <div class="nav-category">UTILITIES</div>
            <a href="/crypto-tool"><i class="fas fa-lock"></i> Crypto Utils</a>
            <a href="/ai-agent"><i class="fas fa-robot"></i> Phishing Text Analyzer</a>
        </div>
        <div class="sidebar-footer">
            Built by <strong>Cyberops.com</strong>
        </div>
    </div>
    
    <div class="main-content">
        <div class="top-bar">
            <h1>{% block page_title %}{% endblock %}</h1>
            <div class="user-badge"><i class="fas fa-user"></i> Demo</div>
        </div>
        {% block content %}{% endblock %}
    </div>

    <script>
        // Set Active Nav Link
        document.addEventListener("DOMContentLoaded", function() {
            const currentPath = window.location.pathname;
            document.querySelectorAll('.nav-links a').forEach(link => { 
                if(link.getAttribute('href') === currentPath) link.classList.add('active'); 
            });
        });

        // Show Loader on Form Submit
        document.querySelectorAll('form').forEach(form => {
            form.addEventListener('submit', function() {
                const btn = this.querySelector('button[type="submit"]');
                const overlay = document.getElementById('loader-overlay');
                const msg = document.getElementById('loader-msg');
                
                // Change text based on button
                if(btn && btn.innerText.includes('Scan')) msg.innerText = 'EXECUTING SCAN... PLEASE WAIT';
                else if(btn && btn.innerText.includes('Analyze')) msg.innerText = 'ANALYZING TARGET...';
                else msg.innerText = 'PROCESSING REQUEST...';

                overlay.style.display = 'flex';
            });
        });

        // Copy to Clipboard Function
        function copyToClipboard(elementId) {
            const text = document.getElementById(elementId).innerText;
            navigator.clipboard.writeText(text).then(() => {
                const btn = event.target;
                const originalText = btn.innerHTML;
                btn.innerHTML = '<i class="fas fa-check"></i> Copied!';
                btn.style.background = 'var(--accent-green)';
                btn.style.color = '#000';
                setTimeout(() => {
                    btn.innerHTML = originalText;
                    btn.style.background = '#334155';
                    btn.style.color = '#fff';
                }, 2000);
            });
        }
    </script>
</body>
</html>
"""
TEMPLATES["home_page"] = """
{% extends "base_template" %}
{% block page_title %}Cyberops.com{% endblock %}
{% block content %}
<div class="container"><h2>Analysis tools</h2>
<p><a href="/url-scan">Inspect a URL</a></p>
<p><a href="/ai-agent">Check a message for phishing indicators</a></p>
<p><a href="/crypto-tool">Encode or hash text</a></p></div>
<div class="container"><h2>Sample network report</h2>
<p>Illustrative lab data</p><pre>Host: 192.0.2.10
Observed service: HTTPS on TCP 443
Certificate status: review upcoming expiry</pre></div>
{% endblock %}
"""
TEMPLATES['url_scan_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-link"></i> URL Analyzer{% endblock %}
{% block content %}
    <div class="container fade-in">
        <form method="POST">
            <label>Suspicious URL to Analyze:</label>
            <input type="text" name="url" value="{{ url }}" required placeholder="http://suspicious-link.com/login">
            <button type="submit" class="action-btn"><i class="fas fa-shield-virus"></i> Analyze URL</button>
        </form>
    </div>
    {% if result %}
    <div class="container fade-in" style="border-left: 4px solid {{ result.color }}; animation-delay: 0.2s;">
        <h2 style="color: {{ result.color }}; margin-top:0;">{{ result.risk }}</h2>
        <p><strong>Threat Score:</strong> {{ result.score }}</p>
        <h4 style="margin-bottom: 10px; color: var(--text-muted);">Analysis Report:</h4>
        <ul style="line-height: 1.8; color: var(--text-main);">
            {% for r in result.reasons %}
                <li>{{ r }}</li>
            {% endfor %}
        </ul>
    </div>
    {% endif %}
{% endblock %}
"""

TEMPLATES['crypto_tool_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-lock"></i> Crypto Utils{% endblock %}
{% block content %}
    <div class="container fade-in">
        <form method="POST">
            <label>Input Text:</label>
            <input type="text" name="input_text" value="{{ input_text }}" required placeholder="Enter text here...">
            
            <div style="display: flex; gap: 15px;">
                <div style="flex: 1;">
                    <label>Algorithm:</label>
                    <select name="algo">
                        <option value="base64" {% if algo == 'base64' %}selected{% endif %}>Base64</option>
                        <option value="md5" {% if algo == 'md5' %}selected{% endif %}>MD5 Hash</option>
                        <option value="sha256" {% if algo == 'sha256' %}selected{% endif %}>SHA-256 Hash</option>
                        <option value="caesar" {% if algo == 'caesar' %}selected{% endif %}>Caesar Cipher</option>
                    </select>
                </div>
                <div style="flex: 1;">
                    <label>Mode:</label>
                    <select name="mode">
                        <option value="encrypt" {% if mode == 'encrypt' %}selected{% endif %}>Encrypt / Encode</option>
                        <option value="decrypt" {% if mode == 'decrypt' %}selected{% endif %}>Decrypt / Decode</option>
                    </select>
                </div>
            </div>
            
            <button type="submit" class="action-btn"><i class="fas fa-key"></i> Execute</button>
        </form>
    </div>
    {% if output_text %}
    <div class="container fade-in" style="animation-delay: 0.2s; padding-top: 40px;">
        <button class="copy-btn" onclick="copyToClipboard('crypto-result')"><i class="fas fa-copy"></i> Copy</button>
        <label style="margin-top: 0;">Output Result:</label>
        <pre id="crypto-result" style="color: #a7f3d0; background: #0b1120; padding: 15px; border-radius: 8px; word-wrap: break-word; font-family: monospace;">{{ output_text }}</pre>
    </div>
    {% endif %}
{% endblock %}
"""

TEMPLATES['ai_agent_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-robot"></i> Phishing Text Analyzer{% endblock %}
{% block content %}
    <div class="container fade-in">
        <form method="POST">
            <label>Paste Email/Message Content:</label>
            <input type="text" name="input_text" value="{{ input_text }}" required placeholder="Dear user, your account is suspended...">
            <button type="submit" class="action-btn"><i class="fas fa-brain"></i> Analyze message</button>
        </form>
    </div>
    {% if result %}
    <div class="container fade-in" style="border-left: 4px solid {{ result.color }}; animation-delay: 0.2s;">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <h2 style="color: {{ result.color }}; margin-top:0;">{{ result.risk_level }}</h2>
            <div style="background: #0b1120; padding: 10px 20px; border-radius: 8px; border: 1px solid var(--border-color);">
                Rule score: <strong style="color: {{ result.color }}; font-size: 18px;">{{ result.probability }}/99</strong>
            </div>
        </div>
        <h4 style="margin-top: 20px; color: var(--text-muted);">Detected Flags:</h4>
        <ul style="line-height: 1.8;">
            {% for f in result.flags %}
                <li>{{ f }}</li>
            {% endfor %}
        </ul>
    </div>
    {% endif %}
{% endblock %}
"""
