import base64
import hashlib
import os
import re
import secrets
import urllib.parse
from collections import Counter
from datetime import datetime, timezone
from flask import Flask, render_template, request, session
from jinja2 import DictLoader

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
                  MAX_CONTENT_LENGTH=128*1024, SESSION_COOKIE_SECURE=True,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.jinja_env.autoescape = True
TEMPLATES = {}
app.jinja_loader = DictLoader(TEMPLATES)

def save_scan(scan_type, target, result):
    records = session.get("records", [])
    record_id = records[0]["id"] + 1 if records else 1
    records.insert(0, dict(id=record_id, scan_type=scan_type, target=target[:80],
                           timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
    session["records"] = records[:10]

@app.get("/history")
def history():
    return render_template("history_template", records=session.get("records", []))

@app.get("/")
def home():
    return render_template("home_page")

SAMPLES = {
    "/host-scan": ("ip_scan_template", {"hosts": [{"host":"192.0.2.10","up":True,"latency":"2 ms"}]}),
    "/port-scan": ("ports_scan_template", {"ports":[{"port":"443/tcp","state":"open","service":"https","version":"Sample web server"}]}),
    "/subdomains": ("subdomain_template", {"subs":["portal.example.test","mail.example.test"]}),
    "/quick-check": ("vuln_template", {"results":[{"type":"Output encoding review","color":"#eab308","risk":"Review","confidence":"Illustrative","desc":"Review user-supplied text rendered in the sample application."}]}),
    "/xsstrike": ("xsstrike_template", {"output":"Sample report: review output encoding for user-supplied text."})
}

def sample_report():
    template, data = SAMPLES[request.path]
    return render_template(template, **data)

for path in SAMPLES:
    app.add_url_rule(path, view_func=sample_report)

def analyze_url_heuristics(url):
    if not url.startswith('http'): url = 'http://' + url
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return dict(risk="Invalid URL", color="#eab308", domain="", score=0, reasons=["Check URL formatting."])
    domain = parsed.netloc.lower()
    score = 0; reasons = []
    if re.match(r'\d+\.\d+\.\d+\.\d+', domain): score += 3; reasons.append("🚨 IP address used instead of domain.")
    if '@' in parsed.netloc: score += 3; reasons.append("🚨 Contains '@' to trick users.")
    if parsed.scheme == 'http': score += 1; reasons.append("⚠️ Uses unencrypted HTTP connection.")
    if any(short in domain for short in ['bit.ly', 'goo.gl', 'tinyurl.com', 'is.gd']): score += 2; reasons.append("⚠️ Uses URL shortener.")
    if len(domain.replace('www.', '').split('.')) > 3: score += 2; reasons.append("⚠️ Too many subdomains.")
    if any(domain.endswith(tld) for tld in ['.xyz', '.top', '.club', '.tk', '.ml']): score += 2; reasons.append("⚠️ Suspicious Top Level Domain (TLD).")
    
    if score == 0: risk, color = "SAFE ✅", "#00e676"
    elif score <= 2: risk, color = "SUSPICIOUS ⚠️", "#ffea00"
    else: risk, color = "MALICIOUS 🚨", "#ff1744"
    if not reasons: reasons.append("URL appears clean.")
    return {"score": score, "reasons": reasons, "risk": risk, "color": color, "domain": domain}

def ai_phishing_agent(text):
    score = 0; flags = []
    lower_text = text.lower()
    links = re.findall(r'http[s]?://[^\s]+', text)
    for word in ['urgent', 'password', 'bank', 'verify', 'account', 'login', 'click here', 'update', 'suspended', 'wallet', 'win']:
        if word in lower_text:
            score += 12
            flags.append(f"Suspicious keyword: '{word}'")
    if links:
        score += min(25, len(links) * 10)
        flags.append(f"Contains {len(links)} embedded URL(s)")
    if re.search(r'\b(immediately|urgent|asap|action required)\b', lower_text):
        score += 10
        flags.append("Pressure / urgency language detected")
    if re.search(r'\b(password|otp|code|verification code|credit card|cvv)\b', lower_text):
        score += 15
        flags.append("Sensitive credential or payment data requested")
    prob = min(score, 99)
    if prob >= 65: risk, color = "High Risk", "#ff1744"
    elif prob >= 35: risk, color = "Medium Risk", "#ffb020"
    else: risk, color = "Low Risk", "#00e676"
    return {"probability": prob, "risk_level": risk, "flags": flags if flags else ["No strong phishing indicators detected."], "color": color, "links": links}

def analyze_log_intelligence(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    failed = sum(1 for line in lines if re.search(r'(failed|invalid password|unauthorized|401|403)', line, re.I))
    not_found = sum(1 for line in lines if re.search(r'\b404\b|not found', line, re.I))
    admin_hits = sum(1 for line in lines if re.search(r'/admin|/wp-admin|/login|/phpmyadmin', line, re.I))
    ip_matches = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
    top_ips = Counter(ip_matches).most_common(5)
    findings = []
    recommendations = []
    score = 0
    if failed >= 5:
        score += 30
        findings.append(f"Repeated authentication failures detected ({failed}).")
        recommendations.append("Review authentication logs and consider rate limiting or account lockout controls.")
    if admin_hits >= 3:
        score += 20
        findings.append(f"Multiple hits to admin or login paths detected ({admin_hits}).")
        recommendations.append("Restrict administrative paths and review source IPs.")
    if not_found >= 8:
        score += 15
        findings.append(f"High number of 404 probes detected ({not_found}), which may indicate enumeration.")
        recommendations.append("Monitor for reconnaissance behavior and consider WAF or deny rules for repeated probes.")
    noisy_ips = [f"{ip} ({count} hits)" for ip, count in top_ips if count >= 3]
    if noisy_ips:
        score += 15
        findings.append("Repeated activity observed from: " + ", ".join(noisy_ips[:3]))
        recommendations.append("Review whether the repeated IPs are expected or should be blocked or challenged.")
    if not findings:
        findings.append("No strong suspicious operational patterns were detected in the provided log sample.")
        recommendations.append("Collect a larger log sample if you want higher-confidence triage.")
    return score, findings, recommendations, [ip for ip, _ in top_ips]

def analyze_code_security(text):
    findings = []
    recommendations = []
    score = 0
    checks = [
        (r'eval\s*\(', "Use of eval detected.", "Remove eval and use safe parsing or explicit dispatching instead.", 25),
        (r'subprocess\.(run|Popen)\(.*shell\s*=\s*True', "subprocess with shell=True detected.", "Avoid shell=True and pass arguments as a list.", 25),
        (r'SELECT.+["\']\s*\+|INSERT.+["\']\s*\+', "Possible string-built SQL query detected.", "Use parameterized queries or prepared statements.", 30),
        (r'render_template_string|innerHTML|document\.write', "Potential unsafe HTML rendering sink detected.", "Escape untrusted input and avoid unsafe DOM sinks.", 20),
        (r'password\s*=\s*["\'][^"\']+["\']', "Possible hard-coded password or secret detected.", "Move secrets to environment variables or a secrets manager.", 15),
    ]
    for regex, finding, rec, pts in checks:
        if re.search(regex, text, re.I | re.S):
            score += pts
            findings.append(finding)
            recommendations.append(rec)
    if not findings:
        findings.append("No high-signal insecure code patterns were detected in the pasted snippet.")
        recommendations.append("For deeper review, scan a larger code context and perform manual review.")
    return min(score, 99), findings, recommendations

def ai_security_analyst(text):
    raw = (text or "").strip()
    lower = raw.lower()
    urls = re.findall(r'http[s]?://[^\s]+', raw)
    looks_like_log = len(raw.splitlines()) >= 3 and bool(re.search(r'\b(GET|POST|PUT|DELETE|401|403|404|500|failed|error)\b', raw, re.I))
    looks_like_code = bool(re.search(r'(def\s+\w+\(|function\s+\w+\(|SELECT\s+.+FROM|<script|import\s+\w+|class\s+\w+)', raw, re.I))

    result = {
        "module": "AI Security Analyst",
        "summary": "",
        "category": "General Security Triage",
        "confidence": "Medium",
        "risk_level": "Info",
        "probability": 20,
        "findings": [],
        "recommendations": [],
        "indicators": [],
        "color": "#0ea5e9"
    }

    if looks_like_log:
        score, findings, recommendations, indicators = analyze_log_intelligence(raw)
        result.update({
            "category": "Log Intelligence",
            "summary": "Analyzed the pasted log sample for repeated failures, probing patterns, and concentrated activity.",
            "probability": min(score, 99),
            "risk_level": "High Risk" if score >= 60 else "Medium Risk" if score >= 30 else "Low Risk",
            "confidence": "High" if len(findings) >= 2 else "Medium",
            "findings": findings,
            "recommendations": recommendations,
            "indicators": indicators,
            "color": "#ff1744" if score >= 60 else "#ffb020" if score >= 30 else "#00e676"
        })
        return result

    if looks_like_code:
        score, findings, recommendations = analyze_code_security(raw)
        result.update({
            "category": "Secure Code Review",
            "summary": "Reviewed the pasted code for high-signal insecure patterns and implementation risks.",
            "probability": score,
            "risk_level": "High Risk" if score >= 60 else "Medium Risk" if score >= 25 else "Low Risk",
            "confidence": "Medium",
            "findings": findings,
            "recommendations": recommendations,
            "indicators": [],
            "color": "#ff1744" if score >= 60 else "#ffb020" if score >= 25 else "#00e676"
        })
        return result

    if urls or any(word in lower for word in ['urgent', 'verify', 'password', 'login', 'account', 'bank']):
        ph = ai_phishing_agent(raw)
        result.update({
            "category": "Message / Phishing Analysis",
            "summary": "Analyzed the message for phishing indicators such as urgency, credential requests, and embedded links.",
            "probability": ph['probability'],
            "risk_level": ph['risk_level'],
            "confidence": "Medium",
            "findings": ph['flags'],
            "recommendations": [
                "Verify sensitive requests through an official channel before taking action.",
                "Do not submit credentials through links embedded in unexpected messages.",
                "Treat messages asking for passwords, OTPs, or urgent account action as suspicious until verified."
            ],
            "indicators": ph.get('links', []),
            "color": ph['color']
        })
        return result

    if raw.startswith(("http://", "https://")):
        url_result = analyze_url_heuristics(raw)
        result.update({
            "category": "URL Risk Analysis",
            "summary": "Analyzed the URL structure for suspicious properties and risky patterns.",
            "probability": min(url_result['score'] * 10, 99),
            "risk_level": url_result['risk'],
            "confidence": "Medium",
            "findings": url_result['reasons'],
            "recommendations": [
                "Prefer HTTPS destinations from known domains.",
                "Be cautious with shortened links or domains using many subdomains.",
                "Verify brand domains manually before signing in."
            ],
            "indicators": [url_result['domain']],
            "color": url_result['color']
        })
        return result

    result.update({
        "summary": "Provided a general defensive triage of the submitted text.",
        "findings": ["The input does not strongly match a URL, log, code snippet, or phishing-style message."],
        "recommendations": ["Provide a fuller log sample, URL, code snippet, or message body for more precise analysis."]
    })
    return result

# =================================================================
# 3. ROUTES (Views)
# =================================================================

@app.route("/url-scan", methods=["GET", "POST"])
def url_scan():
    url, result = "", None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = analyze_url_heuristics(url)
            save_scan("URL Scan", url, f"Risk: {result['risk']} | Score: {result['score']}")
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
            result = ai_security_analyst(input_text)
            save_scan("AI Security Analyst", result.get("category", "Text Analysis"), result)
    return render_template("ai_agent_template", input_text=input_text, result=result)

TEMPLATES['base_template'] = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% block title %}Cyberops.com | Dashboard{% endblock %}</title>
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
        input[type="text"], select, textarea { width: 100%; padding: 12px; background: #0b1120; border: 1px solid var(--border-color); border-radius: 8px; color: #fff; outline: none; transition: 0.3s; font-family: 'Poppins', sans-serif;}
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
    </style>
</head>
<body>

    <div id="loader-overlay">
        <div class="spinner"></div>
        <div class="loader-text" id="loader-msg">INITIALIZING MODULE...</div>
    </div>

    <div class="sidebar">
        <div class="sidebar-logo">
            <i class="fas fa-shield-halved"></i> CYBER OPS
        </div>
        <div class="nav-links">
            <a href="/"><i class="fas fa-chart-line"></i> Dashboard</a>
            
            <div class="nav-category">NETWORK & HOSTS</div>
            <a href="/host-scan"><i class="fas fa-network-wired"></i> Host Discovery</a>
            <a href="/port-scan"><i class="fas fa-door-open"></i> Port Scan</a>
            
            <div class="nav-category">WEB & APP SEC</div>
            <a href="/quick-check"><i class="fas fa-bug"></i> Web Vuln Scan</a>
            <a href="/url-scan"><i class="fas fa-link"></i> URL Analyzer</a>
            <a href="/xsstrike"><i class="fas fa-spider"></i> XSStrike Scanner</a>
            <div class="nav-category">OSINT & RECON</div>
            <a href="/subdomains"><i class="fas fa-sitemap"></i> Subdomains</a>
            
            <div class="nav-category">UTILITIES</div>
            <a href="/crypto-tool"><i class="fas fa-lock"></i> Crypto Utils</a>
            <a href="/ai-agent"><i class="fas fa-robot"></i> AI Security Analyst</a>
            <a href="/history"><i class="fas fa-history"></i> Scan History</a>
        </div>
        <div class="sidebar-footer">
            Built by <strong>CyberOps</strong>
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

TEMPLATES['home_page'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-chart-line" style="color: var(--accent-green);"></i> Command Center{% endblock %}
{% block content %}
<style>
    .status-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 30px; }
    .status-card { background: var(--card-bg); border-radius: 12px; padding: 25px; border-left: 4px solid var(--accent-green); transition: 0.3s; cursor: default; }
    .status-card:hover { transform: translateY(-5px); box-shadow: 0 10px 20px rgba(0,0,0,0.2); }
    .status-card h3 { margin: 0 0 15px 0; font-size: 16px; font-weight: 600; display: flex; align-items: center; gap: 10px; }
    .status-card p { margin: 5px 0; font-size: 13px; color: var(--text-muted); line-height: 1.6;}
    .badge-online { display: inline-block; margin-top: 15px; border: 1px solid var(--accent-green); color: var(--accent-green); padding: 4px 10px; border-radius: 4px; font-size: 11px; font-weight: 600; letter-spacing: 1px; animation: pulseGlow 2s infinite; }
    .view-logs-link { display: inline-block; margin-top: 15px; color: #f43f5e; text-decoration: none; font-size: 13px; font-weight: 600; transition: 0.2s; }
    .view-logs-link:hover { opacity: 0.8; transform: translateX(5px);}

    .action-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; }
    .action-btn-card { background: var(--card-bg); border-radius: 12px; padding: 25px 20px; text-align: center; text-decoration: none; color: #fff; border-left: 4px solid var(--accent-green); transition: transform 0.2s, background 0.2s; display: flex; flex-direction: column; align-items: center; gap: 12px; }
    .action-btn-card:hover { background: var(--hover-bg); transform: translateY(-3px); box-shadow: 0 5px 15px rgba(0,0,0,0.3); }
    .action-btn-card i { font-size: 24px; }
    .action-btn-card span { font-weight: 600; font-size: 14px; }
</style>

<div class="status-grid fade-in">
    <div class="status-card" style="border-left-color: #0ea5e9;">
        <h3><i class="fas fa-server" style="color: #0ea5e9;"></i> System Status</h3>
        <p>Analysis tools and sample network reports are available.</p>
        <span class="badge-online" style="border-color:#0ea5e9; color:#0ea5e9;">ONLINE</span>
    </div>
    <div class="status-card" style="border-left-color: #eab308; animation-delay: 0.1s;">
        <h3><i class="fas fa-bolt" style="color: #eab308;"></i> Active Engines</h3>
        <p><strong style="color: #fff;">Nmap:</strong> Sample reports</p>
        <p><strong style="color: #fff;">Database:</strong> Session history</p>
    </div>
    <div class="status-card" style="border-left-color: #ec4899; animation-delay: 0.2s;">
        <h3><i class="fas fa-database" style="color: #ec4899;"></i> Database</h3>
        <p>Recent analyses from this browser session.</p>
        <a href="/history" class="view-logs-link">View Logs &rarr;</a>
    </div>
</div>

<div class="action-grid fade-in" style="animation-delay: 0.3s;">
    <a href="/host-scan" class="action-btn-card" style="border-left-color: #3b82f6;"><i class="fas fa-network-wired" style="color: #3b82f6;"></i><span>[1] Host Discovery</span></a>
    <a href="/port-scan" class="action-btn-card" style="border-left-color: #10b981;"><i class="fas fa-door-open" style="color: #10b981;"></i><span>[2] Port Scan</span></a>
    <a href="/url-scan" class="action-btn-card" style="border-left-color: #ef4444;"><i class="fas fa-link" style="color: #ef4444;"></i><span>[3] URL Analyzer</span></a>
    <a href="/quick-check" class="action-btn-card" style="border-left-color: #8b5cf6;"><i class="fas fa-bug" style="color: #8b5cf6;"></i><span>[4] Web Vuln Scan</span></a>
    <a href="/crypto-tool" class="action-btn-card" style="border-left-color: #06b6d4;"><i class="fas fa-lock" style="color: #06b6d4;"></i><span>[5] Crypto Utils</span></a>
    <a href="/subdomains" class="action-btn-card" style="border-left-color: #f59e0b;"><i class="fas fa-sitemap" style="color: #f59e0b;"></i><span>[6] Subdomains</span></a>
    <a href="/ai-agent" class="action-btn-card" style="border-left-color: #db2777;"><i class="fas fa-robot" style="color: #db2777;"></i><span>[7] AI Security Analyst</span></a>
    <a href="/xsstrike" class="action-btn-card" style="border-left-color: #f59e0b;">
    <i class="fas fa-spider" style="color: #f59e0b;"></i>
    <span>[8] XSStrike Scanner</span>
</a>
    <a href="/history" class="action-btn-card" style="border-left-color: #64748b;"><i class="fas fa-history" style="color: #64748b;"></i><span>[9] Scan History</span></a>
    
</div>
{% endblock %}
"""

TEMPLATES['vuln_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-bug"></i> Web Vuln Scan{% endblock %}
{% block content %}
    <div class="container fade-in">
        <strong>Sample lab report</strong><p>Fixed example from a fictional network.</p>
        <p style="color: var(--text-muted); font-size: 13px; margin-top: 14px; margin-bottom: 0;">This example illustrates how to document a finding.</p>
    </div>
    {% if results %}
        <div class="fade-in" style="animation-delay: 0.2s; display:grid; gap: 18px;">
            {% for res in results %}
                <div class="container" style="border-left: 4px solid {{ res.color }};">
                    <div style="display:flex; justify-content:space-between; gap:16px; align-items:flex-start; flex-wrap:wrap;">
                        <div>
                            <h3 style="color: {{ res.color }}; margin-top:0; margin-bottom:8px;"><i class="fas fa-exclamation-triangle"></i> {{ res.type }}</h3>
                            <p style="margin: 0 0 6px 0;"><strong>Risk:</strong> <span style="color: {{ res.color }}; font-weight:bold;">{{ res.risk }}</span></p>
                            <p style="margin: 0;"><strong>Confidence:</strong> {{ res.confidence }}</p>
                        </div>
                        {% if res.affected_param and res.affected_param != '-' %}
                        <div style="background:#0b1120; border:1px solid var(--border-color); padding:10px 14px; border-radius:8px; min-width:160px;">
                            <div style="font-size:12px; color:var(--text-muted);">Affected Parameter</div>
                            <div style="font-weight:700; margin-top:4px;">{{ res.affected_param }}</div>
                        </div>
                        {% endif %}
                    </div>
                    <p><strong>Details:</strong> {{ res.desc }}</p>
                    {% if res.evidence %}
                    <div style="background: rgba(14,165,233,0.08); border: 1px solid #0ea5e9; padding: 15px; border-radius: 8px; margin-top: 14px;">
                        <h4 style="margin-top:0; color:#7dd3fc;"><i class="fas fa-microscope"></i> Evidence</h4>
                        <p style="margin:0; font-size:14px; word-break:break-word;">{{ res.evidence }}</p>
                    </div>
                    {% endif %}
                    {% if res.safe_check %}
                    <div style="background: rgba(245,158,11,0.08); border: 1px solid #f59e0b; padding: 15px; border-radius: 8px; margin-top: 14px;">
                        <h4 style="margin-top:0; color:#fbbf24;"><i class="fas fa-flask"></i> Safe Verification Note</h4>
                        <p style="margin:0; font-size:14px;">{{ res.safe_check }}</p>
                    </div>
                    {% endif %}
                    {% if res.mitigation %}
                    <div style="background: rgba(0, 230, 118, 0.05); border: 1px solid var(--accent-green); padding: 15px; border-radius: 8px; margin-top: 14px;">
                        <h4 style="margin-top: 0; color: var(--accent-green);"><i class="fas fa-shield-alt"></i> Recommended Fix</h4>
                        <p style="margin-bottom: 0; font-size: 14px; white-space: pre-line;">{{ res.mitigation }}</p>
                    </div>
                    {% endif %}
                    {% if res.code_example %}
                    <div style="margin-top: 14px;">
                        <h4 style="margin-bottom: 10px; color: var(--text-muted);"><i class="fas fa-code"></i> Secure Code Example</h4>
                        <pre style="color: #a7f3d0; background: #0b1120; padding: 15px; border-radius: 8px; word-wrap: break-word; font-family: monospace; white-space: pre-wrap;">{{ res.code_example }}</pre>
                    </div>
                    {% endif %}
                </div>
            {% endfor %}
        </div>
    {% endif %}
{% endblock %}
"""

TEMPLATES['ip_scan_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-network-wired"></i> Host Discovery{% endblock %}
{% block content %}
    <div class="container fade-in">
        <strong>Sample lab report</strong><p>Fixed example from a fictional network.</p>
    </div>
    {% if hosts %}
    <div class="fade-in" style="animation-delay: 0.2s;">
        <h3 style="color: var(--text-muted);"><i class="fas fa-list"></i> Discovery Results</h3>
        <table>
            <tr><th>IP Address</th><th>Status</th><th>Latency</th><th>MAC / Vendor</th></tr>
            {% for h in hosts %}
            <tr>
                <td style="font-weight: 600;">{{ h.host }}</td>
                <td>{% if h.up %}<span style="background: rgba(0, 230, 118, 0.2); color:#00e676; padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight:bold;">UP</span>{% else %}<span style="background: rgba(255, 23, 68, 0.2); color:#ff1744; padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight:bold;">DOWN</span>{% endif %}</td>
                <td>{{ h.latency or '-' }}</td>
                <td style="color: var(--text-muted);">{{ h.mac or '-' }} <br><small>{{ h.vendor or '' }}</small></td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}
{% endblock %}
"""

TEMPLATES['ports_scan_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-door-open"></i> Port Scan{% endblock %}
{% block content %}
    <div class="container fade-in">
        <strong>Sample lab report</strong><p>Fixed example from a fictional network.</p>
    </div>
    {% if ports %}
    <div class="fade-in" style="animation-delay: 0.2s;">
        <h3 style="color: var(--text-muted);"><i class="fas fa-list"></i> Open Ports</h3>
        <table>
            <tr><th>Port</th><th>State</th><th>Service</th><th>Version</th></tr>
            {% for p in ports %}
            <tr>
                <td style="color: var(--accent-green); font-weight: bold;">{{ p.port }}</td>
                <td><span style="color:#0ea5e9;">{{ p.state }}</span></td>
                <td>{{ p.service }}</td>
                <td style="color: var(--text-muted);">{{ p.version or 'Unknown' }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}
{% endblock %}
"""

TEMPLATES['subdomain_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-sitemap"></i> Subdomain Enumeration{% endblock %}
{% block content %}
    <div class="container fade-in">
        <strong>Sample lab report</strong><p>Fixed example from a fictional network.</p>
    </div>

    {% if subs %}
    <div class="container fade-in">
        <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border-color); padding-bottom: 15px; margin-bottom: 15px;">
            <h3 style="margin:0;">Discovered Subdomains ({{ subs|length if subs[0] != 'No subdomains found or APIs rate-limited.' else 0 }})</h3>
            <button class="copy-btn" onclick="copyToClipboard('sub-list')"><i class="fas fa-copy"></i> Copy List</button>
        </div>
        
        <div id="sub-list" style="background: #000; padding: 20px; border-radius: 8px; font-family: monospace; font-size: 14px; max-height: 400px; overflow-y: auto; line-height: 1.8;">
            {% for sub in subs %}
                <div>{{ sub }}</div>
            {% endfor %}
        </div>
    </div>
    {% endif %}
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
        <p><strong>Threat Score:</strong> {{ result.score }}/10</p>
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
{% block page_title %}<i class="fas fa-robot"></i> AI Security Analyst{% endblock %}
{% block content %}
    <div class="container fade-in">
        <form method="POST">
            <label>Paste a message, URL, log sample, or code snippet:</label>
            <textarea name="input_text" required placeholder="Paste suspicious text, logs, code, or a URL here..." style="width:100%; min-height: 180px; padding: 14px; background:#0b1120; border:1px solid var(--border-color); border-radius:8px; color:#fff; resize:vertical; font-family:Consolas, monospace;">{{ input_text }}</textarea>
            <button type="submit" class="action-btn"><i class="fas fa-brain"></i> Run AI Analysis</button>
        </form>
        <p style="color: var(--text-muted); font-size: 13px; margin-top: 14px; margin-bottom: 0;">The analyst can triage phishing-style messages, logs, code snippets, and URLs with explanations and recommendations.</p>
    </div>
    {% if result %}
    <div class="container fade-in" style="border-left: 4px solid {{ result.color }}; animation-delay: 0.2s;">
        <div style="display: flex; justify-content: space-between; align-items: center; gap:16px; flex-wrap:wrap;">
            <div>
                <h2 style="color: {{ result.color }}; margin-top:0; margin-bottom:8px;">{{ result.risk_level }}</h2>
                <div style="color: var(--text-muted); font-size: 14px;">{{ result.category }}</div>
            </div>
            <div style="display:flex; gap:12px; flex-wrap:wrap;">
                <div style="background: #0b1120; padding: 10px 18px; border-radius: 8px; border: 1px solid var(--border-color);">
                    Probability: <strong style="color: {{ result.color }}; font-size: 18px;">{{ result.probability }}%</strong>
                </div>
                <div style="background: #0b1120; padding: 10px 18px; border-radius: 8px; border: 1px solid var(--border-color);">
                    Confidence: <strong>{{ result.confidence }}</strong>
                </div>
            </div>
        </div>
        <div style="margin-top:18px; background: rgba(14,165,233,0.08); border:1px solid #0ea5e9; padding:14px; border-radius:8px;">
            <strong style="color:#7dd3fc;">Summary:</strong>
            <div style="margin-top:8px;">{{ result.summary }}</div>
        </div>
        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-top:18px;">
            <div style="background:#111827; border:1px solid var(--border-color); border-radius:10px; padding:16px;">
                <h4 style="margin-top:0; color: var(--text-muted);">Detected Findings</h4>
                <ul style="line-height:1.8; padding-left:18px; margin-bottom:0;">
                    {% for f in result.findings %}
                        <li>{{ f }}</li>
                    {% endfor %}
                </ul>
            </div>
            <div style="background:#111827; border:1px solid var(--border-color); border-radius:10px; padding:16px;">
                <h4 style="margin-top:0; color: var(--text-muted);">Recommendations</h4>
                <ul style="line-height:1.8; padding-left:18px; margin-bottom:0;">
                    {% for rec in result.recommendations %}
                        <li>{{ rec }}</li>
                    {% endfor %}
                </ul>
            </div>
        </div>
        {% if result.indicators %}
        <div style="margin-top:18px; background: rgba(219,39,119,0.08); border:1px solid #db2777; padding:14px; border-radius:8px;">
            <h4 style="margin-top:0; color:#f9a8d4;">Indicators</h4>
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
                {% for item in result.indicators %}
                    <span style="background:#0b1120; border:1px solid var(--border-color); border-radius:999px; padding:8px 12px; font-size:13px;">{{ item }}</span>
                {% endfor %}
            </div>
        </div>
        {% endif %}
    </div>
    {% endif %}
{% endblock %}
"""

TEMPLATES['history_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-history"></i> Scan History{% endblock %}
{% block content %}
    <div class="fade-in">
        <table>
            <tr><th>Scan ID</th><th>Module Type</th><th>Target</th><th>Timestamp</th></tr>
            {% for r in records %}
            <tr>
                <td>#{{ r.id }}</td>
                <td style="font-weight: bold; color: var(--accent-green);">{{ r.scan_type }}</td>
                <td>{{ r.target }}</td>
                <td style="color: var(--text-muted);">{{ r.timestamp }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
{% endblock %}
"""
TEMPLATES['xsstrike_template'] = """
{% extends "base_template" %}
{% block page_title %}<i class="fas fa-spider"></i> XSStrike Scanner{% endblock %}
{% block content %}
<div class="container fade-in">
    <strong>Sample lab report</strong><p>Fixed example from a fictional network.</p>
</div>

{% if output %}
<div class="container fade-in">
    <h3>Terminal Output</h3>
    <pre>{{ output }}</pre>
</div>
{% endif %}
{% endblock %}
"""
