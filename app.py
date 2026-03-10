from flask import Flask, render_template, request
import re

app = Flask(__name__)

# Store analysis history
history = []

def analyze_email(email_text):
    """Analyze email for phishing indicators"""
    
    # Find all URLs in the email
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+])+'
    urls = re.findall(url_pattern, email_text)
    
    # List of suspicious words commonly used in phishing
    suspicious_words = [
        'urgent', 'verify', 'account', 'password', 'login', 
        'click', 'update', 'suspended', 'locked', 'security',
        'paypal', 'bank', 'credit', 'ssn', 'social security'
    ]
    
    # Count suspicious words
    word_count = 0
    found_words = []
    for word in suspicious_words:
        if word.lower() in email_text.lower():
            word_count += 1
            found_words.append(word)
    
    # Calculate risk score (0-100)
    # Each suspicious word adds 5 points, each URL adds 10 points
    risk_score = (word_count * 5) + (len(urls) * 10)
    
    # Additional checks for high-risk indicators
    for url in urls:
        # Check for IP addresses (like 192.168.1.1)
        if re.search(r'\d+\.\d+\.\d+\.\d+', url):
            risk_score += 20
        
        # Check for suspicious domains
        if '.xyz' in url or '.top' in url or '.club' in url:
            risk_score += 15
        
        # Check for PayPal impersonation
        if 'paypal' in url.lower() and '.com' not in url.lower():
            risk_score += 25
        
        # Check for HTTP (not secure)
        if url.startswith('http://'):
            risk_score += 10
    
    # Cap score at 100
    if risk_score > 100:
        risk_score = 100
    
    # Determine risk level
    if risk_score >= 70:
        risk_level = "HIGH"
        threat_category = "Credential Harvesting"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
        threat_category = "Suspicious Content"
    else:
        risk_level = "LOW"
        threat_category = "Benign"
    
    return {
        'score': risk_score,
        'level': risk_level,
        'threat_category': threat_category,
        'urls': urls,
        'suspicious_words': found_words,
        'word_count': word_count
    }

@app.route('/')
def dashboard():
    """Main dashboard page"""
    return render_template('dashboard.html', history=history[-5:])

@app.route('/analyze', methods=['POST'])
def analyze():
    """Analyze the submitted email"""
    email_text = request.form['email']
    
    # Analyze the email
    result = analyze_email(email_text)
    
    # Add to history
    history.append({
        'subject': email_text[:50] + '...' if len(email_text) > 50 else email_text,
        'score': result['score'],
        'level': result['level'],
        'url_count': len(result['urls'])
    })
    
    return render_template('results.html', result=result)

@app.route('/history')
def view_history():
    """View full analysis history"""
    return render_template('history.html', history=history)

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 PHISHING EMAIL DETECTOR STARTING...")
    print("="*60)
    print("\n📱 OPEN YOUR BROWSER AND GO TO:")
    print("   👉 http://127.0.0.1:5000")
    print("   👉 http://localhost:5000")
    print("\n" + "="*60 + "\n")
    app.run(debug=True)