import hashlib
import json
import os
import pyotp
from flask import Flask, render_template_string, request, session, redirect, url_for

app = Flask(__name__)
app.secret_key = 'mfa_super_secret'

DB_FILE = 'users_mfa.json'

# Helper to hash passwords
def hash_pass(p):
    return hashlib.sha256(p.encode()).hexdigest()

# Create DB file with an MFA secret key for admin
def init_db():
    if not os.path.exists(DB_FILE):
        # We generate a random base32 secret for MFA
        admin_mfa_secret = pyotp.random_base32()
        data = {
            "admin": {
                "pw": hash_pass("12345"),
                "mfa_secret": admin_mfa_secret
            }
        }
        with open(DB_FILE, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"DB Created! Admin MFA Secret: {admin_mfa_secret}")

def load_users():
    with open(DB_FILE, 'r') as f:
        return json.load(f)

init_db()

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head><title>MFA System</title></head>
<body style="font-family: Arial; text-align: center; padding-top: 50px;">
    <div style="display: inline-block; border: 1px solid #ccc; padding: 20px; border-radius: 10px;">
        {% if step == 'login' %}
            <h2>Step 1: Login</h2>
            <form method="POST" action="/login">
                <input type="text" name="u" placeholder="Username" required><br><br>
                <input type="password" name="p" placeholder="Password" required><br><br>
                <button type="submit">Next</button>
            </form>
        {% elif step == 'mfa' %}
            <h2>Step 2: MFA Code</h2>
            <p>Enter code from your Authenticator app</p>
            <p style="font-size: 12px; color: gray;">(Secret key for app: {{ secret }})</p>
            <form method="POST" action="/mfa">
                <input type="text" name="code" placeholder="6-digit code" required><br><br>
                <button type="submit">Verify</button>
            </form>
        {% else %}
            <h2>Success!</h2>
            <p>Welcome, {{ session['user'] }}! You used MFA.</p>
            <a href="/logout">Logout</a>
        {% endif %}
        {% if error %}<p style="color: red;">{{ error }}</p>{% endif %}
    </div>
</body>
</html>
'''

@app.route('/')
def index():
    if 'user' in session:
        return render_template_string(HTML_TEMPLATE, step='success')
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        u = request.form.get('u')
        p = request.form.get('p')
        users = load_users()
        
        if u in users and users[u]['pw'] == hash_pass(p):
            session['temp_user'] = u  # Remember user but don't log in yet
            return redirect(url_for('mfa'))
        return render_template_string(HTML_TEMPLATE, step='login', error="Wrong credentials")
    
    return render_template_string(HTML_TEMPLATE, step='login')

@app.route('/mfa', methods=['GET', 'POST'])
def mfa():
    if 'temp_user' not in session:
        return redirect(url_for('login'))
    
    users = load_users()
    user_secret = users[session['temp_user']]['mfa_secret']
    
    if request.method == 'POST':
        code = request.form.get('code')
        totp = pyotp.TOTP(user_secret)
        
        if totp.verify(code):
            session['user'] = session.pop('temp_user')
            return redirect(url_for('index'))
        return render_template_string(HTML_TEMPLATE, step='mfa', secret=user_secret, error="Invalid OTP Code")

    return render_template_string(HTML_TEMPLATE, step='mfa', secret=user_secret)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)