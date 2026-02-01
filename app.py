from flask import Flask, redirect, url_for, session, render_template, request
from gmail_api import get_gmail_service, get_authorization_url, exchange_code_for_credentials
import phishing_detector
import json


secret_key = b'_5#y2L"F4Q8z\n\xec]/'  

app = Flask(__name__)
app.secret_key = secret_key

@app.route('/')
def index():
    # Check if the user has authorized this app to access Gmail
    if 'credentials' not in session:
        return redirect(url_for('authorize'))

    # If authorized, get the Gmail service using the stored credentials
    # Deserialize the credentials from JSON before passing to the service
    credentials_dict = json.loads(session['credentials'])
    service = get_gmail_service(credentials_dict)
    # Retrieve phishing stats using the service
    stats = phishing_detector.get_phishing_stats(service)
    # Render the phishing stats on the index page
    return render_template('index.html', stats=stats)

@app.route('/authorize')
def authorize():
    # Get the Google authorization URL and redirect the user to it
    auth_url = get_authorization_url()
    return redirect(auth_url)

@app.route('/oauth2callback')
def oauth2callback():
    # Google redirects here after user grants permission, with an authorization code.
    code = request.args.get('code')
    # Exchange the authorization code for credentials
    credentials = exchange_code_for_credentials(code)
    # Store the credentials in the session
    session['credentials'] = credentials
    # Redirect to the index page
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True, port=8000)
