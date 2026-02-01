# gmail_api.py
from google_auth_oauthlib.flow import Flow
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
import json

def get_gmail_service(credentials_json):
    # Convert the JSON string back to a dictionary
    credentials_dict = json.loads(credentials_json)
    # Use the dictionary to create a Credentials object
    creds = Credentials.from_authorized_user_info(credentials_dict)
    # Build the Gmail service
    service = build('gmail', 'v1', credentials=creds)
    return service

def get_authorization_url():
    # Create a flow instance to manage the OAuth 2.0 Authorization Grant Flow steps
    flow = Flow.from_client_secrets_file(
        'credentials.json',
        scopes=['https://www.googleapis.com/auth/gmail.readonly'],
        redirect_uri='http://localhost:8000/oauth2callback'
    )
    # Generate the authorization URL for the user to complete the authorization flow
    auth_url, _ = flow.authorization_url(prompt='consent')
    return auth_url

def exchange_code_for_credentials(code):
    # Same as above, create a flow instance
    flow = Flow.from_client_secrets_file(
        'credentials.json',
        scopes=['https://www.googleapis.com/auth/gmail.readonly'],
        redirect_uri='http://localhost:8000/oauth2callback'
    )
    # Exchange the authorization code for credentials
    flow.fetch_token(code=code)
    # Convert the credentials to a JSON string
    credentials_json = flow.credentials.to_json()
    return credentials_json

