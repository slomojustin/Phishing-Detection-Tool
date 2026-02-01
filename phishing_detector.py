from email import message_from_bytes
import base64
from googleapiclient.discovery import build
from google_auth_oauthlib.flow import InstalledAppFlow
from google.oauth2.credentials import Credentials
import os
from google.auth.transport.requests import Request
from google.cloud import language_v1
import os
from google.api_core import exceptions
from google.api_core import retry


def calculate_phishing_likelihood(sentiment_score, sentiment_magnitude):
    # Define thresholds for sentiment score and magnitude
    # These values are just examples and need to be adjusted based on real phishing data
    score_threshold = -0.5  # score below this might indicate negative sentiment common in phishing
    magnitude_threshold = 2.0  # emails with strong emotional content might be suspicious

    # Initial likelihood based on sentiment score
    likelihood = 0
    if sentiment_score < score_threshold:
        likelihood += 50  # Add 50% to the likelihood if the sentiment is strongly negative

    # Increment likelihood based on sentiment magnitude
    if sentiment_magnitude > magnitude_threshold:
        likelihood += 50  # Add 50% to the likelihood if the emotional content is strong

    # Ensure the likelihood percentage does not exceed 100%
    likelihood = min(likelihood, 100)
    
    return likelihood


def calculate_phishing_likelihood(sentiment_score, sentiment_magnitude):
    # Define thresholds and multipliers
    score_threshold = -0.5
    magnitude_threshold = 2.0
    base_score_multiplier = 100
    base_magnitude_multiplier = 25

    # Adjust multipliers based on score and magnitude values
    score_multiplier = base_score_multiplier * (1 + abs(sentiment_score))
    magnitude_multiplier = base_magnitude_multiplier * (1 if sentiment_magnitude < 5 else 1.5)

    # Initial likelihood based on sentiment score
    likelihood = 0
    if sentiment_score < 0:
        # More sensitive scaling when the sentiment score is highly negative
        impact = abs(sentiment_score / score_threshold)
        impact = impact ** 2  # Use square to increase sensitivity for very negative scores
        likelihood += impact * score_multiplier

    # Increment likelihood based on sentiment magnitude
    if sentiment_magnitude > magnitude_threshold:
        # Use a logarithmic scale for magnitude to dampen the impact of very high values
        excess_magnitude = sentiment_magnitude - magnitude_threshold
        if excess_magnitude > 0:
            likelihood += (excess_magnitude / magnitude_threshold) * magnitude_multiplier

    # Ensure the likelihood percentage does not exceed 100%
    likelihood = min(likelihood, 100)

    # Round the likelihood to two significant figures
    likelihood = round(likelihood, 2)
    return likelihood



def create_language_client():
    # Path to your service account key file
    service_account_file = 'key-file.json'

    # Set the environment variable for authentication
    os.environ['GOOGLE_APPLICATION_CREDENTIALS'] = service_account_file

    # Initialize the client
    client = language_v1.LanguageServiceClient()
    return client

language_client = create_language_client()

# Function to analyze text with Natural Language API
def analyze_text_with_natural_language(client, text):
    # Limit the amount of text being analyzed
    text = text[:1000]  # Analyze only the first 1000 characters

    # Create a GCP Document object
    document = language_v1.Document(content=text, type_=language_v1.Document.Type.PLAIN_TEXT)

    # Create a retry object with exponential backoff
    retry_strategy = retry.Retry(
        initial=1,  # start at 1 second
        maximum=60,  # maximum 60 seconds between retries
        multiplier=2,  # double the wait each retry
        deadline=120,  # give up after 120 seconds
    )

    # Try to analyze sentiment with retry and error handling
    try:
        sentiment = client.analyze_sentiment(request={'document': document}, retry=retry_strategy).document_sentiment
        return sentiment
    except exceptions.InternalServerError as e:
        print(f"An internal error occurred: {e}")
        return None  # Or handle it in another way that fits your use case

# If modifying these scopes, delete the file token.json.
SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']


def gmail_authenticate():
    creds = None
    # The file token.json stores the user's access and refresh tokens, and is
    # created automatically when the authorization flow completes for the first time.
    if os.path.exists('token.json'):
        creds = Credentials.from_authorized_user_file('token.json', SCOPES)
    # If there are no (valid) credentials available, let the user log in.
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file('credentials.json', SCOPES)
            creds = flow.run_local_server(port=63042)
        # Save the credentials for the next run
        with open('token.json', 'w') as token:
            token.write(creds.to_json())
    return build('gmail', 'v1', creds)


PHISHING_KEYWORDS = ['password', 'Urgent action required', 'Verify your account', 'Confirm your identity', 'Payment Overdue',
                     'Claim your reward',
                     'Secure your account',
                     'Unusual activity',
                     'Update billing information',
                     'Free offer'
                     ]

def get_phishing_stats(service):
    # Use the Gmail API to fetch emails
    results = service.users().messages().list(userId='me', labelIds=['INBOX'], maxResults=100).execute()
    messages = results.get('messages', [])

    # Initialize stats with a new field for flagged details
    stats = {
        'total_emails_checked': len(messages) if messages else 0,
        'phishing_attempts_detected': 0,
        'flagged_details': []  # List to hold details of flagged emails
    }

    if not messages:
        return stats  # Return early if there are no messages

    # Process each message
    for message in messages:
        # Get the message content
        msg = service.users().messages().get(userId='me', id=message['id'], format='full').execute()
        headers = msg.get('payload', {}).get('headers', [])
        subject = next((header['value'] for header in headers if header['name'] == 'Subject'), 'No Subject')

        # Check for multipart/alternative in the payload
        if 'parts' in msg['payload']:
            for part in msg['payload']['parts']:
                mime_type = part['mimeType']
                part_body = part.get('body', {})
                part_data = part_body.get('data')
                if part_data and mime_type == 'text/plain':
                    text = base64.urlsafe_b64decode(part_data.encode('UTF-8')).decode('UTF-8')

                    sentiment = analyze_text_with_natural_language(language_client, text)
                    sentiment_score = sentiment.score  # Assign the score to a variable
                    sentiment_magnitude = sentiment.magnitude  # Assign the magnitude to a variable
                    likelihood_percentage = calculate_phishing_likelihood(sentiment.score, sentiment.magnitude)
                    print(f"Email sentiment (score: {sentiment.score}, magnitude: {sentiment.magnitude}), likelihood: {likelihood_percentage})")

                    # Check if any phishing keyword is in the email text
                    for keyword in PHISHING_KEYWORDS:
                        if keyword.lower() in text.lower():
                            stats['phishing_attempts_detected'] += 1
                            stats['flagged_details'].append({
                                'subject': subject,
                                'keyword': keyword,
                                'sentiment_score': sentiment_score,
                                'sentiment_magnitude': sentiment_magnitude,
                                'likelihood_percentage': likelihood_percentage
                            })
                            print("Flagged email:", subject)
                            print("Flagged for:", keyword)
                            break  # Only add once for each email

        else:
            body = msg['payload']['body']
            data = body.get('data')
            if data:
                text = base64.urlsafe_b64decode(data.encode('UTF-8')).decode('UTF-8')

                sentiment = analyze_text_with_natural_language(language_client, text)
                sentiment_score = sentiment.score  # Assign the score to a variable
                sentiment_magnitude = sentiment.magnitude  # Assign the magnitude to a variable
                likelihood_percentage = calculate_phishing_likelihood(sentiment.score, sentiment.magnitude)
                print(f"Email sentiment (score: {sentiment.score}, magnitude: {sentiment.magnitude}, likelihood: {likelihood_percentage})")

                for keyword in PHISHING_KEYWORDS:
                    if keyword.lower() in text.lower():
                        stats['phishing_attempts_detected'] += 1
                        stats['flagged_details'].append({
                            'subject': subject,
                            'keyword': keyword,
                            'sentiment_score': sentiment.score,
                            'sentiment_magnitude': sentiment.magnitude,
                            'likelihood_percentage': likelihood_percentage
                        })
                        print("Flagged email:", subject)
                        print("Flagged for:", keyword)
                        break  # Only add once for each email

    return stats

if __name__ == '__main__':
    service = gmail_authenticate()
    stats = get_phishing_stats(service)
    print(stats)
