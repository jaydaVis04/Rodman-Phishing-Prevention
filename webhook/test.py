# webhook/test.py

from webhook.webhook import test_recent_emails, test_specific_email

if __name__ == "__main__":
    print("Testing recent emails...")
    test_recent_emails(max_results=5)

    # Uncomment to test a specific message:
    # test_specific_email("MESSAGE_ID_HERE")
