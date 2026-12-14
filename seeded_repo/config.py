"""Seeded configuration module with committed credentials (fake values)."""
import requests

AWS_ACCESS_KEY_ID = "AKIAQ3EGTZK7PLMN4RWX"
DATABASE_PASSWORD = "Sup3rS3cretPa55!"
SERVICE_API_KEY = "a9f8e7d6c5b4a3f2e1d0c9b8"


def fetch_partner_feed(url):
    return requests.get(url, verify=False, timeout=10).json()
