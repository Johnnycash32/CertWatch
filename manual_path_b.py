#!/usr/bin/env python3
"""
Manual Path B Loop - Simulates client onboarding without billing webhook.
Uses internal operator endpoints to manage domains and trigger scans.
"""
import json
import requests
import sys

# Configuration
CERTWATCH_URL = "http://localhost:8000"
# Use the VulnScope Academic API key
API_KEY = "cw_live_PEf14ypBDCglwaXXay2xLtTBMw2R5NJmWueVYMz6HKY"
# Operator token from .env
OPERATOR_TOKEN = "change-me-to-secure-random-string"

def register_domain(domain: str, port: int = 443, interval_minutes: int = 1440):
    """Register a domain for monitoring."""
    url = f"{CERTWATCH_URL}/v1/domains"
    headers = {
        "Authorization": f"Bearer {API_KEY}",
        "Content-Type": "application/json"
    }
    payload = {
        "hostname": domain,
        "port": port,
        "monitoring_interval_minutes": interval_minutes
    }
    
    print(f"📝 Registering domain: {domain}:{port}")
    try:
        response = requests.post(url, headers=headers, json=payload, timeout=10)
        print(f"   Status: {response.status_code}")
        if response.status_code in (200, 201):
            data = response.json()
            print(f"   ✅ Domain registered: {data.get('id')}")
            return data.get('id')
        else:
            print(f"   ❌ Error: {response.text}")
            return None
    except requests.exceptions.RequestException as e:
        print(f"   ❌ Request error: {e}")
        return None


def trigger_check_now(org_id: str):
    """Trigger immediate scan via internal endpoint."""
    url = f"{CERTWATCH_URL}/internal/check-now/{org_id}"
    headers = {
        "X-Operator-Token": OPERATOR_TOKEN,
        "Content-Type": "application/json"
    }
    
    print(f"🔍 Triggering immediate check for org: {org_id}")
    try:
        response = requests.post(url, headers=headers, timeout=30)
        print(f"   Status: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print(f"   ✅ Check completed: {data.get('message')}")
            for check in data.get('checks', []):
                print(f"      - {check.get('hostname')}: {check.get('status')}")
            return True
        else:
            print(f"   ❌ Error: {response.text}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"   ❌ Request error: {e}")
        return False


def fetch_alerts():
    """Fetch alerts for the organization."""
    url = f"{CERTWATCH_URL}/v1/alerts"
    headers = {"Authorization": f"Bearer {API_KEY}"}
    
    print(f"🔔 Fetching alerts")
    try:
        response = requests.get(url, headers=headers, timeout=10)
        print(f"   Status: {response.status_code}")
        if response.status_code == 200:
            alerts = response.json()
            print(f"   Found {len(alerts)} alerts")
            for alert in alerts:
                print(f"   - [{alert.get('severity').upper()}] {alert.get('title')}")
                print(f"     {alert.get('message')}")
            return alerts
        else:
            print(f"   ❌ Error: {response.text}")
            return []
    except requests.exceptions.RequestException as e:
        print(f"   ❌ Request error: {e}")
        return []


def fetch_domains():
    """List all registered domains."""
    url = f"{CERTWATCH_URL}/v1/domains"
    headers = {"Authorization": f"Bearer {API_KEY}"}
    
    print(f"📋 Listing domains")
    try:
        response = requests.get(url, headers=headers, timeout=10)
        print(f"   Status: {response.status_code}")
        if response.status_code == 200:
            domains = response.json()
            print(f"   Found {len(domains)} domains")
            for d in domains:
                print(f"   - {d.get('hostname')}:{d.get('port')} (monitored: {d.get('is_monitored')})")
            return domains
        else:
            print(f"   ❌ Error: {response.text}")
            return []
    except requests.exceptions.RequestException as e:
        print(f"   ❌ Request error: {e}")
        return []


def generate_monthly_report(org_id: str):
    """Trigger monthly report generation."""
    url = f"{CERTWATCH_URL}/internal/send-monthly-report/{org_id}"
    headers = {
        "X-Operator-Token": OPERATOR_TOKEN,
        "Content-Type": "application/json"
    }
    
    print(f"📊 Generating monthly report for org: {org_id}")
    try:
        response = requests.post(url, headers=headers, timeout=30)
        print(f"   Status: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print(f"   ✅ {data.get('message')}")
            print(f"   Period: {data.get('period_start')} to {data.get('period_end')}")
            print(f"   Domains: {data.get('domains_count')}, Checks: {data.get('checks_count')}, Alerts: {data.get('alerts_count')}")
            print(f"   Email sent: {data.get('email_sent')}")
            return True
        else:
            print(f"   ❌ Error: {response.text}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"   ❌ Request error: {e}")
        return False


def main():
    print("=" * 60)
    print("MANUAL PATH B LOOP - Client Onboarding Simulation")
    print("=" * 60)
    print()
    
    # Step 1: Register a domain
    print("STEP 1: Register domain")
    print("-" * 40)
    domain_id = register_domain("cloudflare.com", 443, 1440)
    if not domain_id:
        print("❌ Failed to register domain")
        return False
    print()
    
    # Step 2: List domains
    print("STEP 2: List domains")
    print("-" * 40)
    fetch_domains()
    print()
    
    # Step 3: Trigger immediate check (need org ID)
    # Get org ID from the VulnScope test org
    print("STEP 3: Trigger immediate check")
    print("-" * 40)
    org_id = "4fd47065-8ed3-4c43-8719-db0a1adf9848"  # VulnScope Test Org
    trigger_check_now(org_id)
    print()
    
    # Step 4: Fetch alerts
    print("STEP 4: Fetch alerts")
    print("-" * 40)
    fetch_alerts()
    print()
    
    # Step 5: Generate monthly report
    print("STEP 5: Generate monthly report")
    print("-" * 40)
    generate_monthly_report(org_id)
    print()
    
    print("=" * 60)
    print("✅ MANUAL PATH B LOOP COMPLETE")
    print("=" * 60)
    return True


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)