#!/usr/bin/env python3
"""
VulnScope Integration Test Script
Simulates what the VulnScope backend will do when calling CertWatch API.
"""
import json
import requests
import sys

# Configuration
CERTWATCH_URL = "http://localhost:8000"
API_KEY = "cw_live_PEf14ypBDCglwaXXay2xLtTBMw2R5NJmWueVYMz6HKY"  # VulnScope Academic key

def test_ssl_check(domain: str = "github.com", port: int = 443):
    """Test the SSL check endpoint."""
    url = f"{CERTWATCH_URL}/v1/ssl/check"
    headers = {
        "Authorization": f"Bearer {API_KEY}",
        "Content-Type": "application/json"
    }
    payload = {"domain": domain, "port": port}
    
    print(f"🔍 Testing SSL check for {domain}:{port}")
    print(f"   URL: {url}")
    print(f"   Using API key: {API_KEY[:20]}...")
    print()
    
    try:
        response = requests.post(url, headers=headers, json=payload, timeout=30)
        
        print(f"📊 Status Code: {response.status_code}")
        print()
        
        if response.status_code == 200:
            data = response.json()
            print("✅ SUCCESS - Certificate Data:")
            print(f"   Domain: {data.get('domain')}")
            print(f"   Status: {data.get('status')}")
            print(f"   Checked At: {data.get('checked_at')}")
            print(f"   Duration: {data.get('duration_ms')}ms")
            print()
            
            cert = data.get('certificate', {})
            if cert:
                print("📜 Certificate Details:")
                print(f"   Subject: {cert.get('subject')}")
                print(f"   Issuer: {cert.get('issuer')}")
                print(f"   Not Before: {cert.get('not_before')}")
                print(f"   Not After: {cert.get('not_after')}")
                print(f"   Days Remaining: {cert.get('days_remaining')}")
                print(f"   Hostname Match: {cert.get('hostname_match')}")
                print(f"   Chain Trusted: {cert.get('chain_trusted')}")
                print(f"   SHA256 Fingerprint: {cert.get('sha256_fingerprint')}")
                print(f"   SANs: {cert.get('sans')}")
                print(f"   Serial Number: {cert.get('serial_number')}")
                print(f"   Signature Algorithm: {cert.get('signature_algorithm')}")
                print()
            
            tls = data.get('tls', {})
            if tls:
                print("🔐 TLS Details:")
                print(f"   Negotiated Version: {tls.get('negotiated_version')}")
                print(f"   Cipher: {tls.get('cipher')}")
                print(f"   Assessment Status: {tls.get('assessment_status')}")
                print()
            
            findings = data.get('findings', [])
            if findings:
                print("⚠️  Findings:")
                for f in findings:
                    print(f"   [{f.get('severity').upper()}] {f.get('title')}: {f.get('evidence')}")
                    print(f"   Remediation: {f.get('remediation')}")
                print()
            else:
                print("✅ No findings - certificate is healthy")
                print()
            
            return True
        else:
            print(f"❌ ERROR: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except requests.exceptions.RequestException as e:
        print(f"❌ REQUEST ERROR: {e}")
        return False


def test_usage():
    """Test the usage endpoint."""
    url = f"{CERTWATCH_URL}/v1/usage"
    headers = {"Authorization": f"Bearer {API_KEY}"}
    
    print(f"📈 Testing Usage Endpoint")
    print(f"   URL: {url}")
    print()
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        print(f"   Status Code: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print(f"   Period: {data.get('period')}")
            print(f"   Used: {data.get('used')}")
            print(f"   Limit: {data.get('limit')}")
            print(f"   Remaining: {data.get('remaining')}")
            print(f"   Rate Limit/Min: {data.get('rate_limit_per_minute')}")
            print(f"   Plan: {data.get('plan')}")
            print()
            return True
        else:
            print(f"   Error: {response.text}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"❌ REQUEST ERROR: {e}")
        return False


if __name__ == "__main__":
    print("=" * 60)
    print("VULNSCOPE INTEGRATION TEST")
    print("=" * 60)
    print()
    
    # Test SSL check
    success = test_ssl_check("github.com", 443)
    
    print("-" * 60)
    
    # Test usage
    test_usage()
    
    print("=" * 60)
    if success:
        print("✅ INTEGRATION TEST PASSED - CertWatch is ready for VulnScope!")
    else:
        print("❌ INTEGRATION TEST FAILED - Check the errors above")
    print("=" * 60)
    
    sys.exit(0 if success else 1)