import requests
import json

# Test the dashboard API endpoints
try:
    # Test latest scan API
    response = requests.get('http://127.0.0.1:5000/api/latest')
    print("Latest scan API response:", response.status_code)
    if response.status_code == 200:
        print("Latest scan data:", json.dumps(response.json(), indent=2))
    
    # Test history API
    response = requests.get('http://127.0.0.1:5000/api/history')
    print("\nHistory API response:", response.status_code)
    if response.status_code == 200:
        history = response.json()
        print(f"Total scans in history: {len(history)}")
        if history:
            print("Most recent scan:", json.dumps(history[-1], indent=2))
            
except Exception as e:
    print(f"Error testing APIs: {e}")