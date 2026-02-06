import urllib.request
import json

# Test the dashboard API endpoints
try:
    # Test latest scan API
    with urllib.request.urlopen('http://127.0.0.1:5000/api/latest') as response:
        data = json.loads(response.read().decode())
        print("Latest scan API working!")
        print("Latest scan data:", json.dumps(data, indent=2))
    
    # Test history API
    with urllib.request.urlopen('http://127.0.0.1:5000/api/history') as response:
        history = json.loads(response.read().decode())
        print(f"\nHistory API working! Total scans: {len(history)}")
        if history:
            print("Most recent scan:", json.dumps(history[-1], indent=2))
            
except Exception as e:
    print(f"Error testing APIs: {e}")