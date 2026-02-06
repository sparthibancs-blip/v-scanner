import json

# Load and display scan IDs
with open('scan_history.json', 'r') as f:
    data = json.load(f)

print("Generated Scan IDs:")
for i, scan in enumerate(data, 1):
    print(f"{i}. {scan['scan_id']}")

print(f"\nTotal scans: {len(data)}")