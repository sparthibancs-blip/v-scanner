import json
import uuid
from datetime import datetime, timedelta
import random
import string

def generate_unique_scan_id():
    """Generate a unique scan ID with mixed characters"""
    # Combine random letters and numbers for better uniqueness
    chars = string.ascii_lowercase + string.digits
    random_part = ''.join(random.choices(chars, k=8))
    timestamp_part = hex(int(datetime.now().timestamp()))[-4:]  # Last 4 hex chars of timestamp
    return random_part + timestamp_part

# Create sample scan history data with unique IDs
sample_history = [
    {
        "timestamp": (datetime.now() - timedelta(hours=24)).isoformat(),
        "scan_id": generate_unique_scan_id(),
        "overall_risk": "MEDIUM",
        "risk_score": 45.2,
        "high_count": 1,
        "medium_count": 3,
        "low_count": 8,
        "open_ports": "445",
        "firewall_status": "Enabled"
    },
    {
        "timestamp": (datetime.now() - timedelta(hours=12)).isoformat(),
        "scan_id": generate_unique_scan_id(),
        "overall_risk": "LOW",
        "risk_score": 22.8,
        "high_count": 0,
        "medium_count": 2,
        "low_count": 10,
        "open_ports": "None detected",
        "firewall_status": "Enabled"
    },
    {
        "timestamp": datetime.now().isoformat(),
        "scan_id": generate_unique_scan_id(),
        "overall_risk": "MEDIUM",
        "risk_score": 38.5,
        "high_count": 1,
        "medium_count": 2,
        "low_count": 9,
        "open_ports": "445",
        "firewall_status": "Enabled"
    }
]

# Save sample data
with open('scan_history.json', 'w') as f:
    json.dump(sample_history, f, indent=2)

print("Sample scan history created!")
print(f"Created {len(sample_history)} sample scans")