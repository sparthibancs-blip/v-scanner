import sys
import os
sys.path.append('.')

from scanner import scan_system

print("=== Current Scanner Output ===")
report = scan_system()

# Find and display OS and Processor information
for item in report:
    if "Operating System" in item["title"]:
        print(f"Operating System: {item['value']} (Risk: {item['risk']})")
    elif "Processor" in item["title"]:
        print(f"Processor: {item['value']} (Risk: {item['risk']})")

print("\n=== Full Report ===")
for item in report:
    print(f"{item['title']}: {item['value']} [{item['risk']}]")