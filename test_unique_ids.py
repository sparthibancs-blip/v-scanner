from scanner import scan_system

print("Multiple scan ID examples:")
for i in range(5):
    report = scan_system()
    scan_id = [item['value'] for item in report if item['title'] == 'Scan ID'][0]
    print(f"Scan {i+1}: {scan_id}")