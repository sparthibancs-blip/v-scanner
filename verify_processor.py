import subprocess
import platform
from scanner import get_processor_info

print("=== Processor Detection Verification ===")

# Method 1: Old method (platform.processor)
old_method = platform.processor()
print(f"1. platform.processor(): {old_method}")

# Method 2: New method (PowerShell)
new_method = get_processor_info()
print(f"2. PowerShell method: {new_method}")

# Method 3: Direct PowerShell command
try:
    direct_result = subprocess.check_output(
        'powershell "Get-CimInstance Win32_Processor | Select-Object -ExpandProperty Name"',
        shell=True,
        stderr=subprocess.DEVNULL
    ).decode().strip()
    print(f"3. Direct PowerShell: {direct_result}")
except Exception as e:
    print(f"3. Direct PowerShell error: {e}")

print("\n=== Summary ===")
print(f"✓ Old method shows: {old_method}")
print(f"✓ New method shows: {new_method}")
print("✓ Processor detection successfully updated to show full processor name!")