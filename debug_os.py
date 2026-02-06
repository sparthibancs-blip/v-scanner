import platform
from scanner import get_detailed_os_info, discover_assets, os_vulnerability

print("=== Debugging OS Detection ===")

# Test the get_detailed_os_info function directly
os_info = get_detailed_os_info()
print(f"get_detailed_os_info(): {os_info}")

# Test the discover_assets function
assets = discover_assets()
print(f"discover_assets()['Operating System']: {assets['Operating System']}")

# Test the os_vulnerability function  
os_status, risk = os_vulnerability()
print(f"os_vulnerability(): {os_status}")

print("\n=== Analysis ===")
print("The issue is that both functions are adding '11' to the OS name")
print("get_detailed_os_info returns: Windows 11")
print("Then we add '11' again in the formatting")