import subprocess

def test_os_detection():
    try:
        # Test PowerShell method
        ps_command = 'powershell "(Get-ComputerInfo).WindowsBuildLabEx"'
        build_result = subprocess.check_output(
            ps_command,
            shell=True,
            stderr=subprocess.DEVNULL
        ).decode().strip()
        
        print(f"Build lab result: {build_result}")
        
        # Extract build number
        build_number = 0
        if build_result and '.' in build_result:
            build_number = int(build_result.split('.')[0])
        
        print(f"Extracted build number: {build_number}")
        
        # Determine OS
        if build_number >= 22000:
            os_name = "Windows 11"
        elif build_number >= 10240:
            os_name = "Windows 10"
        else:
            os_name = "Windows (other)"
        
        print(f"Detected OS: {os_name}")
        return os_name
        
    except Exception as e:
        print(f"Error: {e}")
        return "Detection failed"

if __name__ == "__main__":
    result = test_os_detection()
    print(f"\nFinal result: {result}")