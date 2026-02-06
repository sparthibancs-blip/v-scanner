import platform
import socket
import subprocess
import uuid
import time
from datetime import datetime

def run_command_with_timeout(command, timeout=10, shell=True):
    """Run a subprocess command with a timeout"""
    try:
        return subprocess.check_output(
            command,
            shell=shell,
            stderr=subprocess.DEVNULL,
            timeout=timeout
        ).decode().strip()
    except subprocess.TimeoutExpired:
        print(f"[WARNING] Command timed out after {timeout}s: {command}")
        return ""
    except Exception as e:
        print(f"[ERROR] Command failed: {command}. Error: {e}")
        return ""

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3389, 5900, 8080]


# ---------------- ASSET DISCOVERY ----------------
def discover_assets():
    hostname = socket.gethostname()
    ip = socket.gethostbyname(hostname)
    
    # Use the improved OS detection
    os_info = get_detailed_os_info()
    os_name = os_info["name"]
    # Don't add version number since get_detailed_os_info already includes it for Windows 11
    os_display = os_name
    
    # Get detailed processor information
    processor = get_processor_info()

    return {
        "Hostname": hostname,
        "IP Address": ip,
        "Operating System": os_display,
        "Processor": processor
    }

def get_processor_info():
    """Get detailed processor information"""
    try:
        # Try to get full processor name from PowerShell
        ps_command = 'powershell "Get-CimInstance Win32_Processor | Select-Object -ExpandProperty Name"'
        result = run_command_with_timeout(ps_command, timeout=15)
        
        if result:
            return result
    except:
        pass
    
    # Fallback to platform.processor()
    return platform.processor() or "Unknown Processor"


# ---------------- INTERNET CHECK ----------------
def check_network():
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=2)
        return "Connected", "LOW"
    except:
        return "Disconnected", "MEDIUM"


# ---------------- FIREWALL CHECK ----------------
def check_firewall():
    try:
        output = run_command_with_timeout("netsh advfirewall show allprofiles", timeout=10)

        if "ON" in output:
            return "Enabled", "LOW"
        if not output:
            return "Unknown", "MEDIUM"
        return "Disabled", "HIGH"
    except:
        return "Unknown", "MEDIUM"


# ---------------- PORT SCANNING ----------------
def port_scan(ip):
    open_ports = []
    for port in COMMON_PORTS:
        try:
            s = socket.socket()
            s.settimeout(0.1)
            s.connect((ip, port))
            open_ports.append(port)
            s.close()
        except:
            pass
    return open_ports


# ---------------- OS RISK CHECK ----------------
def os_vulnerability():
    # Get detailed OS information
    os_info = get_detailed_os_info()
    risk = "LOW"
    
    # Use the name directly since get_detailed_os_info already includes version for Windows 11
    os_display = os_info["name"]
    
    if os_info["build"] < 10240:  # Below Windows 10 minimum
        risk = "MEDIUM"

    return os_display, risk

def get_detailed_os_info():
    """Get detailed OS information including build number"""
    try:
        # Try PowerShell method first (more reliable for Windows 11 detection)
        ps_command = 'powershell "(Get-ComputerInfo).WindowsBuildLabEx"'
        build_result = run_command_with_timeout(ps_command, timeout=15)
        
        # Extract build number from build lab string (format: 26100.1.amd64fre...)
        build_number = 0
        if build_result and '.' in build_result:
            build_number = int(build_result.split('.')[0])
        
        # Determine OS version based on build number
        os_name = "Windows"
        if build_number >= 22000:
            os_name = "Windows 11"
        elif build_number >= 10240:  # Windows 10 minimum build
            os_name = "Windows 10"
        elif build_number >= 9200:   # Windows 8 minimum build
            os_name = "Windows 8"
        elif build_number >= 7600:   # Windows 7 minimum build
            os_name = "Windows 7"
        
        return {
            "name": os_name,
            "build": build_number
        }
    except:
        # Fallback to basic platform info
        try:
            # Try alternative PowerShell method
            ps_name_command = 'powershell "(Get-ComputerInfo).WindowsProductName"'
            name_result = run_command_with_timeout(ps_name_command, timeout=15)
            
            # Extract build number from version info
            ps_version_command = 'powershell "(Get-ComputerInfo).WindowsVersion"'
            version_result = run_command_with_timeout(ps_version_command, timeout=15)
            
            build_number = int(version_result) if version_result.isdigit() else 0
            
            # Determine OS based on name
            os_name = "Windows"
            if "Windows 11" in name_result:
                os_name = "Windows 11"
            elif "Windows 10" in name_result:
                os_name = "Windows 10"
            elif "Windows 8" in name_result:
                os_name = "Windows 8"
            elif "Windows 7" in name_result:
                os_name = "Windows 7"
            
            return {
                "name": os_name,
                "build": build_number
            }
        except:
            # Ultimate fallback
            return {
                "name": platform.system() + " " + platform.release(),
                "build": 0
            }


# ---------------- ANTIVIRUS CHECK ----------------
def check_antivirus():
    """Query Windows Security Center for Antivirus status"""
    try:
        # Use PowerShell as WMIC is deprecated/missing in modern Windows
        ps_cmd = 'powershell "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object -ExpandProperty displayName"'
        output = run_command_with_timeout(ps_cmd, timeout=15)

        if not output:
            return "No Antivirus found", "HIGH"
        
        # Split by lines in case multiple products are found
        av_names = [line.strip() for line in output.splitlines() if line.strip()]
        if av_names:
            return f"Found: {', '.join(av_names)}", "LOW"
        
        return "Antivirus Alert", "MEDIUM"
    except:
        return "Detection Failed", "MEDIUM"


# ---------------- UAC STATUS CHECK ----------------
def check_uac():
    """Check User Account Control (UAC) registry setting"""
    try:
        # Registry path for UAC ConsentPromptBehaviorAdmin
        reg_command = 'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v ConsentPromptBehaviorAdmin'
        output = run_command_with_timeout(reg_command, timeout=10)

        # 0 = Elevate without prompting (Disabled)
        # 2, 5 = Prompt for consent/credentials (Enabled)
        if "0x0" in output:
            return "Disabled (High Risk)", "HIGH"
        return "Enabled", "LOW"
    except:
        return "Unknown", "MEDIUM"


# ---------------- SUSPICIOUS PROCESS DETECTION ----------------
def check_suspicious_processes():
    """Scan running processes for anomalies"""
    suspicious_names = [
        "miner.exe", "mimikatz.exe", "pingsender.exe", "wireshark.exe", 
        "angryip.exe", "nmap.exe", "putty.exe", "anydesk.exe", "teamviewer.exe"
    ]
    found = []
    try:
        # Use a faster powershell query for process names
        ps_cmd = 'powershell -Command "Get-Process | Select-Object -ExpandProperty Name"'
        output = run_command_with_timeout(ps_cmd, timeout=15).lower()

        for name in suspicious_names:
            # Match without .exe in expansion
            base_name = name.lower().replace(".exe", "")
            if base_name in output:
                found.append(name)
        
        if found:
            return f"Detected: {', '.join(found)}", "HIGH"
        return "Clean", "LOW"
    except:
        return "Unknown", "MEDIUM"


# ---------------- AUTO-RUN INSPECTION ----------------
def check_autorun_risks():
    """Inspect Registry 'Run' keys for suspicious startup entries"""
    try:
        reg_path = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        output = run_command_with_timeout(f'reg query "{reg_path}"', timeout=10)
        
        # Look for suspicious strings in startup commands (e.g., temp folders, powershell hidden)
        suspicious_indicators = ["temp\\", "appdata\\", "-w hidden", "bypass"]
        risks = []
        for line in output.splitlines():
            if any(ind in line.lower() for ind in suspicious_indicators):
                risks.append(line.split("    ")[0].strip())
        
        if risks:
            return f"Suspicious: {', '.join(risks)}", "MEDIUM"
        return "Secure", "LOW"
    except:
        return "Safe", "LOW"


# ---------------- NEW SECURITY CHECKS ----------------
def check_defender_status():
    """Check if Windows Defender real-time protection is enabled"""
    try:
        ps_command = 'powershell "Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled"'
        result = run_command_with_timeout(ps_command, timeout=15)
        
        if "True" in result:
            return "Active", "LOW"
        return "Inactive", "HIGH"
    except:
        return "Unknown", "MEDIUM"

def check_rdp_status():
    """Check if Remote Desktop is enabled"""
    try:
        # Check Terminal Server fDenyTSConnections registry key
        reg_command = 'reg query "HKLM\\System\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections'
        output = run_command_with_timeout(reg_command, timeout=10)
        
        # 0 = Enabled, 1 = Disabled
        if "0x0" in output:
            return "Enabled (Risk if unused)", "MEDIUM"
        return "Disabled", "LOW"
    except:
        return "Unknown", "MEDIUM"

def check_guest_account():
    """Check if the Guest account is active"""
    try:
        cmd = 'net user guest'
        output = run_command_with_timeout(cmd, timeout=10)
        
        if "Account active               Yes" in output:
            return "Active (High Risk)", "HIGH"
        return "Inactive", "LOW"
    except:
        return "Inactive", "LOW"

def check_windows_updates():
    """Check the date of the last installed Windows Update"""
    try:
        ps_cmd = 'powershell "(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn.ToShortDateString()"'
        output = run_command_with_timeout(ps_cmd, timeout=15)
        
        if output:
            return f"Last Update: {output}", "LOW"
        return "No recent updates found", "MEDIUM"
    except:
        return "Unknown Update Status", "MEDIUM"

def check_disk_space():
    """Analyze primary drive disk space usage"""
    try:
        ps_cmd = 'powershell "(Get-CimInstance Win32_LogicalDisk -Filter \\"DeviceID=\'C:\'\\").FreeSpace / (Get-CimInstance Win32_LogicalDisk -Filter \\"DeviceID=\'C:\'\\").Size"'
        output = run_command_with_timeout(ps_cmd, timeout=15)
        
        if output:
            free_ratio = float(output)
            usage_percent = round((1 - free_ratio) * 100, 1)
            risk = "LOW"
            if usage_percent > 90:
                risk = "HIGH"
            elif usage_percent > 75:
                risk = "MEDIUM"
            return f"Disk Usage: {usage_percent}%", risk
        return "Unknown", "MEDIUM"
    except:
        return "Error checking disk", "MEDIUM"

def check_system_services():
    """Check for critical system services that should be running"""
    try:
        # Check Spooler and WinDefend as basic indicators
        ps_cmd = 'powershell "Get-Service -Name Spooler, WinDefend | Select-Object -Property Name, Status | ConvertTo-Json"'
        output = run_command_with_timeout(ps_cmd, timeout=15)
        
        if output:
            import json
            services = json.loads(output)
            stopped = [s['Name'] for s in services if s['Status'] != 4] # 4 is Running
            if stopped:
                return f"Stopped Service: {', '.join(stopped)}", "MEDIUM"
            return "Critical Services Running", "LOW"
        return "Unknown", "LOW"
    except:
        return "Unknown", "LOW"



# ---------------- WEAK CONFIG DETECTION ----------------
def weak_configuration(open_ports, firewall_risk):
    if firewall_risk == "HIGH" and open_ports:
        return "Critical exposure detected", "HIGH"
    if firewall_risk == "HIGH":
        return "Firewall disabled", "HIGH"
    if open_ports:
        return "Exposed services detected", "MEDIUM"
    return "No weak configuration found", "LOW"


# ---------------- RISK ENGINE ----------------
def calculate_overall_risk(report):
    score_map = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    score = sum(score_map[item["risk"]] for item in report)
    avg = score / len(report)

    if avg < 1.5:
        return "LOW"
    elif avg < 2.3:
        return "MEDIUM"
    return "HIGH"


# ---------------- CATEGORIZED ANALYSIS ----------------
def categorize_vulnerabilities(report):
    """Categorize vulnerabilities by severity level"""
    high_risk = []
    medium_risk = []
    low_risk = []
    
    for item in report:
        if item["risk"] == "HIGH":
            high_risk.append(item)
        elif item["risk"] == "MEDIUM":
            medium_risk.append(item)
        else:
            low_risk.append(item)
    
    return {
        "high": high_risk,
        "medium": medium_risk,
        "low": low_risk,
        "summary": {
            "total": len(report),
            "high_count": len(high_risk),
            "medium_count": len(medium_risk),
            "low_count": len(low_risk),
            "risk_score": calculate_risk_score(report)
        }
    }

def calculate_risk_score(report):
    """Calculate overall risk score (0-100)"""
    score_map = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    total_score = sum(score_map[item["risk"]] for item in report)
    max_possible = len(report) * 3
    return round((total_score / max_possible) * 100, 1)

def get_vulnerability_details():
    """Get detailed vulnerability descriptions and recommendations"""
    return {
        "HIGH": [
            {
                "title": "Antivirus Missing/Disabled",
                "description": "No active antivirus software detected or real-time protection is off",
                "impact": "Extreme vulnerability to malware and ransomware",
                "recommendation": "Install or enable a reputable antivirus solution",
                "remediation": "Open Windows Security. Navigate to 'Virus & threat protection'. Click on 'Manage settings' under Virus & threat protection settings. Ensure 'Real-time protection' is turned ON. If no antivirus is installed, download and install a reputable security solution."
            },
            {
                "title": "Windows Defender Status (Inactive)",
                "description": "Windows Defender real-time protection is currently turned off or disabled.",
                "impact": "The system is vulnerable to malware, viruses, and other immediate security threats that Defender would normally block.",
                "recommendation": "Enable Windows Defender real-time protection immediately.",
                "remediation": "Click Start and type 'Windows Security'. Open 'Windows Security' app. Click on 'Virus & threat protection'. Under 'Virus & threat protection settings', click 'Manage settings'. Switch 'Real-time protection' to On. If prompted by User Account Control, click 'Yes'."

            },
            {
                "title": "Guest Account Active",
                "description": "The built-in Guest account is currently enabled",
                "impact": "Potential unauthorized access with minimal credentials",
                "recommendation": "Disable the Guest account",
                "remediation": "Open the Command Prompt as Administrator. Type 'net user guest /active:no' and press Enter. Verify the status by running 'net user guest' to ensure 'Account active' is No."
            },
            {
                "title": "UAC Disabled",
                "description": "User Account Control is disabled, allowing applications to run with full system privileges without consent",
                "impact": "Major risk - malicious software can alter system files silently",
                "recommendation": "Enable UAC to 'Always Notify' or the default level",
                "remediation": "Open the Start menu and type 'UAC'. Select 'Change User Account Control settings'. Move the slider to the 'Always notify' or 'Notify me only when apps try to make changes' level. Click 'OK' to save changes. Restart your computer if prompted."
            },
            {
                "title": "Suspicious Processes",
                "description": "Known security tools or potentially malicious executables are currently running",
                "impact": "High risk - potential active attack or unauthorized monitoring",
                "recommendation": "Terminate suspicious processes and run a full system scan",
                "remediation": "Open Task Manager (Ctrl + Shift + Esc). Go to the 'Details' tab. Right-click the suspicious process and select 'End Task'. Right-click again and select 'Open file location' to investigate the source. Run a full antivirus scan immediately."
            },
            {
                "title": "Open Network Ports",
                "description": "Unnecessary network ports (like 3389, 445) are exposed",
                "impact": "High security risk - remote exploitation possible",
                "recommendation": "Close unused ports and configure firewall rules",
                "remediation": "Open 'Windows Defender Firewall with Advanced Security'. Click 'Inbound Rules'. Find rules related to the open ports (e.g., File and Printer Sharing). Right-click and select 'Disable Rule'. Alternatively, disable the service using the port in 'Services.msc'."
            },
            {
                "title": "Firewall Disabled",
                "description": "System firewall is turned off, leaving the system vulnerable to network attacks",
                "impact": "Critical security gap - no network protection",
                "recommendation": "Enable Windows Firewall immediately",
                "remediation": "Open Windows Security. Go to 'Firewall & network protection'. Click 'Restore firewalls to default' or manually turn on protection for Member, Private, and Public networks."
            },
            {
                "title": "Critical Exposure",
                "remediation": "First, enable the Windows Firewall in 'Firewall & network protection'. Second, go to 'Advanced settings' and block all unsolicited inbound connections. Third, run a full security scan to ensure no compromise has occurred."
            },
            {
                "title": "Disk Usage",
                "description": "The primary system drive (C:) is nearly full",
                "impact": "High risk - system instability, failed updates, and inability to write logs or temporary files",
                "recommendation": "Free up disk space immediately by deleting unnecessary files or uninstalling unused apps",
                "remediation": "Open 'Disk Cleanup' or 'Storage Settings'. Delete temporary files. Empty the Recycle Bin. Move large files to another drive."
            }
        ],
        "MEDIUM": [
            {
                "title": "Disk Usage",
                "description": "Primary system drive is reaching its capacity limits",
                "impact": "Potential system slowdowns and issues with Windows Updates",
                "recommendation": "Clean up temporary files and review large applications",
                "remediation": "Run 'Disk Cleanup'. Use 'Storage Sense' to automatically free up space. Review the 'Downloads' folder for large files."
            },
            {
                "title": "Last Update",
                "description": "Windows Update has not been run recently or the status is unknown",
                "impact": "System may be missing critical security patches for known vulnerabilities",
                "recommendation": "Check for and install the latest Windows Updates",
                "remediation": "Go to 'Settings' > 'Windows Update'. Click 'Check for updates'. Install all available security and quality updates. Restart if required."
            },
            {
                "title": "Stopped Service",
                "description": "Critical system services (like Print Spooler or Windows Defender) are not running",
                "impact": "Reduced system functionality or weakened security posture",
                "recommendation": "Start the stopped services or investigate why they failed",
                "remediation": "Open 'Services.msc'. Find the affected service. Right-click and select 'Start'. Set 'Startup type' to 'Automatic'."
            },
            {
                "title": "RDP Enabled",
                "description": "Remote Desktop Protocol (RDP) is enabled on this system",
                "impact": "Moderate risk - potential target for brute-force attacks",
                "recommendation": "Disable RDP if not strictly necessary",
                "remediation": "Settings > System > Remote Desktop > Disable"
            },
            {
                "title": "Suspicious Startup Entry",
                "description": "A program is set to run automatically from a non-standard or suspicious location",
                "impact": "Moderate risk - potential persistence mechanism for malware",
                "recommendation": "Review startup programs and remove unrecognized entries",
                "remediation": "Check Task Manager > Startup tab or use 'Autoruns' for Windows"
            },
            {
                "title": "Network Disconnected",
                "description": "System has limited or no internet connectivity",
                "impact": "Limited updates and monitoring capabilities",
                "recommendation": "Check network configuration and connectivity",
                "remediation": "Verify network adapter settings and router connectivity"
            },
            {
                "title": "Exposed Services",
                "description": "Some network services are accessible from external networks",
                "impact": "Moderate security risk - potential information disclosure",
                "recommendation": "Review and restrict service access",
                "remediation": "Configure service-specific firewall rules and access controls"
            },
            {
                "title": "Windows Defender Status (Unknown)",
                "description": "The scanner was unable to determine the current status of Windows Defender real-time protection.",
                "impact": "Uncertain security posture. Protection might be inactive without the user being aware.",
                "recommendation": "Manually verify the status of Windows Defender.",
                "remediation": "Open 'Windows Security' from the Start menu. Navigate to 'Virus & threat protection'. Ensure that there are no red or yellow warning icons. Check if 'Real-time protection' is active in settings. If using a third-party antivirus, ensure it is reporting as active to Windows."

            },
            {
                "title": "OS Version Warning",
                "description": "Operating system version may have known vulnerabilities",
                "impact": "Medium security risk - potential exploitation of known issues",
                "recommendation": "Ensure all security updates are installed",
                "remediation": "Check for Windows Updates and install latest security patches"
            }
        ],
        "LOW": [
            {
                "title": "Windows Defender Active",
                "description": "Windows Defender is actively protecting the system",
                "impact": "Positive security posture",
                "recommendation": "Ensure virus definitions are regularlly updated",
                "remediation": "N/A"
            },
            {
                "title": "System Information",
                "description": "Basic system identification data",
                "impact": "Informational - no security risk",
                "recommendation": "None required",
                "remediation": "N/A"
            },
            {
                "title": "Network Connected",
                "description": "System has proper internet connectivity",
                "impact": "Positive - enables updates and monitoring",
                "recommendation": "Maintain current configuration",
                "remediation": "N/A"
            },
            {
                "title": "Firewall Enabled",
                "description": "System firewall is properly configured and active",
                "impact": "Positive security control",
                "recommendation": "Continue monitoring firewall status",
                "remediation": "N/A"
            },
            {
                "title": "No Open Ports",
                "description": "No unnecessary network ports are currently exposed",
                "impact": "Positive security posture",
                "recommendation": "Regular security scanning recommended",
                "remediation": "N/A"
            }
        ]
    }


# ---------------- MAIN SCANNER ----------------
def scan_system(progress_callback=None):
    def update_progress(msg):
        if progress_callback:
            progress_callback(msg)

    start_time = time.time()
    # Generate more unique scan ID using full UUID
    scan_id = str(uuid.uuid4()).replace('-', '')[:12]  # 12 character unique ID
    report = []

    # Scan metadata
    update_progress("INITIALIZING AUDIT MODULES...")
    start_time = time.time()
    
    report.append({
        "title": "Scan ID",
        "value": scan_id,
        "risk": "LOW"
    })

    report.append({
        "title": "Scan Time",
        "value": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "risk": "LOW"
    })

    # Asset discovery
    update_progress("ANALYZING OS ARCHITECTURE...")
    t_module = time.time()
    assets = discover_assets()
    print(f"[PERF] Asset Discovery: {time.time() - t_module:.2f}s")
    
    for key, value in assets.items():
        report.append({
            "title": key,
            "value": value,
            "risk": "LOW"
        })

    ip = assets["IP Address"]

    # OS risk
    t_module = time.time()
    os_info, os_risk = os_vulnerability()
    print(f"[PERF] OS Vulnerability: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "OS Security Status",
        "value": os_info,
        "risk": os_risk
    })

    # Network
    update_progress("MAPPING NETWORK TOPOLOGY...")
    t_module = time.time()
    net_status, net_risk = check_network()
    print(f"[PERF] Network Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "Network Connectivity",
        "value": net_status,
        "risk": net_risk
    })

    # Antivirus
    update_progress("CHECKING ENDPOINT PROTECTION...")
    t_module = time.time()
    av_status, av_risk = check_antivirus()
    print(f"[PERF] AV Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "Antivirus Protection",
        "value": av_status,
        "risk": av_risk
    })

    # Windows Update
    update_progress("CHECKING SYSTEM PATCH STATUS...")
    update_msg, update_risk = check_windows_updates()
    report.append({"title": "Windows Update Status", "value": update_msg, "risk": update_risk})

    # Disk Space
    update_progress("ANALYZING STORAGE HEALTH...")
    disk_msg, disk_risk = check_disk_space()
    report.append({"title": "Disk Space Analysis", "value": disk_msg, "risk": disk_risk})

    # System Services
    update_progress("AUDITING CORE SERVICES...")
    svc_msg, svc_risk = check_system_services()
    report.append({"title": "System Services Status", "value": svc_msg, "risk": svc_risk})

    # UAC
    update_progress("AUDITING PRIVILEGE ESCALATION...")
    t_module = time.time()
    uac_status, uac_risk = check_uac()
    print(f"[PERF] UAC Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "User Account Control (UAC)",
        "value": uac_status,
        "risk": uac_risk
    })

    # Processes
    update_progress("ANALYZING RESIDENT PROCESSES...")
    t_module = time.time()
    proc_status, proc_risk = check_suspicious_processes()
    print(f"[PERF] Process Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "Suspicious Processes",
        "value": proc_status,
        "risk": proc_risk
    })

    # Startup
    update_progress("INSPECTING STARTUP REGISTRY...")
    t_module = time.time()
    start_status, start_risk = check_autorun_risks()
    print(f"[PERF] Startup Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "Startup Configuration",
        "value": start_status,
        "risk": start_risk
    })

    # Firewall
    update_progress("EVALUATING SECURITY POLICIES...")
    t_module = time.time()
    fw_status, fw_risk = check_firewall()
    print(f"[PERF] Firewall Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "Firewall Status",
        "value": fw_status,
        "risk": fw_risk
    })

    # Port scan
    update_progress("SCANNING SELECTIVE PORTS...")
    t_module = time.time()
    open_ports = port_scan(ip)
    print(f"[PERF] Port Scan: {time.time() - t_module:.2f}s")
    
    if open_ports:
        report.append({
            "title": "Open Network Ports",
            "value": ", ".join(map(str, open_ports)),
            "risk": "HIGH"
        })
    else:
        report.append({
            "title": "Open Network Ports",
            "value": "None detected",
            "risk": "LOW"
        })

    # Weak configuration
    update_progress("FINALIZING CRYPTOGRAPHIC REPORT...")
    t_module = time.time()
    weak_msg, weak_risk = weak_configuration(open_ports, fw_risk)
    print(f"[PERF] Weak Config Check: {time.time() - t_module:.2f}s")
    
    report.append({
        "title": "Configuration Analysis",
        "value": weak_msg,
        "risk": weak_risk
    })

    # Additional Security Checks
    update_progress("RUNNING SUPPLEMENTAL SECURITY AUDITS...")
    
    # Windows Defender
    def_msg, def_risk = check_defender_status()
    report.append({"title": "Windows Defender Status", "value": def_msg, "risk": def_risk})
    
    # RDP
    rdp_msg, rdp_risk = check_rdp_status()
    report.append({"title": "Remote Desktop (RDP)", "value": rdp_msg, "risk": rdp_risk})
    
    # Guest Account
    guest_msg, guest_risk = check_guest_account()
    report.append({"title": "Guest Account Status", "value": guest_msg, "risk": guest_risk})


    # Final duration calculation
    t_end = time.time()
    scan_duration = round(t_end - start_time, 2)
    report.append({
        "title": "Scan Duration",
        "value": f"{scan_duration} seconds",
        "risk": "LOW"
    })

    # Overall risk
    overall = calculate_overall_risk(report)
    report.insert(0, {
        "title": "Overall System Risk",
        "value": overall,
        "risk": overall
    })

    return report


if __name__ == "__main__":
    print("Starting Diagnostic Scan...")
    results = scan_system(progress_callback=print)
    print("\nScan Results Summary:")
    for item in results:
        print(f"- {item['title']}: {item['value']} [{item['risk']}]")


