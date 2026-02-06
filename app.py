from flask import Flask, render_template, jsonify
from scanner import scan_system, categorize_vulnerabilities, get_vulnerability_details, calculate_risk_score
import json
import os
from datetime import datetime
import threading

app = Flask(__name__)

# Simple data storage
SCAN_HISTORY_FILE = "scan_history.json"

def load_scan_history():
    """Load scan history from file"""
    if os.path.exists(SCAN_HISTORY_FILE):
        try:
            with open(SCAN_HISTORY_FILE, 'r') as f:
                return json.load(f)
        except:
            return []
    return []

def save_scan_to_history(report):
    """Save scan result to history"""
    history = load_scan_history()
    
    # Extract key metrics
    scan_data = {
        "timestamp": datetime.now().isoformat(),
        "scan_id": next((item["value"] for item in report if item["title"] == "Scan ID"), "Unknown"),
        "overall_risk": next((item["value"] for item in report if item["title"] == "Overall System Risk"), "LOW"),
        "risk_score": calculate_risk_score(report),
        "high_count": len([item for item in report if item["risk"] == "HIGH"]),
        "medium_count": len([item for item in report if item["risk"] == "MEDIUM"]),
        "low_count": len([item for item in report if item["risk"] == "LOW"]),
        "open_ports": next((item["value"] for item in report if item["title"] == "Open Network Ports"), "None"),
        "firewall_status": next((item["value"] for item in report if item["title"] == "Firewall Status"), "Unknown")
    }
    
    history.append(scan_data)
    
    
    with open(SCAN_HISTORY_FILE, 'w') as f:
        json.dump(history, f, indent=2)
    
    return scan_data



# Global state for tracking scan progress
scan_state = {
    "status": "IDLE",
    "progress": 0,
    "message": "",
    "report": None
}

def update_progress(message):
    global scan_state
    scan_state["message"] = message
    # Estimate progress based on message keywords
    if "INITIALIZING" in message: scan_state["progress"] = 5
    elif "OS ARCHITECTURE" in message: scan_state["progress"] = 12
    elif "NETWORK TOPOLOGY" in message: scan_state["progress"] = 20
    elif "ENDPOINT PROTECTION" in message: scan_state["progress"] = 30
    elif "PATCH STATUS" in message: scan_state["progress"] = 40
    elif "STORAGE HEALTH" in message: scan_state["progress"] = 48
    elif "CORE SERVICES" in message: scan_state["progress"] = 55
    elif "PRIVILEGE ESCALATION" in message: scan_state["progress"] = 62
    elif "RESIDENT PROCESSES" in message: scan_state["progress"] = 70
    elif "STARTUP REGISTRY" in message: scan_state["progress"] = 78
    elif "SECURITY POLICIES" in message: scan_state["progress"] = 85
    elif "SCANNING SELECTIVE" in message: scan_state["progress"] = 90
    elif "SUPPLEMENTAL SECURITY" in message: scan_state["progress"] = 95
    elif "FINALIZING" in message: scan_state["progress"] = 98

def run_background_scan():
    global scan_state
    try:
        report = scan_system(progress_callback=update_progress)
        save_scan_to_history(report)
        scan_state["report"] = report
        scan_state["status"] = "COMPLETED"
        scan_state["progress"] = 100
    except Exception as e:
        scan_state["status"] = "ERROR"
        scan_state["message"] = f"Error: {str(e)}"

@app.route("/")
def intro():
    return render_template("intro.html")

@app.route("/home")
def home():
    return render_template("index.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/scanning")
def scanning():
    return render_template("scanning.html")

@app.route("/api/start-scan")
def start_scan():
    """Trigger a new scan in the background"""
    global scan_state
    # Only start if not already scanning
    if scan_state["status"] != "SCANNING":
        scan_state = {
            "status": "SCANNING",
            "progress": 0,
            "message": "Initializing...",
            "report": None
        }
        thread = threading.Thread(target=run_background_scan)
        thread.daemon = True
        thread.start()
    return jsonify({"status": "started"})

@app.route("/api/progress")
def get_progress():
    """API endpoint to get current scan progress"""
    return jsonify({
        "status": scan_state["status"],
        "progress": scan_state["progress"],
        "message": scan_state["message"]
    })

@app.route("/scan")
def scan_results():
    """Show the results once scanning is done"""
    global scan_state
    if scan_state["status"] == "COMPLETED" and scan_state["report"]:
        report = scan_state["report"]
        # Reset state for next time
        # scan_state["status"] = "IDLE" 
        return render_template("result.html", report=report)
    
    # If hit directly without a completed scan, redirect home or re-scan
    return render_template("index.html")

@app.route("/dashboard")
def dashboard():
    """Main dashboard overview"""
    history = load_scan_history()
    latest_scan = history[-1] if history else None
    
    # Calculate summary statistics
    total_scans = len(history)
    avg_risk_score = sum(scan["risk_score"] for scan in history) / total_scans if total_scans > 0 else 0
    
    # Get all scans for history list
    recent_scans = history
    
    return render_template("dashboard.html", 
                         latest_scan=latest_scan,
                         history=history,
                         total_scans=total_scans,
                         avg_risk_score=round(avg_risk_score, 1),
                         recent_scans=recent_scans)

@app.route("/api/history")
def api_history():
    """API endpoint for scan history data"""
    history = load_scan_history()
    return jsonify(history)

@app.route("/api/latest")
def api_latest():
    """API endpoint for latest scan data"""
    history = load_scan_history()
    latest = history[-1] if history else None
    return jsonify(latest)

@app.route("/analysis")
def analysis():
    """One-off analysis run (sync)"""
    report = scan_system() # Runs sync for direct analysis page
    categorized = categorize_vulnerabilities(report)
    details = get_vulnerability_details()
    return render_template("analysis.html", report=report, categorized=categorized, details=details)

@app.route("/solutions")
def solutions():
    """Solutions and remediation guidance page"""
    details = get_vulnerability_details()
    return render_template("solutions.html", details=details)



if __name__ == "__main__":
    app.run(debug=True)
