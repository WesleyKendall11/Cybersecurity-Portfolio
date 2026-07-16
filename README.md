#!/usr/bin/env python3
"""
Cybersecurity Portfolio Project
Log Analysis & Threat Detection Simulation
Detects brute-force attempts, suspicious logins, and anomalies
"""

import re
from collections import Counter
import datetime
import json
import os

class LogAnalyzer:
    def __init__(self):
        self.brute_force_threshold = 5  # failed attempts from same IP
    
    def parse_log_file(self, log_file_path):
        """Parse auth.log or similar system logs"""
        results = {
            "brute_force_attempts": [],
            "suspicious_ips": Counter(),
            "privilege_escalation": [],
            "summary": {}
        }
        
        if not os.path.exists(log_file_path):
            print(f"Error: File {log_file_path} not found.")
            return results

        with open(log_file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                timestamp_match = re.search(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})', line)
                timestamp = timestamp_match.group(1) if timestamp_match else "Unknown"
                
                # Brute force / Failed login detection
                if re.search(r'Failed password|authentication failure|Invalid user', line, re.I):
                    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    ip = ip_match.group(1) if ip_match else "Unknown"
                    results["brute_force_attempts"].append({"timestamp": timestamp, "ip": ip, "line": line.strip()})
                    results["suspicious_ips"][ip] += 1
                
                # Privilege escalation
                if re.search(r'sudo|su|root|privilege', line, re.I):
                    results["privilege_escalation"].append({"timestamp": timestamp, "line": line.strip()})

        # Generate summary
        results["summary"] = {
            "total_failed_logins": len(results["brute_force_attempts"]),
            "top_suspicious_ips": dict(results["suspicious_ips"].most_common(10)),
            "potential_brute_force_ips": {ip: count for ip, count in results["suspicious_ips"].items() if count >= self.brute_force_threshold}
        }
        
        return results

    def generate_report(self, results, output_file="threat_report.json"):
        """Save report as JSON"""
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=4)
        print(f"Report generated: {output_file}")

# ============== USAGE EXAMPLE ==============
if __name__ == "__main__":
    analyzer = LogAnalyzer()
    
    # Replace with your log file path (sample logs available online)
    log_path = "sample_auth.log"  
    
    print("Starting Log Analysis...")
    results = analyzer.parse_log_file(log_path)
    
    print(f"Total failed logins detected: {results['summary']['total_failed_logins']}")
    print("Top Suspicious IPs:", results['summary']['top_suspicious_ips'])
    
    analyzer.generate_report(results)
