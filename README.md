# Cybersecurity-Portfolio
Cybersecurity-Portfolio
import re
from collections import Counter

def analyze_logs(log_file):
    brute_force = []
    with open(log_file, 'r') as f:
        for line in f:
            if re.search(r'Failed password|authentication failure', line):
                ip = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                if ip:
                    brute_force.append(ip.group(1))
    print("Suspicious IPs:", Counter(brute_force).most_common(5))
