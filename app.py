import os
import json
import logging
from datetime import datetime
from flask import Flask, request, jsonify
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

@app.route("/alert", methods=["POST"])
def recieve_alert():
	payload = request.get_json(force=True)
	logging.info(f"Alert recieved: {json.dumps(payload, indent=2)}")

	result = payload.get("result", {})
	src_ip = result.get("src_ip", "unkown")
	attempts = result.get("attempts", "0")
	users = result.get("usernames", "unknown")
	severity = result.get("severity", "MEDIUM")
	alert_t = result.get("alert_type", "UNKNOWN")

	save_report(src_ip, attempts, users, severity, alert_t)

	return jsonify({"status": "ok", "message": "Alert recieved"}), 200

def save_report(src_ip, attempts, users, severity, alert_type):
	os.makedirs("reports", exist_ok=True)
	ts = datetime.now().strftime("%Y%m%d_%H%MS")
	filename = f"reports/{ts}_{alert_type}_{src_ip.replace('.','_')}.md"

	content = f"""# Security Alert Report

**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Alert Type:** {alert_type}
**Source IP:** {src_ip}
**Attempts:** {attempts}
**Usernames:** {users}
**Severity:** {severity}

** What Happened
A {alert_type} alert was triggered by Splunk
Source IP {src_ip} made {attempts} failed login attempts.

## Recommended Actions
1. Block the IP immediately: 'sudo ufw deny from {src_ip}'
2. Check if any attempts succeeded: 'grep "{src_ip}" /var/log/auth.log'
3. Review all activity from this IP: 'grep "{src_ip}" /var/log/syslog'
"""
	with open(filename, "w") as f:
		f.write(content)

	logging.info(f"Report saved: {filename}")

if __name__ == "__main__":
	app.run(host="0.0.0.0", port=5001, debug=True)
