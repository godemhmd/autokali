import re

class AuditorSanityChecker:
    def audit_records(self, records: list) -> dict:
        verified_findings = []
        technical_errors = []

        for rec in records:
            step = rec.get("step")
            tool = rec.get("tool", "unknown")
            cmd = rec.get("command", "")
            reason = rec.get("reason", "")
            status = rec.get("status", "SUCCESS")
            exit_code = rec.get("exit_code", 0)
            output = rec.get("output", "")

            if status in ("TIMEOUT", "MISSING_TOOL", "SYNTAX_ERROR", "EXECUTION_ERROR", "PERMISSION_DENIED"):
                technical_errors.append({
                    "step": step, "tool": tool, "command": cmd,
                    "status": status, "reason": rec.get("error_reason") or status
                })
                continue

            if exit_code != 0 and not output.strip():
                technical_errors.append({
                    "step": step, "tool": tool, "command": cmd,
                    "status": status, "reason": rec.get("error_reason") or f"Exit code {exit_code}"
                })
                continue

            if tool == "nmap":
                for line in output.splitlines():
                    if re.search(r"^\d+/(tcp|udp)\s+open\s+", line.strip()):
                        verified_findings.append({
                            "step": step, "category": "Open Port / Service", "tool": "nmap",
                            "detail": line.strip(), "command": cmd, "thinking": reason
                        })

            elif tool == "nuclei":
                for line in output.splitlines():
                    ln = line.strip()
                    if ln.startswith("[") and "]" in ln:
                        verified_findings.append({
                            "step": step, "category": "Confirmed Vulnerability", "tool": "nuclei",
                            "detail": ln, "command": cmd, "thinking": reason
                        })

            elif tool == "sqlmap":
                for pattern, label in [
                    (r"Parameter:\s*.+", "SQLi Injectable Parameter (PoC)"),
                    (r"Type:\s*.+", "SQLi Injection Technique"),
                    (r"current user:\s*.+", "Database Current User (PoC)"),
                    (r"current user is DBA:\s*.+", "DBA Privilege Level (PoC)"),
                    (r"available databases\s*\[\d+\]:", "Enumerated Databases (PoC)")
                ]:
                    for match in re.findall(pattern, output, re.IGNORECASE):
                        verified_findings.append({
                            "step": step, "category": label, "tool": "sqlmap",
                            "detail": match.strip(), "command": cmd, "thinking": reason
                        })

            elif tool == "CVE-Intelligence":
                for line in output.splitlines():
                    if "CVE-" in line or "|" in line:
                        verified_findings.append({
                            "step": step, "category": "Potential Version Vulnerability (CVE / Exploit-DB)", "tool": "CVE-Intelligence",
                            "detail": line.strip("- *`"), "command": cmd, "thinking": reason
                        })

            elif tool == "whatweb":
                for line in output.splitlines():
                    if line.strip().startswith(("http://", "https://")):
                        verified_findings.append({
                            "step": step, "category": "Web Technology Stack", "tool": "whatweb",
                            "detail": line.strip()[:220], "command": cmd, "thinking": reason
                        })

            elif tool in ("gobuster", "dirb", "ffuf"):
                for line in output.splitlines():
                    if "Status: 200" in line or "CODE:200" in line or "(Status: 301)" in line:
                        verified_findings.append({
                            "step": step, "category": "Discovered Web Path", "tool": tool,
                            "detail": line.strip(), "command": cmd, "thinking": reason
                        })

        return {
            "verified_findings": verified_findings,
            "technical_errors": technical_errors
        }
