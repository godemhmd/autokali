import re

class AuditorSanityChecker:
    def audit_records(self, records: list) -> dict:
        verified_findings = []
        technical_errors = []

        for rec in records:
            tool = rec.get("tool", "unknown")
            status = rec.get("status", "SUCCESS")
            exit_code = rec.get("exit_code", 0)
            output = rec.get("output", "")
            raw_ref = rec.get("raw_file", "")

            if status in ("TIMEOUT", "MISSING_TOOL", "SYNTAX_ERROR", "EXECUTION_ERROR", "PERMISSION_DENIED"):
                technical_errors.append({
                    "step": rec.get("step"),
                    "tool": tool,
                    "status": status,
                    "reason": rec.get("error_reason") or status,
                    "raw_ref": raw_ref
                })
                continue

            if exit_code != 0 and not output.strip():
                technical_errors.append({
                    "step": rec.get("step"),
                    "tool": tool,
                    "status": status,
                    "reason": rec.get("error_reason") or f"Exit code {exit_code}",
                    "raw_ref": raw_ref
                })
                continue

            if tool == "nmap":
                for line in output.splitlines():
                    if re.search(r"^\d+/(tcp|udp)\s+open\s+", line.strip()):
                        verified_findings.append({
                            "category": "Open Port / Service",
                            "tool": "nmap",
                            "detail": line.strip(),
                            "evidence_ref": raw_ref
                        })

            elif tool == "nuclei":
                for line in output.splitlines():
                    ln = line.strip()
                    if ln.startswith("[") and "]" in ln:
                        verified_findings.append({
                            "category": "Confirmed Vulnerability",
                            "tool": "nuclei",
                            "detail": ln,
                            "evidence_ref": raw_ref
                        })

            elif tool == "sqlmap":
                for pattern, label in [
                    (r"Parameter:\s*.+", "Injectable Parameter"),
                    (r"current user:\s*.+", "Database Current User"),
                    (r"current user is DBA:\s*.+", "DBA Privilege Status"),
                    (r"available databases\s*\[\d+\]:", "Enumerated Databases")
                ]:
                    for match in re.findall(pattern, output, re.IGNORECASE):
                        verified_findings.append({
                            "category": label,
                            "tool": "sqlmap",
                            "detail": match.strip(),
                            "evidence_ref": raw_ref
                        })

            elif tool == "whatweb":
                for line in output.splitlines():
                    if line.strip().startswith(("http://", "https://")):
                        verified_findings.append({
                            "category": "Web Technology Stack",
                            "tool": "whatweb",
                            "detail": line.strip()[:220],
                            "evidence_ref": raw_ref
                        })

            elif tool in ("gobuster", "dirb", "ffuf"):
                for line in output.splitlines():
                    if "Status: 200" in line or "CODE:200" in line or "(Status: 301)" in line:
                        verified_findings.append({
                            "category": "Discovered Web Path",
                            "tool": tool,
                            "detail": line.strip(),
                            "evidence_ref": raw_ref
                        })

        return {
            "verified_findings": verified_findings,
            "technical_errors": technical_errors
        }
