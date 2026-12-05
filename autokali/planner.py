import os
import re
import shutil
import ipaddress
from urllib.parse import urlparse

FORBIDDEN_PATTERNS = [";", "&&", "||", "|", "`", "$", ">", "<", "\n", "\r", "rm ", "mkfs", "dd ", "chmod", "chown", "wget ", "curl -o", "mv ", "cp "]

class PlannerValidator:
    def __init__(self, raw_target: str, priv_mode: str = "user"):
        self.raw_target = raw_target.strip().strip("\x27\",.;()[]{} ")
        self.priv_mode = priv_mode
        self.target_type = "INVALID"
        self.clean_host = ""
        self.normalized_url = ""
        self.is_valid = False
        self.validation_errors = []
        self._parse_and_validate()

    def _parse_and_validate(self):
        if not self.raw_target:
            self.validation_errors.append("الهدف فارغ.")
            return
        candidate = self.raw_target
        if candidate.startswith(("http://", "https://")):
            parsed = urlparse(candidate)
            if not parsed.netloc:
                self.validation_errors.append(f"صيغة الرابط غير صالحة: {candidate}")
                return
            self.target_type = "URL"
            self.clean_host = parsed.hostname or ""
            self.normalized_url = candidate
        else:
            host_only = candidate.split("/")[0].split(":")[0]
            try:
                ip_obj = ipaddress.ip_address(host_only)
                self.target_type = "LOCAL_IP" if (ip_obj.is_private or ip_obj.is_loopback) else "PUBLIC_IP"
                self.clean_host = host_only
                self.normalized_url = f"http://{candidate}"
            except ValueError:
                domain_re = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
                if domain_re.match(host_only):
                    self.target_type = "DOMAIN"
                    self.clean_host = host_only
                    self.normalized_url = f"http://{candidate}"
                else:
                    self.validation_errors.append(f"صيغة الهدف غير مدعومة: {candidate}")
                    return
        if not self.clean_host:
            self.validation_errors.append("تعذر استخراج اسم المضيف.")
            return
        self.is_valid = True

    def is_local_scope(self) -> bool:
        return self.target_type == "LOCAL_IP" or self.clean_host in ("localhost", "127.0.0.1")

    def resolve_tool_binary(self, tool_name: str, tools_db: dict = None):
        if tools_db and tool_name in tools_db and tools_db[tool_name].get("path"):
            p_val = tools_db[tool_name]["path"]
            if os.path.exists(p_val):
                return p_val
        extra_path = os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/sbin", "/usr/local/sbin"])
        return shutil.which(tool_name, path=extra_path)

    def adapt_command_for_privilege(self, cmd: str) -> str:
        if self.priv_mode == "user" and cmd.strip().startswith("nmap"):
            cmd = re.sub(r"\s-sS\b", " -sT", cmd)
            cmd = re.sub(r"\s-O\b", "", cmd)
            cmd = re.sub(r"\s-sU\b", "", cmd)
        return cmd

    def validate_command(self, cmd: str, tools_db: dict = None) -> tuple:
        if any(bad in cmd.lower() for bad in FORBIDDEN_PATTERNS):
            return False, "تم حظر الأمر لاحتوائه على رموز ربط أو أوامر تعديل نظام."
        parts = cmd.strip().split()
        if not parts:
            return False, "أمر فارغ."
        if not self.resolve_tool_binary(parts[0], tools_db):
            return False, f"الأداة '{parts[0]}' غير مثبتة في النظام."
        return True, "آمن وجاهز للتنفيذ"
