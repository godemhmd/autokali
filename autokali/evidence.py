import os
import re
from datetime import datetime

def _fix_owner(path):
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and os.path.exists(path):
        try:
            os.chown(path, int(uid), int(gid))
        except Exception:
            pass

class EvidenceCollector:
    def __init__(self, target: str, base_folder: str = None):
        self.target = target
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        clean_target = re.sub(r"[^a-zA-Z0-9.-]", "_", target.replace("http://", "").replace("https://", ""))

        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
        if not os.path.exists(desktop):
            desktop = os.path.expanduser("~")

        parent_dir = os.path.join(desktop, base_folder) if base_folder else desktop
        self.audit_dir = os.path.join(parent_dir, f"AutoKali_Audit_{clean_target}_{timestamp}")
        self.raw_dir = os.path.join(self.audit_dir, "raw_evidence")
        os.makedirs(self.raw_dir, exist_ok=True)
        _fix_owner(self.audit_dir)
        _fix_owner(self.raw_dir)
        self.records = []

    def record_step(self, step_num: int, tool: str, command: str, reason: str, flags_info: str, exec_result: dict) -> dict:
        safe_tool = re.sub(r"[^a-zA-Z0-9_-]", "_", tool)
        raw_filename = f"step_{step_num:02d}_{safe_tool}.raw.txt"
        raw_path = os.path.join(self.raw_dir, raw_filename)

        with open(raw_path, "w", encoding="utf-8") as f:
            f.write(f"TOOL: {tool}\n")
            f.write(f"COMMAND: {command}\n")
            f.write(f"TIMESTAMP: {exec_result['timestamp']}\n")
            f.write(f"EXIT_CODE: {exec_result['exit_code']}\n")
            f.write(f"STATUS: {exec_result['status']}\n")
            if exec_result.get("error_reason"):
                f.write(f"ERROR_REASON: {exec_result['error_reason']}\n")
            f.write("=" * 60 + "\n\n")
            f.write(exec_result["combined_output"])

        _fix_owner(raw_path)
        entry = {
            "step": step_num,
            "tool": tool,
            "command": command,
            "reason": reason,
            "flags_info": flags_info,
            "timestamp": exec_result["timestamp"],
            "exit_code": exec_result["exit_code"],
            "status": exec_result["status"],
            "error_reason": exec_result.get("error_reason"),
            "raw_file": raw_filename,
            "raw_path": raw_path,
            "output": exec_result["combined_output"]
        }
        self.records.append(entry)
        return entry
