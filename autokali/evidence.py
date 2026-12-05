import os
import re
from datetime import datetime

class EvidenceCollector:
    def __init__(self, target: str, base_folder: str = None):
        self.target = target
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        clean_target = re.sub(r"[^a-zA-Z0-9.-]", "_", target.replace("http://", "").replace("https://", ""))[:50]

        sudo_u = os.environ.get("SUDO_USER")
        real_home = os.path.join("/home", sudo_u) if sudo_u else os.path.expanduser("~")
        desktop = os.path.join(real_home, "Desktop")
        if not os.path.exists(desktop):
            desktop = os.path.expanduser("~")

        parent_dir = os.path.join(desktop, base_folder) if base_folder else desktop
        os.makedirs(parent_dir, exist_ok=True)
        self.report_path = os.path.join(parent_dir, f"AutoKali_Report_{clean_target}_{timestamp}.md")
        self.records = []

    def record_step(self, step_num: int, tool: str, command: str, reason: str, flags_info: str, exec_result: dict) -> dict:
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
            "output": exec_result["combined_output"]
        }
        self.records.append(entry)
        return entry
