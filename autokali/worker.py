import re
import os
import shlex
import tempfile
import subprocess
from datetime import datetime

class ExecutionWorker:
    def __init__(self, timeout: int = 300):
        self.timeout = timeout
        self.work_dir = os.path.join(tempfile.gettempdir(), "autokali_isolated_work")
        os.makedirs(self.work_dir, exist_ok=True)
        self.safe_env = {
            **os.environ,
            "DISPLAY": "",
            "WAYLAND_DISPLAY": "",
            "XAUTHORITY": "/dev/null",
            "DBUS_SESSION_BUS_ADDRESS": "",
            "DEBIAN_FRONTEND": "noninteractive",
            "SUDO_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
            "TERM": "dumb"
        }

    def execute(self, cmd: str) -> dict:
        start_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            args = shlex.split(cmd)
        except ValueError as e:
            return {
                "timestamp": start_ts, "exit_code": -3, "status": "SYNTAX_ERROR",
                "error_reason": f"خطأ في صياغة المعاملات: {e}",
                "stdout": "", "stderr": str(e), "combined_output": f"[خطأ صياغة]: {e}"
            }

        try:
            proc = subprocess.run(
                args, shell=False, cwd=self.work_dir, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=self.timeout,
                start_new_session=True, env=self.safe_env
            )
            raw_out = proc.stdout if proc.stdout else proc.stderr
            combined = re.sub(r"\x1b\[[0-9;]*m", "", raw_out or "")
            if proc.stdout and proc.stderr and proc.returncode != 0:
                combined = f"{proc.stdout}\n[STDERR]\n{proc.stderr}"

            if proc.returncode == 0:
                status, error_reason = "SUCCESS", None
            elif "permission denied" in (proc.stderr or "").lower() or "requires root" in (proc.stderr or "").lower():
                status, error_reason = "PERMISSION_DENIED", f"نقص صلاحيات التشغيل (Exit code {proc.returncode})"
            else:
                status, error_reason = "NON_ZERO_EXIT", f"انتهت الأداة برمز خروج غير صفري ({proc.returncode})"

            return {
                "timestamp": start_ts, "exit_code": proc.returncode, "status": status,
                "error_reason": error_reason, "stdout": proc.stdout or "",
                "stderr": proc.stderr or "", "combined_output": (combined or "تم التنفيذ بدون مخرجات.")[:5000]
            }
        except subprocess.TimeoutExpired:
            return {
                "timestamp": start_ts, "exit_code": -1, "status": "TIMEOUT",
                "error_reason": f"انتهت المهلة الزمنية ({self.timeout} ثانية)",
                "stdout": "", "stderr": "Timeout", "combined_output": f"[تنبيه]: انتهت المهلة ({self.timeout}s)."
            }
        except Exception as e:
            return {
                "timestamp": start_ts, "exit_code": -2, "status": "EXECUTION_ERROR",
                "error_reason": str(e), "stdout": "", "stderr": str(e),
                "combined_output": f"[خطأ تنفيذ]: {str(e)}"
            }
