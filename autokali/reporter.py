import os
from datetime import datetime

def _fix_owner(path):
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and os.path.exists(path):
        try:
            os.chown(path, int(uid), int(gid))
        except Exception:
            pass

class ReporterRemediation:
    def __init__(self, target: str, target_type: str, priv_mode: str, report_path: str):
        self.target = target
        self.target_type = target_type
        self.priv_mode = priv_mode
        self.report_path = report_path

    def write_markdown_report(self, audit_summary: dict, ai_remediation: str, records: list) -> str:
        verified = audit_summary.get("verified_findings", [])
        errors = audit_summary.get("technical_errors", [])

        with open(self.report_path, "w", encoding="utf-8") as f:
            f.write("# 🛡️ تقرير التدقيق الأمني الشامل ودليل الإصلاح (AutoKali v3.0.1)\n\n")
            f.write("## 1. معلومات الجلسة والنطاق (Scope & Context)\n")
            f.write(f"- **الهدف المفحوص:** `{self.target}`\n")
            f.write(f"- **تصنيف الهدف:** `{self.target_type}`\n")
            f.write(f"- **وضع الصلاحيات:** `{self.priv_mode}`\n")
            f.write(f"- **تاريخ التقرير:** `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`\n\n")

            f.write("---\n## 2. الثغرات والنتائج المؤكدة + أوامر الاستغلال الآمن (Verified Findings & PoC)\n")
            if verified:
                for idx, item in enumerate(verified, 1):
                    f.write(f"### {idx}. [{item['category']}] — أداة `{item['tool']}` (المرحلة {item['step']})\n")
                    f.write(f"- **النتيجة المؤكدة:** `{item['detail']}`\n")
                    f.write(f"- **منطق تفكير الوكيل (لماذا نُفّذت هذه الخطوة):** {item['thinking']}\n")
                    f.write(f"- **الأمر الكامل المستخدم للإثبات/الاستغلال الآمن:**\n  ```bash\n  {item['command']}\n  ```\n\n")
            else:
                f.write("- لم يتم تأكيد أي منافذ مفتوحة أو ثغرات قابلة للاستغلال في المخرجات الخام.\n\n")

            f.write("---\n## 3. التحليل الاستشاري ودليل الإصلاح للمبرمجين (Developer Remediation Guide)\n\n")
            f.write(f"{ai_remediation}\n\n")

            f.write("---\n## 4. سجل تسلسل التفكير والأخطاء التقنية (Agent Thinking Log & Errors)\n")
            for rec in records:
                f.write(f"- **المرحلة {rec['step']} (`{rec['tool']}`)** | الحالة: `{rec['status']}` (`Exit: {rec['exit_code']}`)\n")
                f.write(f"  - *التفكير:* {rec['reason']}\n")
                f.write(f"  - *الأمر:* `{rec['command']}`\n")
                if rec.get("error_reason"):
                    f.write(f"  - *سبب التعثر:* {rec['error_reason']}\n")
            if not errors:
                f.write("\n- **ملاحظة الجودة:** اكتملت جميع المهام المنفذة دون أخطاء تقنية.\n")

            f.write("\n---\n## 5. المخرجات الخام الكاملة للأدوات (Raw Tool Outputs Appendix)\n\n")
            for rec in records:
                f.write(f"### مخرجات المرحلة {rec['step']}: `{rec['tool']}` (`{rec['timestamp']}`)\n")
                f.write(f"- **الأمر المنفذ:** `{rec['command']}`\n")
                f.write(f"```text\n{rec['output']}\n```\n\n")

        _fix_owner(self.report_path)
        return self.report_path
