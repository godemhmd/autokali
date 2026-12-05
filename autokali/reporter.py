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
    def __init__(self, target: str, target_type: str, priv_mode: str, audit_dir: str):
        self.target = target
        self.target_type = target_type
        self.priv_mode = priv_mode
        self.audit_dir = audit_dir

    def write_markdown_report(self, audit_summary: dict, ai_remediation: str, records: list) -> str:
        report_path = os.path.join(self.audit_dir, "FINAL_AUDIT_REPORT.md")
        verified = audit_summary.get("verified_findings", [])
        errors = audit_summary.get("technical_errors", [])

        with open(report_path, "w", encoding="utf-8") as f:
            f.write("# 🛡️ تقرير التدقيق الأمني الشامل ودليل المعالجة (AutoKali v3.0.1 - Team Edition)\n\n")
            f.write("## 1. معلومات الجلسة والنطاق (Scope & Context)\n")
            f.write(f"- **الهدف المفحوص:** `{self.target}`\n")
            f.write(f"- **تصنيف الهدف:** `{self.target_type}`\n")
            f.write(f"- **وضع الصلاحيات:** `{self.priv_mode}`\n")
            f.write(f"- **تاريخ التقرير:** `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`\n")
            f.write(f"- **مجلد الأدلة الخام المعزولة:** `{os.path.join(self.audit_dir, 'raw_evidence')}`\n\n")

            f.write("---\n## 2. النتائج المؤكدة بدليل مباشر (Verified Findings)\n")
            if verified:
                for item in verified:
                    f.write(f"- **[{item['category']}]** (`{item['tool']}`): `{item['detail']}`\n")
                    f.write(f"  - *مرجع الدليل الخام:* `raw_evidence/{item['evidence_ref']}`\n")
            else:
                f.write("- لم يتم تأكيد أي منافذ مفتوحة أو ثغرات قابلة للاستغلال في المخرجات الخام.\n")

            f.write("\n---\n## 3. الأخطاء التقنية أثناء التنفيذ (Technical Execution Errors)\n")
            if errors:
                for err in errors:
                    f.write(f"- **المرحلة {err['step']} (`{err['tool']}`)** — الحالة: `{err['status']}` | السبب: {err['reason']} (*المرجع:* `raw_evidence/{err['raw_ref']}`)\n")
            else:
                f.write("- اكتملت جميع المهام المنفذة دون أخطاء تقنية أو انتهاء مهلة.\n")

            f.write("\n---\n## 4. التحليل الاستشاري ودليل المعالجة للمبرمجين (Remediation Guide)\n\n")
            f.write(f"{ai_remediation}\n\n")

            f.write("---\n## 5. فهرس الأدلة الخام والمهام المنفذة (Execution & Evidence Index)\n\n")
            f.write("| المرحلة | الأداة | الحالة | رمز الخروج | ملف الدليل الخام |\n")
            f.write("| :---: | :--- | :---: | :---: | :--- |\n")
            for rec in records:
                f.write(f"| {rec['step']} | `{rec['tool']}` | `{rec['status']}` | `{rec['exit_code']}` | `raw_evidence/{rec['raw_file']}` |\n")

        _fix_owner(report_path)
        return report_path
