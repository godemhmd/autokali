![AutoKali Banner](banner.png)

# 🛡️ AutoKali v3.0.1 - Multi-Agent Autonomous AI Security Team

**منصة تدقيق أمني هجينة ومستقلة تعمل ببنية فريق متعدد الوكلاء (Multi-Agent Architecture) في بيئة Kali Linux**

---

## 🏗️ هيكل الفريق الهندسي (Multi-Agent Team Architecture)

يتكون النظام من وحدات متخصصة لضمان الدقة ومنع الاستنتاجات الوهمية:

1. **Planner & Validator (`planner.py`):** التحقق من صحة المدخلات، تصنيف الهدف (`LOCAL_IP`, `PUBLIC_IP`, `DOMAIN`, `URL`)، وفحص صلاحيات التشغيل مسبقاً.
2. **OSINT & Recon:** بصمة الهدف (IP، Reverse DNS، ASN/ISP، كشف WAF عبر `wafw00f`).
3. **Execution Worker (`worker.py`):** تشغيل المهام في بيئة معزولة (`/tmp`) مع إدارة الحدود الزمنية وتصنيف حالات الخروج (`SUCCESS`, `TIMEOUT`, `PERMISSION_DENIED`, `EXECUTION_ERROR`).
4. **Evidence Collector (`evidence.py`):** تجميع المخرجات الأصلية مع الطابع الزمني ورمز الخروج ومنطق تفكير الوكيل لكل خطوة.
5. **Auditor / Sanity Checker (`auditor.py`):** مطابقة النتائج مع المخرجات الخام واستبعاد الادعاءات غير المدعومة بدليل.
6. **Reporter & Remediation (`reporter.py`):** إصدار تقرير موحد ومنظم بصيغة **Markdown (`AutoKali_Report_<target>.md`)** يشمل النتائج المؤكدة، أوامر الاستغلال الآمن، دليل الإصلاح، والمخرجات الخام.

---

## ✨ معايير الجودة والأمان المدمجة

- **فصل البيانات الخام عن التحليل:** ربط مخرجات كل أداة بمرجعها داخل التقرير النهائي.
- **معالجة الأخطاء الصريحة:** توثيق سبب أي تعثر (صلاحيات، صياغة، انتهاء مهلة، أو أداة غير مثبتة).
- **فهرسة متوازية (`indexer.py`):** مسح أدوات الأمن السيبراني عبر **6 خيوط متوازية** مع تحديث تفاضلي فوري (`mtime` و `size`).
- **دعم 6 محركات ذكاء اصطناعي:** التبديل بين المحركات السحابية (`GitHub Models`, `Groq`, `OpenRouter`, `Google Gemini`, `DeepSeek`) والتشغيل المحلي عبر (`Ollama`).

---

## ⚡ التثبيت والتشغيل السريع

```bash
# التثبيت
git clone https://github.com/godemhmd/autokali.git && cd autokali && bash install.sh

# التشغيل
autokali-index          # فهرسة الأدوات
autokali                # التشغيل التفاعلي (سحابي)
nohup ollama serve >/dev/null 2>&1 & sleep 2 && autokali  # التشغيل المحلي بالكامل
```

---

## ⚠️ إخلاء مسؤولية قانوني
أداة **AutoKali** مخصصة للأغراض التعليمية والتدقيق المصرح به خطياً فقط. المطور غير مسؤول عن أي استخدام غير قانوني.

---

## 🖥️ واجهة الأداة | Interface Preview

![AutoKali Preview](preview.png)
