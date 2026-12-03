<div align="center">

# 🛡️ AutoKali v2.0 - Hybrid Autonomous AI Security Agent

<img src="banner.png" alt="AutoKali Banner" width="100%">

**وكيل ذكاء اصطناعي هجين ومفتوح المصدر لأتمتة الفحص الأمني وتدقيق الأنظمة في بيئة كالي لينكس**  
*A hybrid, context-aware CLI AI agent for Kali Linux supporting both ultra-fast Cloud APIs (Groq/Gemini) and local Ollama models.*

![Version](https://shields.io)
![Python](https://shields.io)
![Kali Linux](https://shields.io)

</div>

---

## ✨ ما الجديد في الإصدار الثاني (v2.0.0)؟
* **محرك هجين (Hybrid AI Engine):** يدعم الاتصال السحابي فائق السرعة ومجاني الاستخدام عبر **Groq** و **Google Gemini** (بدون الحاجة لتحميل نماذج ضخمة)، بالإضافة إلى التشغيل المحلي الكامل عبر **Ollama**.
* **لوحة تحكم تفاعلية (Interactive Dashboard):** قائمة منظمة لاختيار وضع الفحص، عمق التدقيق (سريع أو شامل)، والتحكم في سرعة الطلبات (Rate Limiting).
* **الفحص المتعدد والواسع (Batch & Wide-Scope Mode):** فحص قائمة كاملة من الأهداف من ملف نصي (`targets.txt`) أو نطاقات متعددة وتجميع تقاريرها في مجلد مخصص.
* **استكمال الجلسات تلقائياً (Session Resume):** حفظ التقدم بعد كل مرحلة لاستئناف الفحص من نفس النقطة في حال انقطاع الاتصال.

---

## ⚡ التثبيت والاستخدام السريع | Quick Setup
```bash
git clone https://github.com
cd autokali
pip install -e . --break-system-packages
autokali-index
autokali
```

---

## ⚠️ إخلاء مسؤولية قانوني | Legal Disclaimer
تم تطوير هذه الأداة لأغراض **التعليم، التدقيق الأمني المصرح به، والاختبار داخل المختبرات الداخلية فقط**.
