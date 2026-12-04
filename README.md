![AutoKali Banner](banner.png)

<div align="center">

# 🛡️ AutoKali v2.0 - Hybrid Autonomous AI Security Agent

**وكيل ذكاء اصطناعي هجين ومستقل لأتمتة الفحص الأمني وتدقيق الأنظمة في بيئة كالي لينكس**  
*A hybrid, context-aware CLI AI agent for Kali Linux supporting 6 AI engines, dynamic tool execution, and headless isolation.*

</div>

---

## 📖 نظرة عامة | Overview
تربط أداة **AutoKali v2.0** نماذج الذكاء الاصطناعي (السحابية والمحلية) ببيئة **Kali Linux** كمدقق أمني مستقل يكتشف الأدوات ويخطط وينفذ الأوامر مع توليد تقارير تلقائية.

---

## ✨ أبرز الميزات في (v2.0.0)
* **دعم 6 محركات ذكاء اصطناعي:** سحابية ومجانية (GitHub Models, Groq, OpenRouter, Google Gemini, DeepSeek) أو محلية بدون إنترنت (Ollama).
* **التصنيف الهرمي (100% Tool Coverage):** تصنيف آلاف أدوات كالي إلى **8 مجالات أمنية** والوصول الديناميكي لها.
* **العزل الصامت (Headless Isolation):** تنفيذ الفحص في بيئة معزولة (`DISPLAY=""` و `non-interactive`) لمنع النوافذ الرسومية أو الطلبات المفاجئة.
* **لوحة تحكم تفاعلية والفحص المتعدد:** واجهة لاختيار عمق الفحص، التحكم في سرعة الطلبات، وفحص قائمة أهداف من ملف نصي.

---

## ⚡ التثبيت السريع | Quick Install
```bash
git clone https://github.com/godemhmd/autokali.git
cd autokali
bash install.sh
```

---

## 🖥️ واجهة الأداة | Interface Preview

![AutoKali Interface](preview.png)

## 🚀 التشغيل | Usage
```bash
autokali
```


---

## 🔑 دليل إعداد محركات الذكاء الاصطناعي | AI Engines Setup Guide

### 1. التشغيل المجاني والمباشر عبر GitHub Models (موصى به)
يعمل هذا الخيار مباشرة بدون الحاجة إلى VPN أو بروكسي، ويتطلب فقط رمز وصول مجاني من حسابك في GitHub:
1. افتح إعدادات حسابك في GitHub: **Settings** ➔ **Developer settings** ➔ **Personal access tokens** ➔ **Fine-grained tokens**.
2. اضغط على **Generate new token** واكتب اسماً للمفتاح.
3. انزل إلى قسم **Permissions** ➔ **Account permissions**، أضف صلاحية **`Models`** واجعلها **`Read-only`**.
4. انسخ الرمز الناتج (`github_pat_...`).
5. شغّل الأداة مباشرة في الطرفية بدون أي بروكسي:
   ```bash
   autokali
   ```
   *(ملاحظة: لا تستخدم `proxychains` أو `Tor` مع خيار GitHub Models لأن خوادم GitHub تحظر الاتصالات القادمة من عقد Tor).*

### 2. التشغيل عبر Groq / OpenRouter / Gemini
* إذا كنت في منطقة مقيدة جغرافياً وتود استخدام **Groq** أو **OpenRouter**، قم بتشغيل خدمة `tor` واستخدم `proxychains4 autokali`.

### 3. التشغيل المحلي الكامل بدون إنترنت (Ollama)
* اختر المحرك رقم **6 (Ollama)** للعمل محلياً بخصوصية 100% بعد تثبيت محرك Ollama وتحميل نموذج مثل `qwen2.5-coder:1.5b`.

## ⚠️ إخلاء مسؤولية قانوني | Legal Disclaimer
تم تطوير هذه الأداة لأغراض **التعليم، البحث الأمني، والتدقيق المصرح به داخل المختبرات الداخلية فقط**.

- اختر المحرك رقم **6 (Ollama)** للعمل محلياً بخصوصية 100% بعد تثبيت محرك Ollama وتحميل نموذج مثل qwen2.5-coder:1.5b .
- لتشغيل خادم Ollama في الخلفية قبل بدء الأداة، نفّذ:
```bash
nohup ollama serve >/dev/null 2>&1 & sleep 3
```
- لتشغيل خادم Ollama في الخلفية قبل بدء الأداة، نفّذ:
```bash
nohup ollama serve >/dev/null 2>&1 & sleep 3
```