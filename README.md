<div align="center">

# 🛡️ AutoKali - Autonomous AI Security Auditing Agent

**وكيل ذكاء اصطناعي مستقل ومفتوح المصدر لأتمتة الفحص الأمني وتدقيق الأنظمة محلياً في بيئة كالي لينكس**  
*An autonomous, context-aware CLI AI agent designed for Kali Linux to automate security auditing locally.*

</div>

---

## 📖 نظرة عامة | Overview
تربط أداة **AutoKali** نماذج الذكاء الاصطناعي المحلية (عبر **Ollama**) بأدوات الأمن السيبراني في **Kali Linux** لتقوم بفهم بيئة النظام وقراءة كتيبات الأدوات (`--help`) وتنفيذ الفحوصات وتوليد التقارير تلقائياً دون الحاجة لاتصال سحابي.

---

## 🧠 كيف تعمل الأداة؟ | Architecture
تعتمد على 4 مراحل: الاكتشاف وفهرسة الأدوات، التفكير المنطقي على مرحلتين لاختيار الخيارات المناسبة، التنفيذ المحصّن عبر جدار حماية برمجي يمنع الأوامر الخطيرة، والتقارير الفورية بصيغة `Markdown` على سطح المكتب.

---

## ⚡ التثبيت السريع | Quick Install
```bash
git clone https://github.com/godemhmd/autokali.git/godemhmd/autokali.git
cd autokali
bash install.sh
```

---

## 🛠️ التثبيت اليدوي | Manual Setup
1. **تثبيت وتشغيل Ollama:**
```bash
curl -fsSL https://ollama.com | sh
sudo systemctl enable --now ollama
ollama pull qwen2.5-coder:1.5b
```
2. **تثبيت AutoKali والفهرسة:**
```bash
git clone https://github.com/godemhmd/autokali.git/godemhmd/autokali.git
cd autokali
pip install -e . --break-system-packages
autokali-index
```

---

## 🚀 طريقة التشغيل وإخلاء المسؤولية | Usage & Disclaimer
تشغيل الأداة عبر كتابة `autokali` في الطرفية، واختيار الهدف داخل مختبرك الداخلي ليتم توليد التقرير على سطح المكتب تلقائياً. **تنبيه:** الأداة مخصصة حصرياً للبحث الأمني والتدقيق المصرح به في بيئات الاختبار الداخلية.
