#!/bin/bash
echo "=========================================="
echo "   🚀 جاري تثبيت وتجهيز أداة AutoKali"
echo "=========================================="

# 1. التحقق من تثبيت Ollama وتثبيته تلقائياً إن لم يكن موجوداً
if ! command -v ollama &> /dev/null; then
    echo "[+] جاري تثبيت محرك الذكاء الاصطناعي المحلي (Ollama)..."
    curl -fsSL https://ollama.com | sh
else
    echo "[✔] محرك Ollama مثبت مسبقاً."
fi

# 2. تشغيل خدمة Ollama في الخلفية
echo "[+] جاري تفعيل خدمة Ollama..."
sudo systemctl enable --now ollama 2>/dev/null || nohup ollama serve >/dev/null 2>&1 &
sleep 3

# 3. تحميل نموذج الذكاء الاصطناعي المطلوب
echo "[+] جاري تحميل نموذج الذكاء الاصطناعي (qwen2.5-coder)..."
ollama pull qwen2.5-coder

# 4. تثبيت أداة AutoKali في النظام
echo "[+] جاري تثبيت حزمة AutoKali..."
pip install -e . --break-system-packages

# 5. فهرسة أدوات كالي لينكس
echo "[+] جاري فهرسة أدوات كالي لينكس وبناء قاعدة البيانات..."
autokali-index

echo "=========================================="
echo "🎉 اكتمل التثبيت بنجاح! اكتب (autokali) للبدء."
echo "=========================================="

# Install Nuclei Core Vulnerability Scanner
sudo apt-get install -y nuclei || true

echo "[*] جاري تحديث قوالب Nuclei للثغرات..."
nuclei -update-templates -silent 2>/dev/null || true
