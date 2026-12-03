import os
import json
import subprocess
import requests
import pyfiglet
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm

console = Console()

DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".autokali_config.json")
SESSION_PATH = os.path.join(os.path.expanduser("~"), ".autokali_session.json")

FORBIDDEN_PATTERNS = [";", "&&", "||", "|", "`", "\$", ">", "<", "rm ", "mkfs", "dd ", "chmod", "chown", "wget ", "curl -o", "mv ", "cp "]

def load_json(path, default=None):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return default

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)

def show_banner(tools_count):
    console.clear()
    banner = pyfiglet.figlet_format("AUTO-KALI v2", font="slant")
    console.print(f"[bold red]{banner}[/bold red]")
    console.print(Panel.fit(
        f"[bold cyan]Hybrid Autonomous AI Security Auditing Platform (v2.0.0)[/bold cyan]\n"
        f"[bold green]✔ الأدوات المفهرسة: {tools_count} | يدعم: Cloud API السريع + Local Ollama[/bold green]",
        border_style="bright_blue"
    ))

def show_dashboard_menu():
    """عرض لوحة التحكم والخيارات التفاعلية للمستخدم"""
    table = Table(title="[bold yellow]لوحة التحكم الرئيسية - اختر إعدادات الفحص[/bold yellow]", border_style="cyan")
    table.add_column("الخيار", style="bold green", justify="center")
    table.add_column("الوصف", style="white")
    
    table.add_row("1", "فحص هدف فردي (IP أو رابط موقع محدد)")
    table.add_row("2", "فحص واسع / متعدد (نطاق كامل، شبكة CIDR، أو ملف targets.txt)")
    table.add_row("3", "استكمال آخر جلسة فحص متوقفة (Resume Session)")
    table.add_row("4", "إعادة فهرسة أدوات كالي لينكس (Re-index Tools)")
    console.print(table)
    
    mode = Prompt.ask("[bold cyan]اختر رقم الوضع[/bold cyan]", choices=["1", "2", "3", "4"], default="1")
    return mode

def configure_ai_engine():
    """اختيار وتكوين محرك الذكاء الاصطناعي (سحابي مجاني أو محلي)"""
    config = load_json(CONFIG_PATH, {})
    
    console.print("\n[bold yellow]━━━ اختيار محرك الذكاء الاصطناعي ━━━[/bold yellow]")
    console.print("[1] [bold green]Groq Cloud API (مجاني وفائق السرعة - موصى به)[/bold green]")
    console.print("[2] [bold blue]Google Gemini API (مجاني وسريع)[/bold blue]")
    console.print("[3] [bold magenta]Ollama المحلي (بدون إنترنت)[/bold magenta]")
    
    engine_choice = Prompt.ask("اختر المحرك", choices=["1", "2", "3"], default=config.get("last_engine", "1"))
    config["last_engine"] = engine_choice

    if engine_choice == "1":
        api_key = config.get("groq_key", "")
        if not api_key or Confirm.ask("هل تود إدخال/تحديث مفتاح Groq API؟", default=not bool(api_key)):
            api_key = Prompt.ask("[bold green]أدخل مفتاح Groq API (يبدأ بـ gsk_)[/bold green]").strip()
            config["groq_key"] = api_key
        save_json(CONFIG_PATH, config)
        return {"type": "groq", "key": api_key, "model": "llama-3.3-70b-versatile"}

    elif engine_choice == "2":
        api_key = config.get("gemini_key", "")
        if not api_key or Confirm.ask("هل تود إدخال/تحديث مفتاح Gemini API؟", default=not bool(api_key)):
            api_key = Prompt.ask("[bold blue]أدخل مفتاح Google Gemini API[/bold blue]").strip()
            config["gemini_key"] = api_key
        save_json(CONFIG_PATH, config)
        return {"type": "gemini", "key": api_key, "model": "gemini-2.5-flash"}

    else:
        model_name = Prompt.ask("اسم نموذج Ollama المحلي", default=config.get("ollama_model", "qwen2.5-coder:1.5b"))
        config["ollama_model"] = model_name
        save_json(CONFIG_PATH, config)
        return {"type": "ollama", "model": model_name}

def ask_ai_hybrid(prompt, engine):
    """إرسال الطلب إلى المحرك المختار وإرجاع رد JSON موحد"""
    if engine["type"] == "groq":
        url = "https://groq.com"
        headers = {"Authorization": f"Bearer {engine['key']}", "Content-Type": "application/json"}
        payload = {
            "model": engine["model"],
            "messages": [{"role": "user", "content": prompt}],
            "response_format": {"type": "json_object"},
            "temperature": 0.2
        }
        res = requests.post(url, headers=headers, json=payload, timeout=60)
        res.raise_for_status()
        return json.loads(res.json()["choices"][0]["message"]["content"])

    elif engine["type"] == "gemini":
        url = f"https://googleapis.com{engine['model']}:generateContent?key={engine['key']}"
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2}
        }
        res = requests.post(url, json=payload, timeout=60)
        res.raise_for_status()
        text_res = res.json()["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text_res)

    else:
        url = "http://localhost:11434/api/generate"
        payload = {"model": engine["model"], "prompt": prompt, "stream": False, "format": "json"}
        res = requests.post(url, json=payload, timeout=120)
        res.raise_for_status()
        return json.loads(res.json()["response"])

def is_safe_to_autorun(cmd, valid_tools):
    cmd_lower = cmd.lower()
    if any(bad in cmd_lower for bad in FORBIDDEN_PATTERNS):
        return False, "تم حظر الأمر لاحتوائه على رموز ربط أو أوامر تعديل نظام."
    parts = cmd.strip().split()
    if not parts or parts[0] not in valid_tools:
        return False, f"الأداة '{parts[0] if parts else ''}' غير مدرجة في قاعدة بيانات كالي."
    return True, "آمن"

def execute_command_auto(cmd, valid_tools):
    safe, reason = is_safe_to_autorun(cmd, valid_tools)
    if not safe:
        return f"[حظر أمني تلقائي]: {reason}"
    with console.status(f"[bold yellow]⚡ جاري التنفيذ: {cmd}[/bold yellow]", spinner="dots"):
        try:
            res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
            output = res.stdout if res.stdout else res.stderr
            return output[:4500] if output else "تم التنفيذ بنجاح بدون مخرجات."
        except subprocess.TimeoutExpired:
            return "[تنبيه]: انتهت المهلة (300 ثانية). انتقل لأداة أسرع."
        except Exception as e:
            return f"خطأ أثناء التنفيذ: {str(e)}"

def decide_next_step(tools_db, target, history, intensity, rate_limit, engine):
    tools_list_str = "\n".join([f"- {k}: {v['summary']}" for k, v in tools_db.items()])
    
    intensity_instruction = (
        "اكتفِ بالاستطلاع السريع وجمع المعلومات والمنافذ (Recon Only) دون فحص عميق."
        if intensity == "1" else
        "نفذ تدقيقاً شاملاً ومتعمقاً يشمل المنافذ، المسارات، الخدمات، ومطابقة الثغرات (searchsploit / nuclei)."
    )
    
    rate_instruction = {
        "1": "استخدم خيارات تهدئة السرعة (مثل -T2 في nmap أو تقليل الخيوط -t 10) لتجنب الحظر.",
        "2": "استخدم سرعة متوازنة وقياسية.",
        "3": "استخدم أقصى سرعة متاحة للفحص داخل المختبر."
    }[rate_limit]

    prompt_select = f"""
أنت وكيل تدقيق أمني مستقل (AutoKali v2) تفحص الهدف المصرح به: {target}
مستوى الفحص المطلوب: {intensity_instruction}
توجيه السرعة: {rate_instruction}
سجل النتائج السابقة:
{history}

الأدوات المتوفرة في كالي لينكس:
{tools_list_str}

اختر أداة واحدة فقط تناسب هذه المرحلة. إذا اكتمل الفحص أو جمعت معلومات كافية، ضع "done": true.
أجب بصيغة JSON فقط:
{{"tool": "اسم_الأداة", "reason": "سبب اختيار الأداة", "done": false, "final_report": ""}}
"""
    res1 = ask_ai_hybrid(prompt_select, engine)
    if res1.get("done"):
        return res1

    chosen_tool = res1.get("tool", "").strip()
    if chosen_tool not in tools_db:
        return {"error": f"الأداة المختارة ({chosen_tool}) غير متوفرة في النظام."}

    manual = tools_db[chosen_tool]["manual"]
    prompt_build = f"""
اخترت أداة `{chosen_tool}` للسبب: {res1.get('reason')}
الهدف: {target}
توجيه السرعة: {rate_instruction}
سجل النتائج السابقة:
{history}

إليك الكتيب الكامل لأوامر وخيارات `{chosen_tool}`:
====================
{manual}
====================

اكتب الأمر الدقيق المناسب للحالة الحالية مع شرح الخيارات (Flags). استخدم دائماً خيارات التشغيل الصامت/غير التفاعلي.
أجب بصيغة JSON فقط:
{{"command": "الأمر الكامل", "flags_info": "شرح الخيارات المستخدمة ولماذا"}}
"""
    res2 = ask_ai_hybrid(prompt_build, engine)
    return {
        "done": False,
        "tool": chosen_tool,
        "reason": res1.get("reason"),
        "command": res2.get("command", "").strip(),
        "flags_info": res2.get("flags_info", "")
    }

def save_report_to_desktop(target, steps_log, summary, folder_name=None):
    desktop_path = os.path.join(os.path.expanduser("~"), "Desktop")
    if not os.path.exists(desktop_path):
        desktop_path = os.path.expanduser("~")
    
    if folder_name:
        desktop_path = os.path.join(desktop_path, folder_name)
        os.makedirs(desktop_path, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    clean_target = target.replace("http://", "").replace("https://", "").replace("/", "_").replace(":", "_")
    file_path = os.path.join(desktop_path, f"AutoKali_v2_{clean_target}_{timestamp}.md")
    
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(f"# 🛡️ تقرير التدقيق الأمني الشامل (AutoKali v2.0)\n")
        f.write(f"- **الهدف المفحوص:** `{target}`\n")
        f.write(f"- **تاريخ التقرير:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write("## 1. الملخص التنفيذي، الثغرات المكتشفة، والتوصيات\n")
        f.write(f"{summary}\n\n")
        f.write("---\n## 2. سجل العمليات والأوامر المنفذة\n\n")
        for idx, item in enumerate(steps_log, 1):

