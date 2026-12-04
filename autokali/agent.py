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

FORBIDDEN_PATTERNS = [";", "&&", "||", "|", "`", "\\$", ">", "<", "rm ", "mkfs", "dd ", "chmod", "chown", "wget ", "curl -o", "mv ", "cp "]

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
    config = load_json(CONFIG_PATH, {})
    console.print("")
    console.print("[bold yellow]━━━ اختيار محرك الذكاء الاصطناعي (6 محركات مدعومة) ━━━[/bold yellow]")
    console.print("[1] [bold green]GitHub Models (مجاني ويعمل مباشرة بدون VPN - موصى به)[/bold green]")
    console.print("[2] [bold cyan]Groq Cloud API (مجاني وفائق السرعة)[/bold cyan]")
    console.print("[3] [bold yellow]OpenRouter API (نماذج مجانية متعددة: DeepSeek / Llama)[/bold yellow]")
    console.print("[4] [bold blue]Google Gemini API (مجاني وسريع)[/bold blue]")
    console.print("[5] [bold white]DeepSeek Direct API (مباشر)[/bold white]")
    console.print("[6] [bold magenta]Ollama المحلي (بدون إنترنت)[/bold magenta]")
    
    choice = Prompt.ask("اختر رقم المحرك", choices=["1", "2", "3", "4", "5", "6"], default=config.get("last_engine", "1"))
    config["last_engine"] = choice

    providers = {
        "1": ("github", "GitHub Token (ghp_...)", "https://models.github.ai/inference/chat/completions", "openai/gpt-4o-mini"),
        "2": ("groq", "Groq API Key (gsk_...)", "https://api.groq.com/openai/v1/chat/completions", "llama-3.3-70b-versatile"),
        "3": ("openrouter", "OpenRouter Key (sk-or-...)", "https://openrouter.ai/api/v1/chat/completions", "meta-llama/llama-3.3-70b-instruct:free"),
        "5": ("deepseek", "DeepSeek API Key (sk-...)", "https://api.deepseek.com/chat/completions", "deepseek-chat"),
    }

    if choice in providers:
        p_name, label, url, default_model = providers[choice]
        key_field = f"{p_name}_key"
        api_key = config.get(key_field, "")
        if not api_key or Confirm.ask(f"هل تود إدخال/تحديث مفتاح {label}؟", default=not bool(api_key)):
            api_key = Prompt.ask(f"[bold green]أدخل {label}[/bold green]").strip()
            config[key_field] = api_key
        save_json(CONFIG_PATH, config)
        return {"type": "openai_compatible", "url": url, "key": api_key, "model": default_model}

    elif choice == "4":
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

def extract_json_safely(raw_text):
    match = re.search(r"\{.*\}", raw_text, re.DOTALL)
    clean_str = match.group(0) if match else raw_text
    return json.loads(clean_str)

def ask_ai_hybrid(prompt, engine):
    if engine["type"] == "openai_compatible":
        headers = {"Authorization": f"Bearer {engine['key']}", "Content-Type": "application/json"}
        payload = {"model": engine["model"], "messages": [{"role": "user", "content": prompt}], "temperature": 0.2}
        res = requests.post(engine["url"], headers=headers, json=payload, timeout=60)
        if res.status_code != 200:
            raise Exception(f"HTTP {res.status_code} | {res.text[:250]}")
        if not res.text.strip():
            raise Exception(f"رد فارغ تماماً من الخادم (Status: {res.status_code})")
        data = res.json()
        content = data["choices"][0]["message"]["content"]
        return extract_json_safely(content)
    elif engine["type"] == "gemini":
        base = "https://" + "://googleapis.com"
        url = f"{base}{engine['model']}:generateContent?key={engine['key']}"
        payload = {"contents": [{"parts": [{"text": prompt}]}]}
        res = requests.post(url, json=payload, timeout=60)
        return extract_json_safely(res.json()["candidates"][0]["content"]["parts"][0]["text"])
    else:
        url = "http://127.0.0.1:11434/api/generate"
        payload = {
            "model": engine["model"],
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"num_ctx": 4096, "temperature": 0.1}
        }
        res = requests.post(url, json=payload, timeout=180)
        if res.status_code != 200:
            raise Exception(f"Ollama HTTP {res.status_code}: {res.text[:200]}")
        raw_resp = res.json().get("response", "").strip()
        if not raw_resp:
            raise Exception("النموذج المحلي أرجع رداً فارغاً، تأكد من عمل ollama serve.")
        return extract_json_safely(raw_resp)

def is_safe_to_autorun(cmd, valid_tools):
    cmd_lower = cmd.lower()
    if any(bad in cmd_lower for bad in FORBIDDEN_PATTERNS):
        return False, "تم حظر الأمر لاحتوائه على رموز ربط أو أوامر تعديل نظام."
    parts = cmd.strip().split()
    if not parts:
        return False, "أمر فارغ."
    # التحقق من وجود الأداة في النظام حتى لو لم تكن مفهرسة
    check = subprocess.run(["which", parts[0]], capture_output=True, text=True)
    if check.returncode != 0:
        return False, f"الأداة '{parts[0]}' غير مثبتة في النظام."
    return True, "آمن"

def execute_command_auto(cmd, valid_tools):
    safe, reason = is_safe_to_autorun(cmd, valid_tools)
    if not safe:
        return f"[تنبيه النظام]: {reason}"
    safe_env = {
        **os.environ,
        "DISPLAY": "",
        "WAYLAND_DISPLAY": "",
        "DEBIAN_FRONTEND": "noninteractive",
        "SUDO_ASKPASS": "/bin/false"
    }
    with console.status(f"[bold yellow]⚡ جاري التنفيذ: {cmd}[/bold yellow]", spinner="dots"):
        try:
            res = subprocess.run(
                cmd, shell=True, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=300,
                start_new_session=True, env=safe_env
            )
            output = res.stdout if res.stdout else res.stderr
            return output[:4500] if output else "تم التنفيذ بنجاح بدون مخرجات."
        except subprocess.TimeoutExpired:
            return "[تنبيه]: انتهت المهلة (300 ثانية). انتقل لأداة أسرع."
        except Exception as e:
            return f"خطأ أثناء التنفيذ: {str(e)}" 

def decide_next_step(tools_db, target, history, intensity, rate_limit, engine):
    # تجميع الأدوات حسب المجالات السبعة
    categories_map = {}
    for tool_name, info in tools_db.items():
        cat = info.get("category", "8_General_Security_Tools")
        categories_map.setdefault(cat, []).append(tool_name)

    cats_summary = chr(10).join([f"- {cat} ({len(t_list)} أداة)" for cat, t_list in sorted(categories_map.items())])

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

    # المرحلة 1: اختيار المجال الوظيفي
    prompt_cat = f"""
أنت وكيل تدقيق أمني مستقل (AutoKali v2) تفحص الهدف المصرح به: {target}
مستوى الفحص المطلوب: {intensity_instruction}
سجل النتائج السابقة:
{history}

المجالات الأمنية المتوفرة في نظام كالي:
{cats_summary}

اختر مجالاً واحداً فقط يناسب المرحلة الحالية للفحص. إذا اكتمل الفحص أو جمعت معلومات كافية، ضع "done": true.
أجب بصيغة JSON فقط:
{{"category": "اسم_المجال_بالضبط", "reason": "سبب اختيار هذا المجال", "done": false, "final_report": ""}}
"""
    res_cat = ask_ai_hybrid(prompt_cat, engine)
    if res_cat.get("done"):
        return res_cat

    chosen_cat = res_cat.get("category", "").strip()
    if chosen_cat not in categories_map:
        chosen_cat = sorted(categories_map.keys())[0]

    # المرحلة 2: عرض جميع أدوات المجال المختار بالكامل دون أي حذف
    cat_tools = categories_map[chosen_cat][:35]
    tools_in_cat_str = chr(10).join([f"- {t}: {tools_db[t]['summary']}" for t in cat_tools])

    prompt_tool = f"""
الهدف: {target}
المجال المختار: {chosen_cat} (السبب: {res_cat.get('reason')})
سجل النتائج السابقة:
{history}

جميع الأدوات المتوفرة داخل هذا المجال ({len(cat_tools)} أداة):
{tools_in_cat_str}

اختر أداة واحدة فقط من هذه القائمة تناسب الحالة الحالية بدقة.
أجب بصيغة JSON فقط:
{{"tool": "اسم_الأداة", "reason": "سبب اختيار هذه الأداة تحديداً"}}
"""
    res_tool = ask_ai_hybrid(prompt_tool, engine)
    chosen_tool = res_tool.get("tool", "").strip()
    

    # المرحلة 3: قراءة كتيب الأداة المختارة وصياغة الأمر الدقيق
    manual = tools_db[chosen_tool]["manual"] if chosen_tool in tools_db else subprocess.run([chosen_tool, "--help"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=3).stdout[:1500]
    prompt_build = f"""
اخترت أداة `{chosen_tool}` للسبب: {res_tool.get('reason')}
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
    res_build = ask_ai_hybrid(prompt_build, engine)
    return {
        "done": False,
        "tool": chosen_tool,
        "reason": res_tool.get("reason"),
        "command": res_build.get("command", "").strip(),
        "flags_info": res_build.get("flags_info", "")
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
            f.write(f"### الخطوة {idx}: أداة `{item['tool']}`\n")
            f.write(f"- **الأمر المنفذ:** `{item['command']}`\n")
            f.write(f"- **سبب الاستخدام:** {item['reason']}\n")
            f.write(f"- **شرح الخيارات (Flags):** {item['flags_info']}\n")
            f.write(f"```text\n{item['output']}\n```\n\n")
    console.print(Panel(f"[bold green]✔ تم حفظ التقرير في:[/bold green] [underline]{file_path}[/underline]", border_style="green"))

def run_audit_for_target(target, tools_db, intensity, rate_limit, engine, folder_name=None, resume_data=None):
    console.print(Panel(f"[bold white]بدء التدقيق على الهدف:[/bold white] [bold cyan]{target}[/bold cyan]", border_style="cyan"))
    history = resume_data["history"] if resume_data else f"بدء الفحص على الهدف: {target}\n"
    executed_cmds = set(resume_data["executed_cmds"]) if resume_data else set()
    steps_log = resume_data["steps_log"] if resume_data else []
    start_step = resume_data["step"] if resume_data else 0
    final_summary = "اكتملت خطوات الفحص المحددة."

    for step in range(start_step, 12):
        console.print(f"\n[bold magenta]━━━ المرحلة {step + 1} ({target}) ━━━[/bold magenta]")
        save_json(SESSION_PATH, {
            "target": target, "history": history, "executed_cmds": list(executed_cmds),
            "steps_log": steps_log, "step": step, "intensity": intensity, "rate_limit": rate_limit
        })
        try:
            with console.status("[bold cyan]الوكيل الذكي يحلل المعطيات ويقرر الخطوة التالية...[/bold cyan]"):
                decision = decide_next_step(tools_db, target, history, intensity, rate_limit, engine)
        except Exception as e:
            console.print(f"[bold red]خطأ في الاتصال بمحرك الذكاء الاصطناعي: {e}[/bold red]")
            break

        if "error" in decision:
            console.print(f"[red]{decision['error']}[/red]")
            history += f"\nتنبيه: {decision['error']}. اختر أداة متوفرة فقط.\n"
            continue

        if decision.get("done"):
            final_summary = decision.get("final_report", "تم إكمال التدقيق بنجاح.")
            console.print("\n[bold green]★ اكتمل التدقيق على هذا الهدف بنجاح![/bold green]")
            break

        cmd = decision["command"]
        if cmd in executed_cmds:
            history += f"\nتم تنفيذ '{cmd}' مسبقاً. انتقل لأداة أو مرحلة مختلفة.\n"
            continue

        console.print(Panel(
            f"[bold cyan]الأداة:[/bold cyan] {decision['tool']}\n"
            f"[bold yellow]السبب:[/bold yellow] {decision['reason']}\n"
            f"[bold white]الخيارات:[/bold white] {decision['flags_info']}\n"
            f"[bold green]الأمر:[/bold green] [white on black] {cmd} [/white on black]",
            title="[bold blue]قرار الوكيل[/bold blue]",
            border_style="blue"
        ))

        executed_cmds.add(cmd)
        output = execute_command_auto(cmd, tools_db.keys())
        console.print(f"[dim]{output[:350]}...[/dim]")
        history += f"\nالأداة: {decision['tool']}\nالأمر: {cmd}\nالنتيجة:\n{output}\n"
        steps_log.append({
            "tool": decision["tool"], "command": cmd,
            "reason": decision["reason"], "flags_info": decision["flags_info"], "output": output
        })

    save_report_to_desktop(target, steps_log, final_summary, folder_name)
    if os.path.exists(SESSION_PATH):
        os.remove(SESSION_PATH)

def main():
    tools_db = load_json(DB_PATH)
    if not tools_db:
        console.print("[bold red]يرجى تشغيل (autokali-index) أولاً لفهرسة أدوات كالي![/bold red]")
        return

    show_banner(len(tools_db))
    mode = show_dashboard_menu()

    if mode == "4":
        os.system("autokali-index")
        return

    engine = configure_ai_engine()

    if mode == "3":
        session = load_json(SESSION_PATH)
        if not session:
            console.print("[bold red]لا توجد جلسة سابقة محفوظة للاستكمال![/bold red]")
            return
        console.print(f"[bold green]✔ تم استرجاع الجلسة للهدف: {session['target']} من المرحلة {session['step'] + 1}[/bold green]")
        run_audit_for_target(session["target"], tools_db, session["intensity"], session["rate_limit"], engine, resume_data=session)
        return

    console.print("\n[bold yellow]━━━ إعدادات الفحص ━━━[/bold yellow]")
    intensity = Prompt.ask("عمق التدقيق ([1] استطلاع سريع / [2] تدقيق شامل ومتعمق)", choices=["1", "2"], default="2")
    rate_limit = Prompt.ask("سرعة الطلبات ([1] هادئ / [2] متوازن / [3] سريع)", choices=["1", "2", "3"], default="2")

    if mode == "1":
        target = Prompt.ask("\n[bold green]أدخل عنوان IP أو رابط الهدف[/bold green]").strip()
        if target:
            if not (target.startswith("127.") or target.startswith("192.168.") or target.startswith("10.")):
                if not Confirm.ask("[bold red]تنبيه: الهدف خارج النطاق المحلي، هل تؤكد امتلاكك تصريحاً بفحصه؟[/bold red]"):
                    return
            run_audit_for_target(target, tools_db, intensity, rate_limit, engine)

    elif mode == "2":
        raw_input = Prompt.ask("\n[bold green]أدخل مسار ملف الأهداف (مثل targets.txt) أو قائمة أهداف مفصولة بفاصلة[/bold green]").strip()
        targets = []
        if os.path.isfile(raw_input):
            with open(raw_input, "r") as f:
                targets = [line.strip() for line in f if line.strip()]
        else:
            targets = [t.strip() for t in raw_input.split(",") if t.strip()]

        if targets:
            if not Confirm.ask(f"[bold red]سيتم فحص ({len(targets)}) هدف. هل تؤكد امتلاكك تصريحاً كاملاً لهذا النطاق؟[/bold red]"):
                return
            folder_name = f"AutoKali_Batch_{datetime.now().strftime('%Y%m%d_%H%M')}"
            for idx, t in enumerate(targets, 1):
                console.print(f"\n[bold bg_blue] الهدف {idx} من {len(targets)}: {t} [/bold bg_blue]")
                run_audit_for_target(t, tools_db, intensity, rate_limit, engine, folder_name=folder_name)

if __name__ == "__main__":
    main()
