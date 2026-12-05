import sys
import shlex
import urllib3
urllib3.disable_warnings()
import shutil
import re, os, json, tempfile, subprocess, requests, pyfiglet
from openai import OpenAI
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm

console = Console()
DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".autokali_config.json")
SESSION_PATH = os.path.join(os.path.expanduser("~"), ".autokali_session.json")
FORBIDDEN_PATTERNS = [";", "&&", "||", "|", "`", "$", ">", "<", "rm ", "mkfs", "dd ", "chmod", "chown", "wget ", "curl -o", "mv ", "cp "]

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
    banner = pyfiglet.figlet_format("AUTO-KALI v3", font="slant")
    console.print(f"[bold red]{banner}[/bold red]")
    console.print(Panel.fit(
        f"[bold cyan]Hybrid Autonomous AI Security Auditing Platform (v3.0.0 - Kali Legend Edition)[/bold cyan]\n"
        f"[bold green]✔ الأدوات الأمنية المفهرسة: {tools_count} | التحقق الذكي + تقارير المبرمجين[/bold green]",
        border_style="bright_blue"
    ))

def show_dashboard_menu():
    table = Table(title="[bold yellow]لوحة التحكم الرئيسية - اختر إعدادات الفحص[/bold yellow]", border_style="cyan")
    table.add_column("الخيار", style="bold green", justify="center")
    table.add_column("الوصف", style="white")
    table.add_row("1", "فحص هدف فردي (IP أو رابط موقع محدد)")
    table.add_row("2", "فحص واسع / متعدد (نطاق كامل، شبكة CIDR، أو ملف targets.txt)")
    table.add_row("3", "استكمال آخر جلسة فحص متوقفة (Resume Session)")
    table.add_row("4", "إعادة فهرسة أدوات كالي لينكس (Re-index Tools)")
    table.add_row("5", "استعراض الأدوات الأمنية الأساسية والمفهرسة (View Tools)")
    console.print(table)
    return Prompt.ask("[bold cyan]اختر رقم الوضع[/bold cyan]", choices=["1", "2", "3", "4", "5"], default="1")

def show_indexed_tools_view(tools_db):
    core_tools = [
        ("nmap", "مسح المنافذ والخدمات والنسخ (المرحلة 1)"),
        ("whatweb", "كشف تقنيات وخوادم الويب"),
        ("nikto", "فحص إعدادات وثغرات خادم الويب"),
        ("gobuster", "اكتشاف المسارات والملفات المخفية"),
        ("nuclei", "فحص الثغرات الحديثة بالقوالب (أساسي)"),
        ("searchsploit", "مطابقة الإصدارات مع قاعدة بيانات الثغرات"),
        ("sqlmap", "التحقق الآمن من ثغرات حقن SQL والصلاحيات"),
        ("enum4linux", "فحص مشاركة الملفات والمستخدمين (SMB)")
    ]
    t_core = Table(title="[bold green]الأدوات الأساسية لمنهجية الفحص (Core Kill Chain Tools)[/bold green]", border_style="green")
    t_core.add_column("الأداة", style="bold cyan")
    t_core.add_column("الدور الوظيفي", style="white")
    t_core.add_column("الحالة في النظام", justify="center")
    for name, desc in core_tools:
        status = "[bold green]✔ مثبتة وجاهزة[/bold green]" if shutil.which(name) else "[bold red]✘ غير مثبتة[/bold red]"
        t_core.add_row(name, desc, status)
    console.print(t_core)

    cats = {}
    for k, v in tools_db.items():
        cats.setdefault(v.get("category", "Other"), []).append(k)
    t_cats = Table(title=f"[bold yellow]توزيع جميع الأدوات المفهرسة ({len(tools_db)} أداة)[/bold yellow]", border_style="yellow")
    t_cats.add_column("المجال الأمني", style="bold magenta")
    t_cats.add_column("العدد", justify="center", style="bold green")
    t_cats.add_column("أبرز الأدوات المتوفرة", style="white")
    for c in sorted(cats.keys()):
        sample = ", ".join(cats[c][:8]) + (" ..." if len(cats[c]) > 8 else "")
        t_cats.add_row(c, str(len(cats[c])), sample)
    console.print(t_cats)

def configure_ai_engine():
    config = load_json(CONFIG_PATH, {})
    console.print("\n[bold yellow]━━━ اختيار محرك الذكاء الاصطناعي (6 محركات مدعومة) ━━━[/bold yellow]")
    console.print("[1] [bold green]GitHub Models (مجاني ويعمل مباشرة بدون VPN - موصى به)[/bold green]")
    console.print("[2] [bold cyan]Groq Cloud API (مجاني وفائق السرعة)[/bold cyan]")
    console.print("[3] [bold yellow]OpenRouter API (نماذج مجانية متعددة: DeepSeek / Llama)[/bold yellow]")
    console.print("[4] [bold blue]Google Gemini API (مجاني وسريع)[/bold blue]")
    console.print("[5] [bold white]DeepSeek Direct API (مباشر)[/bold white]")
    console.print("[6] [bold magenta]Ollama المحلي (بدون إنترنت)[/bold magenta]")
    choice = Prompt.ask("اختر رقم المحرك", choices=["1", "2", "3", "4", "5", "6"], default=config.get("last_engine", "1"))
    config["last_engine"] = choice
    providers = {
        "1": ("github", "GitHub Token (ghp_...)", "https://models.github.ai/inference", "openai/gpt-4o-mini"),
        "2": ("groq", "Groq API Key (gsk_...)", "https://groq.com", "llama-3.3-70b-versatile"),
        "3": ("openrouter", "OpenRouter Key (sk-or-...)", "https://openrouter.ai", "meta-llama/llama-3.3-70b-instruct:free"),
        "5": ("deepseek", "DeepSeek API Key (sk-...)", "https://deepseek.com", "deepseek-chat"),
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

def ask_ai_raw(prompt, engine):
    if engine["type"] == "openai_compatible":
        endpoint = engine["url"].rstrip("/")
        if not endpoint.endswith("/chat/completions"):
            endpoint += "/chat/completions"
        headers = {
            "Authorization": f"Bearer {engine['key']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json"
        }
        payload = {"model": engine["model"], "messages": [{"role": "user", "content": prompt}], "temperature": 0.2}
        res = requests.post(endpoint, headers=headers, json=payload, timeout=60)
        data = res.json() if "application/json" in res.headers.get("content-type", "") else {}
        if res.status_code != 200 or "choices" not in data:
            err_msg = data.get("error", {}).get("message", res.text[:250]) if isinstance(data.get("error"), dict) else str(data.get("error", res.text[:250]))
            raise RuntimeError(f"HTTP {res.status_code} ({endpoint}): {err_msg}")
        return data["choices"][0]["message"]["content"] or ""
    elif engine["type"] == "gemini":
        url = f"https://googleapis.com{engine['model']}:generateContent?key={engine['key']}"
        res = requests.post(url, json={"contents": [{"parts": [{"text": prompt}]}]}, timeout=60)
        return res.json()["candidates"][0]["content"]["parts"][0]["text"]
    else:
        res = requests.post("http://127.0.0.1:11434/api/generate", json={"model": engine["model"], "prompt": prompt, "stream": False, "options": {"num_ctx": 2048, "temperature": 0.15}}, timeout=600)
        return res.json().get("response", "").strip()

def ask_ai_hybrid(prompt, engine):
    if engine["type"] == "ollama":
        res = requests.post("http://127.0.0.1:11434/api/generate", json={"model": engine["model"], "prompt": prompt, "stream": False, "options": {"num_ctx": 2048, "temperature": 0.1}}, timeout=600)
        return extract_json_safely(res.json().get("response", "").strip())
    return extract_json_safely(ask_ai_raw(prompt, engine))

def resolve_tool_binary(tool_name, tools_db=None):
    if tools_db and tool_name in tools_db and tools_db[tool_name].get("path"):
        p_val = tools_db[tool_name]["path"]
        if os.path.exists(p_val):
            return p_val
    extra_path = os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/sbin", "/usr/local/sbin"])
    return shutil.which(tool_name, path=extra_path)

def is_safe_to_autorun(cmd, tools_db=None):
    if any(bad in cmd.lower() for bad in FORBIDDEN_PATTERNS):
        return False, "تم حظر الأمر لاحتوائه على رموز ربط أو أوامر تعديل نظام."
    parts = cmd.strip().split()
    if not parts:
        return False, "أمر فارغ."
    if not resolve_tool_binary(parts[0], tools_db):
        return False, f"الأداة '{parts[0]}' غير مثبتة في النظام."
    return True, "آمن" 

def execute_command_auto(cmd):
    cmd = adapt_command_for_privilege(cmd, os.environ.get("AUTOKALI_PRIV_MODE", "user"))
    safe, reason = is_safe_to_autorun(cmd)
    if not safe:
        return f"[تنبيه النظام]: {reason}"
    safe_env = {**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": "", "DEBIAN_FRONTEND": "noninteractive", "SUDO_ASKPASS": "/bin/false"}
    work_dir = os.path.join(tempfile.gettempdir(), "autokali_isolated_work")
    os.makedirs(work_dir, exist_ok=True)
    with console.status(f"[bold yellow]⚡ جاري التنفيذ: {cmd}[/bold yellow]", spinner="dots"):
        try:
            res = subprocess.run(shlex.split(cmd), shell=False, cwd=work_dir, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, start_new_session=True, env=safe_env)
            output = res.stdout if res.stdout else res.stderr
            return output[:4500] if output else "تم التنفيذ بنجاح بدون مخرجات."
        except subprocess.TimeoutExpired:
            return "[تنبيه]: انتهت المهلة (300 ثانية). انتقل لأداة أسرع."
        except Exception as e:
            return f"خطأ أثناء التنفيذ: {str(e)}"

def discover_parameterized_urls(base_url, history_text=""):
    urls = []
    if not base_url.startswith(("http://", "https://")):
        base_url = "http://" + base_url
    found_in_hist = re.findall(r"https?://[^\s\x27\x22<>]+\?[^\s\x27\x22<>]+=[^\s\x27\x22<>]*", history_text)
    urls.extend(found_in_hist)
    try:
        r = requests.get(base_url, timeout=8, verify=False)
        hrefs = re.findall(r"href=[\x27\x22]([^\x27\x22]+\?[^\x27\x22]+=[^\x27\x22]*)[\x27\x22]", r.text, re.IGNORECASE)
        for h in hrefs:
            if h.startswith("http"):
                urls.append(h)
            else:
                urls.append(base_url.rstrip("/") + "/" + h.lstrip("/"))
    except Exception:
        pass
    clean_urls = list(dict.fromkeys(urls))
    return clean_urls[0] if clean_urls else base_url

def decide_next_step(tools_db, target, history, executed_cmds, intensity, rate_limit, engine):
    poc_url = discover_parameterized_urls(target, history)
    used_tools = [c.split()[0] for c in executed_cmds if c.strip()]
    if "nmap" in used_tools and ("All 1000 scanned ports" in history or "0 hosts up" in history):
        return {"done": True}
    categories_map = {}
    for tool_name, info in tools_db.items():
        cat = info.get("category")
        if cat:
            categories_map.setdefault(cat, []).append(tool_name)

    cats_summary = chr(10).join([f"- {cat} ({len(t_list)} أداة)" for cat, t_list in sorted(categories_map.items())])
    executed_str = chr(10).join([f"- {c}" for c in executed_cmds]) if executed_cmds else "لا يوجد بعد"

    intensity_instruction = (
        "اكتفِ بالاستطلاع السريع وجمع المعلومات والمنافذ (Recon Only) دون فحص عميق."
        if intensity == "1" else
        "تصرف كخبير اختبار اختراق محترف (Kali Legend) وفق منهجية Kill Chain المتسلسلة: "
        "1) ابدأ بمسح المنافذ والنسخ والسكربتات الافتراضية (nmap -sV -sC) لتمييز الخدمات الحقيقية عن المنافذ الوهمية. "
        "2) اربط كل منفذ مفتوح بأداته الاحترافية: منافذ الويب (80/443/8080) -> whatweb ثم gobuster/nikto ثم nuclei؛ منافذ SMB (445/139) -> enum4linux؛ شهادات SSL (443) -> sslscan؛ الإصدارات القديمة -> searchsploit. "
        "3) عند رصد مدخلات ويب أو معاملات، تحقق بأمان من ثغرات الحقن (sqlmap --batch --current-user --is-dba --dbs أو dalfox) لقياس أقصى صلاحيات الوصول (Admin/DBA) دون تخريب. "
        "4) توقف وضع done: true فور تغطية جميع الخدمات المكتشفة وإثبات النتائج."
    )
    rate_instruction = {
        "1": "استخدم خيارات تهدئة السرعة (مثل -T2 في nmap أو تقليل الخيوط) لتجنب الحظر.",
        "2": "استخدم سرعة متوازنة وقياسية.",
        "3": "استخدم أقصى سرعة متاحة للفحص داخل المختبر."
    }[rate_limit]

    prompt_cat = f"""
أنت وكيل تدقيق أمني فضولي ومستقل (AutoKali v3.0 - Kali Legend Edition) تفحص الهدف المصرح به: {target}
منهجية الفحص: {intensity_instruction}
الأوامر المنفذة مسبقاً (ممنوع تكرارها):
{executed_str}
سجل النتائج السابقة:
{history[-3000:]}
المجالات الأمنية المتوفرة:
{cats_summary}
اختر مجالاً واحداً يناسب الخطوة المنطقية التالية (ابدأ بـ 1_Network_and_Ports إذا لم يُفحص الهدف بعد، ثم انتقل لفحص الخدمات المكتشفة أو الثغرات). إذا اكتمل التحقق، ضع "done": true.
أجب بصيغة JSON فقط:
{{"category": "اسم_المجال_بالضبط", "reason": "سبب اختيار هذا المجال", "done": false}}
"""
    res_cat = ask_ai_hybrid(prompt_cat, engine)
    if res_cat.get("done") and len(executed_cmds) > 0:
        return {"done": True}

    chosen_cat = res_cat.get("category", "").strip()
    if not executed_cmds:
        chosen_cat = "1_Network_and_Ports"
    elif "nmap" in used_tools:
        has_web = any(p_str in history for p_str in ["80/tcp", "443/tcp", "8080/tcp", "8443/tcp", "http"])
        has_smb = any(p_str in history for p_str in ["445/tcp", "139/tcp", "microsoft-ds", "netbios"])
        web_avail = [t for t in ["whatweb", "nikto", "gobuster"] if shutil.which(t) and t not in used_tools]
        sqli_avail = [t for t in ["sqlmap"] if shutil.which(t) and t not in used_tools]
        smb_avail = [t for t in ["enum4linux"] if shutil.which(t) and t not in used_tools]
        vuln_avail = [t for t in ["nuclei", "searchsploit"] if shutil.which(t) and t not in used_tools]
        if has_web and web_avail:
            chosen_cat = "2_Web_Auditing"
        elif has_web and "nuclei" in vuln_avail:
            chosen_cat = "4_Vuln_and_Exploit"
        elif has_web and sqli_avail:
            chosen_cat = "2_Web_Auditing"
        elif has_smb and smb_avail:
            chosen_cat = "5_SMB_and_Internal"
        elif "searchsploit" in vuln_avail:
            chosen_cat = "4_Vuln_and_Exploit"
        else:
            return {"done": True}
    if chosen_cat not in categories_map:
        chosen_cat = sorted(categories_map.keys())[0]

    cat_tools = [t for t in categories_map[chosen_cat] if t not in used_tools][:25]
    if not cat_tools:
        return {"done": True}
    tools_in_cat_str = chr(10).join([f"- {t}: {tools_db[t]['summary']}" for t in cat_tools])

    prompt_tool = f"""
الهدف: {target}
المجال المختار: {chosen_cat} (السبب: {res_cat.get('reason')})
الأوامر المنفذة مسبقاً (ممنوع تكرار نفس الأمر):
{executed_str}
سجل النتائج السابقة:
{history[-2500:]}
الأدوات المتوفرة في هذا المجال:
{tools_in_cat_str}
اختر أداة واحدة فقط من القائمة أعلاه للتحقق من حقيقة المنافذ أو فحص الثغرات وتحديد صلاحيات الوصول.
أجب بصيغة JSON فقط:
{{"tool": "اسم_الأداة", "reason": "سبب اختيار هذه الأداة تحديداً"}}
"""
    res_tool = ask_ai_hybrid(prompt_tool, engine)
    chosen_tool = res_tool.get("tool", "").strip()
    if chosen_tool not in cat_tools or not shutil.which(chosen_tool):
        chosen_tool = next((t for t in cat_tools if shutil.which(t)), cat_tools[0])

    manual = tools_db[chosen_tool]["manual"]
    prompt_build = f"""
اخترت أداة `{chosen_tool}` للسبب: {res_tool.get('reason')}
الهدف: {target}
توجيه السرعة: {rate_instruction}
الأوامر المنفذة مسبقاً (يجب كتابة أمر جديد غير مكرر):
{executed_str}
سجل النتائج السابقة:
{history[-2000:]}
كتيب أداة `{chosen_tool}`:
====================
{manual[:2500]}
====================
اكتب الأمر الدقيق المناسب للحالة الحالية. القواعد الإلزامية:
1. اختر خيارات صحيحة وموجودة فعلاً في كتيب `{chosen_tool}` أعلاه فقط (ممنوع استخدام --batch إلا مع sqlmap).
2. إذا كانت الأداة `sqlmap` استخدم `--batch --current-user --is-dba --dbs` للتحقق الآمن من الصلاحيات.
3. اكتب شرحاً مختصراً جداً (سطر واحد فقط باللغة العربية) للخيارات المستخدمة، ولا تنسخ الكتيب.
أجب بصيغة JSON فقط:
{{"command": "الأمر الكامل", "flags_info": "شرح الخيارات المستخدمة ولماذا"}}
"""
    res_build = ask_ai_hybrid(prompt_build, engine)
    clean_cmd = res_build.get("command", "").strip()
    clean_host = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    t_url = target if target.startswith(("http://", "https://")) else f"http://{target}"
    if chosen_tool == "nmap":
        clean_cmd = f"nmap -sV -Pn -T4 {clean_host}" 
    safe_templates = {
        "whatweb": f"whatweb -a 3 {t_url}",
        "nikto": f"nikto -h {t_url} -maxtime 90s",
        "gobuster": f"gobuster dir -u {t_url} -w /usr/share/wordlists/dirb/common.txt -q -t 20",
        "dirb": f"dirb {t_url} /usr/share/wordlists/dirb/common.txt -S -r",
        "sslscan": f"sslscan --no-colour {clean_host}",
        "enum4linux": f"enum4linux -a {clean_host}",
        "nuclei": f"nuclei -u {t_url} -silent",
        "searchsploit": f"searchsploit {next((m.group(1) for m in [re.search(r"(Apache/[0-9.]+|nginx/[0-9.]+|PHP/[0-9.]+|OpenSSH[_ ][0-9.]+|Microsoft-IIS/[0-9.]+)", history, re.IGNORECASE)] if m), "Apache 2.4").replace("/", " ")}",
        "sqlmap": f"sqlmap -u {poc_url} --crawl=2 --forms --batch --level=3 --risk=2 --current-user --is-dba --dbs --tables"
    }
    if chosen_tool in safe_templates:
        clean_cmd = safe_templates[chosen_tool]
    elif chosen_tool != "sqlmap":
        clean_cmd = clean_cmd.replace(" --batch", "").replace("--batch ", "").replace("--batch", "")
    clean_flags = str(res_build.get("flags_info", "")).strip().splitlines()[0][:200] if res_build.get("flags_info") else "خيارات الفحص القياسية"
    return {
        "done": False,
        "tool": chosen_tool,
        "reason": res_tool.get("reason", ""),
        "command": clean_cmd,
        "flags_info": clean_flags
    }

def generate_developer_report(target, steps_log, engine):
    all_outputs = "\n".join(s.get("output", "") for s in steps_log)
    if ("0 hosts up" in all_outputs or "1000 filtered tcp ports" in all_outputs) and "/tcp" not in all_outputs:
        return (
            f"### ملخص نتيجة التدقيق للهدف: `{target}`\n\n"
            "- **حالة الاتصال والمنافذ:** الهدف غير مستجيب (`0 hosts up`) أو جميع المنافذ المفحوصة مغلقة/مفلترة بالكامل بالجدار الناري.\n"
            "- **النتيجة الأمنية:** لم يتم رصد أي خدمات مكشوفة أو ثغرات قابلة للاستغلال على هذا النطاق.\n"
            "- **توصية التحقق:** تأكد من كتابة اسم النطاق الفرعي النشط كاملاً (مثل `https://vulnweb.com`)."
        )
    console.print("\n[bold cyan]📝 جاري صياغة التقرير الاستشاري المفصل للمبرمجين وتحليل مسارات الاختراق...[/bold cyan]")
    steps_digest = ""
    for idx, s in enumerate(steps_log, 1):
        steps_digest += f"\n--- الخطوة {idx} ({s['tool']}) ---\nالأمر: {s['command']}\nالمخرج:\n{s['output'][:1200]}\n"

    prompt_report = f"""
أنت كبير مستشاري الأمن السيبراني وتكتب تقريراً فنياً شاملاً للمبرمجين ومهندسي الأنظمة حول التدقيق الأمني للهدف: {target}.
بناءً على سجل الأوامر والمخرجات الفعلية التالية:
{steps_digest[:7000]}

اكتب تقريراً احترافياً باللغة العربية (مع المصطلحات والأوامر البرمجية بالإنجليزية) يتضمن الأقسام التالية بدقة:
1. **تحليل المنافذ والخدمات المكتشفة:** التمييز الواضح بين المنافذ الحقيقية المفتوحة، المنافذ المغلقة، وأي منافذ وهمية أو مصائد.
2. **سلسلة إثبات الثغرات ومسار الوصول (Proof-of-Concept & Privilege Path):** لكل ثغرة حقيقية تم تأكيدها، اذكر كل أمر نُفّذ بالترتيب، وكيف تم التحقق من عمل الثغرة، وما هو أقصى مستوى صلاحيات تم الوصول إليه (مثل Admin / DBA / قراءة بيانات).
3. **دليل الإصلاح الدقيق للمبرمج (Developer Remediation Guide):** لكل ثغرة أو ضعف تم اكتشافه:
   - **السبب الجذري في الكود أو الإعدادات (Root Cause).**
   - **طريقة الإصلاح الدقيق خطوة بخطوة (Exact Code / Config Fix)** مع أمثلة برمجية واضحة لكي يعرف المبرمج كيف يغلق الثغرة تماماً.
4. **التوصيات الوقائية العامة لتعزيز صلابة النظام (Hardening).**
"""
    try:
        return ask_ai_raw(prompt_report, engine).strip()
    except Exception as e:
        return f"تعذر توليد التحليل التلقائي بسبب: {e}\nيرجى مراجعة سجل الأوامر والمخرجات أدناه."

def save_report_to_desktop(target, steps_log, summary, folder_name=None):
    desktop_path = os.path.join(os.path.expanduser("~"), "Desktop")
    if not os.path.exists(desktop_path):
        desktop_path = os.path.expanduser("~")
    if folder_name:
        desktop_path = os.path.join(desktop_path, folder_name)
        os.makedirs(desktop_path, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    clean_target = target.replace("http://", "").replace("https://", "").replace("/", "_").replace(":", "_")
    file_path = os.path.join(desktop_path, f"AutoKali_v3_{clean_target}_{timestamp}.md")

    with open(file_path, "w", encoding="utf-8") as f:
        f.write(f"# 🛡️ تقرير التدقيق الأمني الشامل ودليل الإصلاح للمبرمجين (AutoKali v3.0 - Kali Legend Edition)\n\n")
        f.write(f"- **الهدف المفحوص:** `{target}`\n")
        f.write(f"- **تاريخ التقرير:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"- **عدد مراحل التحقق المنفذة:** {len(steps_log)}\n\n")
        f.write("---\n## 1. التحليل الأمني، سلسلة الإثبات، ودليل الإصلاح للمبرمجين\n\n")
        f.write(f"{summary}\n\n")
        f.write("---\n## 2. السجل الكامل للأوامر المنفذة والمخرجات (Proof-of-Concept Log)\n\n")
        for idx, step in enumerate(steps_log, 1):
            f.write(f"### المرحلة {idx}: أداة `{step['tool']}`\n")
            f.write(f"- **الهدف من الخطوة:** {step['reason']}\n")
            f.write(f"- **الأمر الكامل المنفذ:** `{step['command']}`\n")
            f.write(f"- **شرح الخيارات (Flags):** {step['flags_info']}\n")
            f.write(f"```text\n{step['output']}\n```\n\n")

    console.print(Panel(f"[bold green]✔ تم حفظ التقرير الشامل ودليل المبرمجين في: {file_path}[/bold green]", border_style="green"))
    return file_path

def run_phase0_passive_recon(target):
    import socket
    clean_host = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0].strip()
    web_url = target if target.startswith(("http://", "https://")) else f"http://{clean_host}"
    lines = [f"### المرحلة 0 (الاستطلاع السلبي وترويسات الأمان): `{clean_host}`"]
    try:
        ip_addr = socket.gethostbyname(clean_host)
        lines.append(f"- **عنوان IP المحلول:** `{ip_addr}`")
        try:
            rdns = socket.gethostbyaddr(ip_addr)[0]
            lines.append(f"- **الاسم العكسي (Reverse DNS):** `{rdns}`")
        except Exception:
            pass
        try:
            geo = requests.get(f"https://ipinfo.io{ip_addr}/json", timeout=5).json()
            org = geo.get("org", "")
            loc = f"{geo.get('city', '')}, {geo.get('country', '')}".strip(", ")
            if org:
                lines.append(f"- **مزود الاستضافة والنظام المستقل (ASN/ISP):** `{org}` ({loc})")
        except Exception:
            pass
        try:
            w_out = subprocess.run(["whois", ip_addr], capture_output=True, text=True, timeout=6).stdout
            w_hits = [ln.strip() for ln in w_out.splitlines() if re.match(r"^(OrgName|NetRange|CIDR|netname|descr):", ln.strip(), re.I)][:4]
            if w_hits:
                lines.append("- **سجل WHOIS:** " + " | ".join(w_hits))
        except Exception:
            pass
    except Exception:
        lines.append("- **ملاحظة DNS:** تعذر حل اسم النطاق إلى IP مباشرة.")

    try:
        resp = requests.get(web_url, timeout=7, verify=False, allow_redirects=True)
        srv = resp.headers.get("Server", "غير مكشوف")
        xpb = resp.headers.get("X-Powered-By", "غير مكشوف")
        lines.append(f"- **بصمة الخادم والتقنية:** Server=`{srv}` | X-Powered-By=`{xpb}`")
        sec_headers = ["X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options"]
        missing = [h for h in sec_headers if h not in resp.headers]
        if missing:
            lines.append(f"- **ترويسات الأمان المفقودة:** `{ ', '.join(missing) }`")
    except Exception:
        pass

    for fname in ["robots.txt", "sitemap.xml"]:
        try:
            r_file = requests.get(f"{web_url.rstrip('/')}/{fname}", timeout=5, verify=False)
            if r_file.status_code == 200 and len(r_file.text.strip()) > 0 and "<html" not in r_file.text[:120].lower():
                interesting = [ln.strip() for ln in r_file.text.splitlines() if ln.strip() and not ln.strip().startswith("#")][:10]
                if interesting:
                    lines.append(f"- **محتوى `{fname}` المكتشف:** `{' | '.join(interesting)}`")
        except Exception:
            pass

    if resolve_tool_binary("wafw00f"):
        try:
            waf_out = subprocess.run(["wafw00f", web_url], capture_output=True, text=True, timeout=12).stdout
            waf_match = re.search(r"is behind\s+(.+)", waf_out)
            if waf_match:
                lines.append(f"- **جدار الحماية المكتشف (WAF):** `{waf_match.group(1).strip()}` (يُنصح بالسرعة الهادئة/المتوازنة)")
            elif "No WAF detected" in waf_out:
                lines.append("- **جدار الحماية (WAF):** لا يوجد WAF أمامي مكتشف.")
        except Exception:
            pass

    sub_tool = resolve_tool_binary("subfinder") or resolve_tool_binary("assetfinder")
    if sub_tool and "." in clean_host and not re.match(r"^\d+\.\d+\.\d+\.\d+$", clean_host):
        try:
            root_dom = ".".join(clean_host.split(".")[-2:])
            cmd_sub = [sub_tool, "-d", root_dom, "-silent"] if "subfinder" in sub_tool else [sub_tool, "--subs-only", root_dom]
            sub_out = subprocess.run(cmd_sub, capture_output=True, text=True, timeout=15).stdout
            subs = sorted(set(s.strip() for s in sub_out.splitlines() if s.strip() and root_dom in s))[:15]
            if subs:
                lines.append(f"- **نطاقات فرعية مكتشفة ({len(subs)}):** `{', '.join(subs)}`")
        except Exception:
            pass

    if resolve_tool_binary("sslscan"):
        try:
            ssl_out = subprocess.run(["sslscan", "--no-colour", clean_host], capture_output=True, text=True, timeout=12).stdout
            weak = [ln.strip() for ln in ssl_out.splitlines() if ("TLSv1.0" in ln or "TLSv1.1" in ln or "SSLv" in ln) and "enabled" in ln]
            if weak:
                lines.append(f"- **تحذير تشفير SSL/TLS (بروتوكولات قديمة مفعلة):** `{' | '.join(weak)}`")
        except Exception:
            pass

    return "\n".join(lines)

def generate_html_report(target, steps_log, summary, md_path):
    import html as html_lib
    html_path = md_path.rsplit(".", 1)[0] + ".html"
    steps_html = ""
    for idx, s in enumerate(steps_log, 1):
        t_name = html_lib.escape(str(s.get("tool", "")))
        t_cmd = html_lib.escape(str(s.get("command", "")))
        t_reason = html_lib.escape(str(s.get("reason", "")))
        t_out = html_lib.escape(str(s.get("output", ""))[:4000])
        steps_html += (
            f'<div class="step-card">'
            f'<div class="step-header"><span class="badge">المرحلة {idx}</span> <strong>{t_name}</strong></div>'
            f'<p class="reason">{t_reason}</p>'
            f'<pre class="cmd">$ {t_cmd}</pre>'
            f'<details><summary>عرض المخرجات الفعلية</summary><pre class="out">{t_out}</pre></details>'
            f'</div>'
        )

    safe_summary = html_lib.escape(summary).replace("\n", "<br>")
    page = (
        f'<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="UTF-8">'
        f'<title>تقرير AutoKali الأمني - {html_lib.escape(target)}</title>'
        f'<style>'
        f'body {{ font-family: Tahoma, Arial, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px; line-height: 1.7; }}'
        f'.container {{ max-width: 1050px; margin: auto; }}'
        f'.header {{ background: linear-gradient(135deg, #161b22, #1f2937); border: 1px solid #30363d; border-radius: 12px; padding: 24px; margin-bottom: 24px; }}'
        f'h1 {{ color: #58a6ff; margin: 0 0 8px 0; }}'
        f'.section {{ background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 20px; margin-bottom: 20px; }}'
        f'.step-card {{ background: #0d1117; border: 1px solid #30363d; border-radius: 8px; padding: 14px; margin-bottom: 12px; }}'
        f'.badge {{ background: #238636; color: #fff; padding: 2px 8px; border-radius: 6px; font-size: 12px; margin-left: 8px; }}'
        f'pre.cmd {{ background: #161b22; color: #79c0ff; padding: 10px; border-radius: 6px; overflow-x: auto; direction: ltr; text-align: left; }}'
        f'pre.out {{ background: #010409; color: #8b949e; padding: 10px; border-radius: 6px; overflow-x: auto; direction: ltr; text-align: left; max-height: 320px; }}'
        f'summary {{ cursor: pointer; color: #58a6ff; font-weight: bold; }}'
        f'</style></head><body><div class="container">'
        f'<div class="header"><h1>🛡️ تقرير التدقيق الأمني الشامل (AutoKali v3.0)</h1><div>الهدف المفحوص: <strong>{html_lib.escape(target)}</strong></div></div>'
        f'<div class="section"><h2>1. التحليل الأمني ودليل الإصلاح للمبرمجين</h2><div>{safe_summary}</div></div>'
        f'<div class="section"><h2>2. السجل الكامل للأدوات والمخرجات (Proof-of-Concept)</h2>{steps_html}</div>'
        f'</div></body></html>'
    )
    with open(html_path, "w", encoding="utf-8") as hf:
        hf.write(page)
    return html_path

def run_audit_for_target(target, tools_db, intensity, rate_limit, engine, folder_name=None, resume_data=None):
    max_steps = 5 if intensity == "1" else 12
    start_step = resume_data["step"] if resume_data else 0
    history = resume_data["history"] if resume_data else ""
    steps_log = resume_data["steps_log"] if resume_data else []
    executed_cmds = set(resume_data["executed_cmds"]) if resume_data else set()

    console.print(Panel(f"[bold cyan]بدء التدقيق الفضولي والتحقق العميق على الهدف: {target}[/bold cyan]", border_style="cyan"))

    if start_step == 0 and not history:
        p0 = run_phase0_passive_recon(target)
        console.print(Panel(p0, title="المرحلة 0 (OSINT)", border_style="blue"))
        history += p0 + "\n"
        steps_log.append({
            "tool": "Phase-0-OSINT", "command": f"passive_recon({target})",
            "reason": "استطلاع سلبي", "flags_info": "آمن", "output": p0
        })

    for step in range(start_step, max_steps):
        console.print(f"\n[bold magenta]━━━ المرحلة {step + 1} من {max_steps} ({target}) ━━━[/bold magenta]")
        save_json(SESSION_PATH, {
            "target": target, "step": step, "intensity": intensity,
            "rate_limit": rate_limit, "history": history,
            "steps_log": steps_log, "executed_cmds": list(executed_cmds)
        })

        try:
            decision = decide_next_step(tools_db, target, history, executed_cmds, intensity, rate_limit, engine)
        except Exception as e:
            console.print(f"[bold red]خطأ في الاتصال بمحرك الذكاء الاصطناعي: {e}[/bold red]")
            break

        if decision.get("done"):
            console.print("[bold green]★ اكتمل التحقق والتدقيق على هذا الهدف بنجاح![/bold green]")
            break

        cmd = decision.get("command", "")
        if not cmd or cmd in executed_cmds:
            console.print("[yellow]تخطي أمر فارغ أو مكرر والانتقال للخطوة التالية...[/yellow]")
            continue

        console.print(Panel(
            f"[bold yellow]الأداة:[/bold yellow] {decision['tool']}\n"
            f"[bold cyan]السبب:[/bold cyan] {decision['reason']}\n"
            f"[bold blue]الخيارات:[/bold blue] {decision['flags_info']}\n"
            f"[bold green]الأمر:[/bold green]  {cmd}",
            title="قرار الوكيل الفضولي", border_style="yellow"
        ))

        executed_cmds.add(cmd)
        output = execute_command_auto(cmd)
        console.print(f"[dim]{output[:350]}...[/dim]")
        history += f"\nالأداة: {decision['tool']}\nالأمر: {cmd}\nالنتيجة:\n{output}\n"
        steps_log.append({
            "tool": decision["tool"], "command": cmd,
            "reason": decision["reason"], "flags_info": decision["flags_info"], "output": output
        })

    final_summary = generate_developer_report(target, steps_log, engine) if steps_log else "لم يتم تنفيذ أي أوامر فحص."
    md_p = save_report_to_desktop(target, steps_log, final_summary, folder_name)
    try:
        hp = generate_html_report(target, steps_log, final_summary, md_p)
        console.print(f"[bold cyan]✔ تقرير HTML: {hp}[/bold cyan]")
    except Exception as e:
        console.print(f"[yellow]HTML Error: {e}[/yellow]")
    if os.path.exists(SESSION_PATH):
        os.remove(SESSION_PATH)

def select_privilege_mode():
    is_root = (os.geteuid() == 0)
    current_label = "Root (صلاحيات كاملة)" if is_root else "Normal User (مستخدم عادي آمن)"
    console.print(f"\n[bold yellow]━━━ وضع الصلاحيات الحالي: {current_label} ━━━[/bold yellow]")
    console.print("[1] الاستمرار بوضع المستخدم العادي الآمن (تكييف أوامر Nmap تلقائياً دون الحاجة لـ Root)")
    console.print("[2] تفعيل وضع Root العميق (للفحص الخفي -sS واكتشاف نظام التشغيل -O وفحص UDP)")
    p_choice = Prompt.ask("اختر وضع التشغيل [1/2]", choices=["1", "2"], default="2" if is_root else "1")
    if p_choice == "2" and not is_root:
        console.print("[bold cyan]جاري طلب صلاحيات sudo لإعادة التشغيل بوضع Root العميق...[/bold cyan]")
        os.execvp("sudo", ["sudo", "-E", sys.executable, "-m", "autokali.agent"])
    return "root" if (p_choice == "2" or is_root) else "user"

def adapt_command_for_privilege(cmd, priv_mode):
    if priv_mode == "user" and cmd.strip().startswith("nmap"):
        cmd = re.sub(r"\s-sS\b", " -sT", cmd)
        cmd = re.sub(r"\s-O\b", "", cmd)
        cmd = re.sub(r"\s-sU\b", "", cmd)
    return cmd

def main():
    os.environ["AUTOKALI_PRIV_MODE"] = select_privilege_mode()



    tools_db = load_json(DB_PATH)
    if not tools_db:
        console.print("[bold red]يرجى تشغيل (autokali-index) أولاً لفهرسة أدوات كالي![/bold red]")
        return

    show_banner(len(tools_db))
    mode = show_dashboard_menu()

    if mode == "4":
        os.system("autokali-index")
        return

    if mode == "5":
        show_indexed_tools_view(tools_db)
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
