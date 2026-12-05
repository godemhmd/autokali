import glob
import sys
import shutil
import re, os, json, subprocess, requests, pyfiglet
import urllib3
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm

from autokali.planner import PlannerValidator
from autokali.worker import ExecutionWorker
from autokali.evidence import EvidenceCollector
from autokali.auditor import AuditorSanityChecker
from autokali.reporter import ReporterRemediation

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()
DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".autokali_config.json")
SESSION_PATH = os.path.join(os.path.expanduser("~"), ".autokali_session.json")

def load_json(path, default=None):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return default

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)
    try:
        os.chmod(path, 0o600)
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid:
            os.chown(path, int(uid), int(gid))
    except Exception:
        pass

def show_banner(tools_count):
    console.clear()
    banner = pyfiglet.figlet_format("AUTO-KALI v3", font="slant")
    console.print(f"[bold red]{banner}[/bold red]")
    console.print(Panel.fit(
        f"[bold cyan]Hybrid Autonomous AI Security Team Platform (v3.0.1 - Multi-Agent Edition)[/bold cyan]\n"
        f"[bold green]✔ الأدوات الأمنية المفهرسة: {tools_count} | Planner • Worker • Evidence • Auditor • Reporter[/bold green]",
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
    table.add_row("6", "تحديث قواعد بيانات الثغرات العالمية (Update CVE / Nuclei / Exploit-DB)")
    console.print(table)
    return Prompt.ask("[bold cyan]اختر رقم الوضع[/bold cyan]", choices=["1", "2", "3", "4", "5", "6"], default="1")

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

def _prompt_and_confirm_key(label, current_key, color="green"):
    while True:
        if current_key:
            console.print(f"[bold {color}]المفتاح الحالي:[/bold {color}] {_mask_key(current_key)}")
            act = Prompt.ask("اختر: [1] المتابعة بالمفتاح المحفوظ / [2] استبدال المفتاح", choices=["1", "2"], default="1")
            if act == "1":
                return current_key
        new_key = Prompt.ask(f"[bold {color}]أدخل {label}[/bold {color}]").strip()
        if not new_key:
            console.print("[bold red]✘ المفتاح فارغ، يرجى المحاولة مجدداً.[/bold red]")
            continue
        if Confirm.ask(f"تم إدخال ({_mask_key(new_key)}). هل تؤكد حفظ هذا المفتاح؟", default=True):
            return new_key
        console.print("[yellow]تم إلغاء الحفظ، أعد إدخال المفتاح.[/yellow]")
        current_key = ""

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
        "1": ("github", "GitHub Token (ghp_...)", "https://github.ai", "openai/gpt-4o-mini"),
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
        return {"type": "gemini", "key": api_key, "model": "gemini-3.5-flash-lite"}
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
        headers = {"Authorization": f"Bearer {engine['key']}", "Content-Type": "application/json"}
        if "github" in endpoint:
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        payload = {"model": engine["model"], "messages": [{"role": "user", "content": prompt}], "temperature": 0.2}
        res = requests.post(endpoint, headers=headers, json=payload, timeout=60)
        data = res.json() if "application/json" in res.headers.get("content-type", "") else {}
        if res.status_code != 200 or "choices" not in data:
            err_msg = data.get("error", {}).get("message", res.text[:250]) if isinstance(data.get("error"), dict) else str(data.get("error", res.text[:250]))
            raise RuntimeError(f"HTTP {res.status_code} ({endpoint}): {err_msg}")
        return data["choices"][0]["message"]["content"] or ""
    elif engine["type"] == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{engine['model']}:generateContent?key={engine['key']}"
        res = requests.post(url, json={"contents": [{"parts": [{"text": prompt}]}]}, timeout=60)
        data = res.json()
        if res.status_code != 200 or "candidates" not in data:
            raise RuntimeError(f"Gemini HTTP {res.status_code}: {data}")
        return data["candidates"][0]["content"]["parts"][0]["text"]
    else:
        if not shutil.which("ollama"):
            raise RuntimeError("Ollama غير مثبت محلياً. اختر محركاً سحابياً (1-5).")
        try:
            requests.get("http://127.0.0.1:11434", timeout=1)
        except Exception:
            subprocess.Popen(["ollama", "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            import time; time.sleep(2)
        res = requests.post("http://127.0.0.1:11434/api/generate", json={"model": engine["model"], "prompt": prompt, "stream": False, "options": {"num_ctx": 2048, "temperature": 0.1}}, timeout=600)
        return res.json().get("response", "")

def ask_ai_hybrid(prompt, engine):
    return extract_json_safely(ask_ai_raw(prompt, engine))

def run_phase0_passive_recon(planner: PlannerValidator):
    import socket
    clean_host = planner.clean_host
    web_url = planner.normalized_url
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
            lines.append(f"- **ترويسات الأمان المفقودة:** `{', '.join(missing)}`")
    except Exception:
        pass

    if planner.resolve_tool_binary("wafw00f"):
        try:
            waf_out = subprocess.run(["wafw00f", web_url], capture_output=True, text=True, timeout=12).stdout
            waf_match = re.search(r"is behind\s+(.+)", waf_out)
            if waf_match:
                lines.append(f"- **جدار الحماية المكتشف (WAF):** `{waf_match.group(1).strip()}`")
            elif "No WAF detected" in waf_out:
                lines.append("- **جدار الحماية (WAF):** لا يوجد WAF أمامي مكتشف.")
        except Exception:
            pass

    return "\n".join(lines)


def get_nuclei_templates_dir():
    candidates = [
        os.path.expanduser("~/.local/nuclei-templates"),
        os.path.expanduser("~/nuclei-templates"),
        "/root/.local/nuclei-templates",
        "/usr/share/nuclei-templates",
        "/opt/nuclei-templates"
    ] + glob.glob("/home/*/.local/nuclei-templates") + glob.glob("/home/*/nuclei-templates")
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        candidates.insert(0, os.path.join("/home", sudo_user, ".local", "nuclei-templates"))
        candidates.insert(1, os.path.join("/home", sudo_user, "nuclei-templates"))
    for path in candidates:
        if os.path.isdir(path) and os.listdir(path):
            return path
    try:
        subprocess.run(["nuclei", "-update-templates", "-silent"], timeout=90, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for path in candidates:
            if os.path.isdir(path) and os.listdir(path):
                return path
    except Exception:
        pass
    return None

def discover_parameterized_urls(base_url, history_text=""):
    urls = re.findall(r"https?://[^\s'\"<>]+\?[^\s'\"<>]+=[^\s'\"<>]*", history_text)
    try:
        r = requests.get(base_url, timeout=8, verify=False)
        hrefs = re.findall(r"href=['\"]([^'\"]+\?[^'\"]+=[^'\"]*)['\"]", r.text, re.IGNORECASE)
        for h in hrefs:
            urls.append(h if h.startswith("http") else base_url.rstrip("/") + "/" + h.lstrip("/"))
    except Exception:
        pass
    clean_urls = list(dict.fromkeys(urls))
    return clean_urls[0] if clean_urls else base_url

def decide_next_step(tools_db, planner: PlannerValidator, history, executed_cmds, intensity, rate_limit, engine):
    target = planner.raw_target
    clean_host = planner.clean_host
    t_url = planner.normalized_url
    poc_url = discover_parameterized_urls(t_url, history)
    used_tools = [c.split()[0] for c in executed_cmds if c.strip()]

    if "nmap" in used_tools and ("All 1000 scanned ports" in history or "0 hosts up" in history):
        return {"done": True}

    categories_map = {}
    for tool_name, info in tools_db.items():
        cat = info.get("category")
        if cat:
            categories_map.setdefault(cat, []).append(tool_name)

    cats_summary = "\n".join([f"- {cat} ({len(t_list)} أداة)" for cat, t_list in sorted(categories_map.items())])
    executed_str = "\n".join([f"- {c}" for c in executed_cmds]) if executed_cmds else "لا يوجد بعد"

    prompt_cat = f"""أنت قائد فريق تدقيق أمني (AutoKali v3.0.1) تفحص الهدف: {target} (النوع: {planner.target_type}).
الأوامر المنفذة مسبقاً:
{executed_str}
سجل النتائج:
{history[-2500:]}
المجالات المتوفرة:
{cats_summary}
اختر مجالاً واحداً للخطوة التالية أو ضع "done": true عند اكتمال الفحص. أجب بصيغة JSON فقط:
{{"category": "اسم_المجال", "reason": "السبب", "done": false}}"""

    res_cat = ask_ai_hybrid(prompt_cat, engine)
    if res_cat.get("done") and "nmap" in used_tools:
        return {"done": True}

    chosen_cat = res_cat.get("category", "").strip()
    if not executed_cmds:
        chosen_cat = "1_Network_and_Ports"
    elif "nmap" in used_tools:
        has_web = any(p in history for p in ["80/tcp", "443/tcp", "8080/tcp", "8443/tcp", "http"])
        has_smb = any(p in history for p in ["445/tcp", "139/tcp", "microsoft-ds", "netbios"])
        dir_done = any(t in used_tools for t in ["gobuster", "ffuf", "dirb"])
        web_avail = [t for t in ["whatweb", "nikto", "gobuster"] if shutil.which(t) and t not in used_tools and not (t == "gobuster" and dir_done)]
        vuln_avail = [t for t in ["nuclei", "searchsploit"] if shutil.which(t) and t not in used_tools]
        sqli_avail = [t for t in ["sqlmap"] if shutil.which(t) and t not in used_tools]
        smb_avail = [t for t in ["enum4linux"] if shutil.which(t) and t not in used_tools]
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

    supported_tools = {"nmap", "whatweb", "nikto", "gobuster", "nuclei", "searchsploit", "sqlmap", "sslscan", "enum4linux"}
    dir_done = any(t in used_tools for t in ["gobuster", "ffuf", "dirb"])
    has_params = ("?" in poc_url and "=" in poc_url)
    cat_tools = [
        t for t in categories_map[chosen_cat]
        if t in supported_tools
        and t not in used_tools
        and not (dir_done and t == "gobuster")
        and not (t == "sqlmap" and not has_params)
    ]
    if not cat_tools:
        return {"done": True}

    tools_in_cat_str = "\n".join([f"- {t}: {tools_db[t]['summary']}" for t in cat_tools])
    prompt_tool = f"""الهدف: {target} | المجال: {chosen_cat}
الأدوات المتوفرة:
{tools_in_cat_str}
اختر أداة واحدة فقط. أجب بصيغة JSON فقط:
{{"tool": "اسم_الأداة", "reason": "سبب الاختيار"}}"""

    res_tool = ask_ai_hybrid(prompt_tool, engine)
    chosen_tool = res_tool.get("tool", "").strip()
    if chosen_tool not in cat_tools or not shutil.which(chosen_tool):
        chosen_tool = next((t for t in cat_tools if shutil.which(t)), cat_tools[0])

    safe_templates = {
        "nmap": f"nmap -sV -Pn -T4 {clean_host}",
        "whatweb": f"whatweb -a 3 {t_url}",
        "nikto": f"nikto -h {t_url} -maxtime 90s",
        "gobuster": f"gobuster dir -u {t_url} -w /usr/share/wordlists/dirb/common.txt -q -t 20",
        "dirb": f"dirb {t_url} /usr/share/wordlists/dirb/common.txt -S -r -z 1",
        "ffuf": f"ffuf -u {t_url}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,403 -s",
        "sslscan": f"sslscan --no-colour {clean_host}",
        "enum4linux": f"enum4linux -a {clean_host}",
        "nuclei": f"nuclei -u {t_url} -t {get_nuclei_templates_dir()} -severity low,medium,high,critical -silent" if get_nuclei_templates_dir() else f"nuclei -u {t_url} -severity low,medium,high,critical -silent",
        "searchsploit": f"searchsploit {next((m.group(1) for m in [re.search(r'(Apache/[0-9.]+|nginx/[0-9.]+|PHP/[0-9.]+|OpenSSH[_ ][0-9.]+|Microsoft-IIS/[0-9.]+)', history, re.IGNORECASE)] if m), 'Apache 2.4').replace('/', ' ')}",
        "sqlmap": f"sqlmap -u {poc_url} --crawl=2 --forms --batch --level=3 --risk=2 --current-user --is-dba --dbs"
    }
    clean_cmd = safe_templates.get(chosen_tool, f"{chosen_tool} {clean_host}")
    return {
        "done": False,
        "tool": chosen_tool,
        "reason": res_tool.get("reason", "فحص أمني مرحلي وفق خطة التدقيق"),
        "command": clean_cmd,
        "flags_info": "خيارات التحقق القياسية المعتمدة"
    }

def run_cve_intelligence_audit(history_text, planner: PlannerValidator):
    versions = list(dict.fromkeys(re.findall(r"([a-zA-Z0-9_-]+[/\s][0-9]+\.[0-9]+(?:\.[0-9]+)?)", history_text)))
    ignore = {"http/1.0", "http/1.1", "http/2.0", "nmap 7.99", "nikto v2.6.1"}
    clean_vers = [v.replace("/", " ").strip() for v in versions if v.lower() not in ignore][:5]
    if not clean_vers:
        return None
    lines = ["### تحليل مطابقة الإصدارات مع قواعد بيانات الثغرات العالمية (CVE & Exploit-DB):"]
    for ver in clean_vers:
        lines.append(f"#### الخدمة المكتشفة: `{ver}`")
        if planner.resolve_tool_binary("searchsploit"):
            try:
                sp_out = subprocess.run(["searchsploit", "--disable-colour", ver], capture_output=True, text=True, timeout=20).stdout
                hits = [ln.strip() for ln in sp_out.splitlines() if "|" in ln and "Exploit Title" not in ln and "---" not in ln][:5]
                if hits:
                    lines.append("- **نتائج Exploit-DB المحلية:**")
                    for h in hits:
                        lines.append(f"  - `{h}`")
            except Exception:
                pass
        try:
            parts = ver.split()
            if len(parts) >= 2:
                nvd_host = "".join(["services", ".", "nvd", ".", "nist", ".", "gov"])
                r = requests.get(f"https://{nvd_host}/rest/json/cves/2.0?keywordSearch={parts[0]}%20{parts[1]}&resultsPerPage=3", timeout=20)
                if r.status_code == 200:
                    vulns = r.json().get("vulnerabilities", [])
                    if vulns:
                        lines.append("- **أحدث ثغرات NVD CVE المسجلة:**")
                        for v in vulns:
                            cve_id = v.get("cve", {}).get("id", "")
                            desc = v.get("cve", {}).get("descriptions", [{}])[0].get("value", "")[:140]
                            lines.append(f"  - **{cve_id}**: {desc}...")
        except Exception:
            pass
    return "\n".join(lines) if len(lines) > 1 else None

def generate_ai_remediation(target, audit_summary, engine):
    verified = audit_summary.get("verified_findings", [])
    if not verified:
        return (
            f"### ملخص التقييم الأمني للهدف: `{target}`\n\n"
            "- لم تُرصد أي منافذ مفتوحة أو ثغرات مؤكدة في المخرجات الخام.\n"
            "- يُنصح بالاستمرار في تطبيق تحديثات النظام الدورية ومراجعة سياسات الجدار الناري."
        )
    console.print("\n[bold cyan]📝 يقوم فريق التقارير بصياغة دليل المعالجة للمبرمجين بناءً على الأدلة المؤكدة...[/bold cyan]")
    verified_text = "\n".join([f"- [{v['category']}] ({v['tool']}): {v['detail']} (الدليل: {v['evidence_ref']})" for v in verified])
    prompt = f"""أنت مستشار أمن سيبراني. بناءً حصرياً على النتائج المؤكدة التالية للهدف {target} (يُمنع اختراع أي ثغرة غير موجودة هنا):
{verified_text}

اكتب باللغة العربية دليل معالجة عملي للمبرمجين يتضمن:
1. تحليل المخاطر للخدمات والثغرات المؤكدة أعلاه فقط.
2. خطوات الإصلاح البرمجي والإعدادات الآمنة (Remediation Steps) لكل نقطة مؤكدة."""
    try:
        return ask_ai_raw(prompt, engine).strip()
    except Exception as e:
        return f"تعذر توليد التحليل التلقائي: {e}\nيرجى مراجعة قسم النتائج المؤكدة أعلاه."

def run_audit_for_target(raw_target, tools_db, intensity, rate_limit, engine, priv_mode="user", folder_name=None, resume_data=None):
    planner = PlannerValidator(raw_target, priv_mode=priv_mode)
    if not planner.is_valid:
        for err in planner.validation_errors:
            console.print(f"[bold red]✘ خطأ في التحقق المسبق (Planner): {err}[/bold red]")
        return

    evidence = EvidenceCollector(planner.raw_target, base_folder=folder_name)
    worker = ExecutionWorker(timeout=300)
    auditor = AuditorSanityChecker()
    reporter = ReporterRemediation(planner.raw_target, planner.target_type, priv_mode, evidence.report_path)

    max_steps = 5 if intensity == "1" else 10
    start_step = resume_data["step"] if resume_data else 0
    history = resume_data["history"] if resume_data else ""
    executed_cmds = set(resume_data["executed_cmds"]) if resume_data else set()

    console.print(Panel(
        f"[bold cyan]بدء التدقيق عبر الفريق المتكامل (AutoKali v3.0.1)[/bold cyan]\n"
        f"[white]الهدف: {planner.raw_target} | التصنيف: {planner.target_type} | الصلاحيات: {priv_mode}[/white]",
        border_style="cyan"
    ))

    if start_step == 0 and not history:
        p0_text = run_phase0_passive_recon(planner)
        console.print(Panel(p0_text, title="وحدة الاستطلاع السلبي (Phase 0 OSINT)", border_style="blue"))
        history += p0_text + "\n"
        evidence.record_step(0, "Phase-0-OSINT", f"passive_recon({planner.clean_host})", "استطلاع سلبي أولي", "OSINT", {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": 0, "status": "SUCCESS", "error_reason": None, "combined_output": p0_text
        })

    for step in range(start_step, max_steps):
        step_num = step + 1
        console.print(f"\n[bold magenta]━━━ المرحلة {step_num} من {max_steps} ({planner.clean_host}) ━━━[/bold magenta]")
        save_json(SESSION_PATH, {
            "target": planner.raw_target, "step": step, "intensity": intensity,
            "rate_limit": rate_limit, "history": history, "executed_cmds": list(executed_cmds)
        })

        try:
            decision = decide_next_step(tools_db, planner, history, executed_cmds, intensity, rate_limit, engine)
        except Exception as e:
            console.print(f"[bold red]خطأ في وحدة التخطيط (AI): {e}[/bold red]")
            break

        if decision.get("done"):
            console.print("[bold green]★ اكتمل التدقيق وفق خطة الفريق بنجاح![/bold green]")
            break

        cmd = planner.adapt_command_for_privilege(decision.get("command", ""))
        if not cmd or cmd in executed_cmds:
            continue

        is_safe, val_msg = planner.validate_command(cmd, tools_db)
        if not is_safe:
            console.print(f"[bold red]✘ حظر المخطط الأمر: {val_msg}[/bold red]")
            continue

        console.print(Panel(
            f"[bold yellow]الأداة:[/bold yellow] {decision['tool']}\n"
            f"[bold cyan]السبب:[/bold cyan] {decision['reason']}\n"
            f"[bold green]الأمر:[/bold green] {cmd}",
            title="قرار وحدة التخطيط (Planner)", border_style="yellow"
        ))

        executed_cmds.add(cmd)
        with console.status(f"[bold yellow]⚡ وحدة التنفيذ المعزولة تعمل على: {cmd}[/bold yellow]", spinner="dots"):
            exec_res = worker.execute(cmd)

        console.print(f"[dim]الحالة: {exec_res['status']} (Exit: {exec_res['exit_code']}) | {exec_res['combined_output'][:300]}...[/dim]")
        history += f"\nالأداة: {decision['tool']}\nالأمر: {cmd}\nالنتيجة:\n{exec_res['combined_output']}\n"
        evidence.record_step(step_num, decision["tool"], cmd, decision["reason"], decision["flags_info"], exec_res)

    with console.status("[bold red]🌐 جاري مطابقة الإصدارات المكتشفة مع قواعد ثغرات NVD CVE و Exploit-DB...[/bold red]", spinner="dots"):
        cve_report = run_cve_intelligence_audit(history, planner)
    if cve_report:
        console.print(Panel(cve_report, title="استخبارات الثغرات العالمية (CVE & Exploit-DB)", border_style="red"))
        evidence.record_step(99, "CVE-Intelligence", "NVD_API + searchsploit", "مطابقة الإصدارات المكتشفة مع قواعد الثغرات العالمية", "CVE/Exploit-DB", {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": 0, "status": "SUCCESS", "error_reason": None, "combined_output": cve_report
        })
    console.print("\n[bold cyan]🔍 وحدة التدقيق (Auditor) تطابق النتائج مع الأدلة الخام...[/bold cyan]")
    audit_summary = auditor.audit_records(evidence.records)
    ai_remediation = generate_ai_remediation(planner.raw_target, audit_summary, engine)
    report_path = reporter.write_markdown_report(audit_summary, ai_remediation, evidence.records)

    console.print(Panel(
        f"[bold green]✔ اكتمل عمل الفريق بنجاح![/bold green]\n"
        f"- [bold cyan]التقرير النهائي الموحد (Markdown):[/bold cyan] {report_path}",
        border_style="green"
    ))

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

    if mode == "5":
        show_indexed_tools_view(tools_db)
        return

    if mode == "6":
        console.print("[bold cyan]🔄 جاري تحديث قوالب Nuclei وقاعدة بيانات Exploit-DB...[/bold cyan]")
        if shutil.which("nuclei"):
            os.system("nuclei -update-templates")
        if shutil.which("searchsploit"):
            os.system("searchsploit -u")
        console.print("[bold green]✔ اكتمل تحديث قواعد بيانات الثغرات العالمية بنجاح![/bold green]")
        return

    priv_mode = select_privilege_mode()
    engine = configure_ai_engine()

    if mode == "3":
        session = load_json(SESSION_PATH)
        if not session:
            console.print("[bold red]لا توجد جلسة سابقة محفوظة للاستكمال![/bold red]")
            return
        console.print(f"[bold green]✔ تم استرجاع الجلسة للهدف: {session['target']}[/bold green]")
        run_audit_for_target(session["target"], tools_db, session["intensity"], session["rate_limit"], engine, priv_mode=priv_mode, resume_data=session)
        return

    console.print("\n[bold yellow]━━━ إعدادات الفحص ━━━[/bold yellow]")
    intensity = Prompt.ask("عمق التدقيق ([1] استطلاع سريع / [2] تدقيق شامل ومتعمق)", choices=["1", "2"], default="2")
    rate_limit = Prompt.ask("سرعة الطلبات ([1] هادئ / [2] متوازن / [3] سريع)", choices=["1", "2", "3"], default="2")

    if mode == "1":
        while True:
            target = Prompt.ask("\n[bold green]أدخل عنوان IP أو رابط الهدف (أو اكتب 0 للخروج)[/bold green]").strip()
            if target in ("0", "exit", "quit"):
                return
            if not target:
                continue
            p_check = PlannerValidator(target, priv_mode=priv_mode)
            if not p_check.is_valid:
                for e in p_check.validation_errors:
                    console.print(f"[bold red]✘ {e} — حاول مجدداً.[/bold red]")
                continue
            if not p_check.is_local_scope():
                if not Confirm.ask("[bold red]تنبيه: الهدف خارج النطاق المحلي، هل تؤكد امتلاكك تصريحاً بفحصه؟[/bold red]"):
                    return
            run_audit_for_target(p_check.raw_target, tools_db, intensity, rate_limit, engine, priv_mode=priv_mode)
            break

    elif mode == "2":
        raw_input = Prompt.ask("\n[bold green]أدخل مسار ملف الأهداف (مثل targets.txt) أو قائمة أهداف مفصولة بفاصلة[/bold green]").strip()
        targets = []
        if os.path.isfile(raw_input):
            with open(raw_input, "r", encoding="utf-8") as f:
                targets = [line.strip() for line in f if line.strip()]
        else:
            targets = [t.strip() for t in raw_input.split(",") if t.strip()]

        if targets:
            if not Confirm.ask(f"[bold red]سيتم فحص ({len(targets)}) هدف. هل تؤكد امتلاكك تصريحاً كاملاً لهذا النطاق؟[/bold red]"):
                return
            folder_name = f"AutoKali_Batch_{datetime.now().strftime('%Y%m%d_%H%M')}"
            for idx, t in enumerate(targets, 1):
                console.print(f"\n[bold bg_blue] الهدف {idx} من {len(targets)}: {t} [/bold bg_blue]")
                run_audit_for_target(t, tools_db, intensity, rate_limit, engine, priv_mode=priv_mode, folder_name=folder_name)

if __name__ == "__main__":
    main()
