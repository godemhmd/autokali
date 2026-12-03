import os
import json
import subprocess
import requests
import pyfiglet
from datetime import datetime
from rich.console import Console
from rich.panel import Panel

console = Console()

DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "qwen2.5-coder"

FORBIDDEN_PATTERNS = [";", "&&", "||", "|", "`", "\$", ">", "<", "rm ", "mkfs", "dd ", "chmod", "chown", "wget ", "curl -o", "mv ", "cp "]

def load_db():
    with open(DB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def show_banner(tools_count):
    console.clear()
    banner = pyfiglet.figlet_format("AUTO-KALI", font="slant")
    console.print(f"[bold red]{banner}[/bold red]")
    console.print(Panel.fit(
        f"[bold cyan]Fully Autonomous AI Security Auditor[/bold cyan]\n"
        f"[bold green]✔ وضع التشغيل التلقائي الآمن | الأدوات المفهرسة: {tools_count}[/bold green]",
        border_style="bright_blue"
    ))

def ask_ai(prompt):
    response = requests.post(OLLAMA_URL, json={
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "format": "json"
    })
    return json.loads(response.json()["response"])

def is_safe_to_autorun(cmd, valid_tools):
    cmd_lower = cmd.lower()
    if any(bad in cmd_lower for bad in FORBIDDEN_PATTERNS):
        return False, "تم اكتشاف رموز ربط أو أوامر تعديل نظام محظورة."
    parts = cmd.strip().split()
    if not parts or parts[0] not in valid_tools:
        return False, f"الأداة '{parts[0] if parts else ''}' غير مدرجة في قاعدة بيانات أدوات الفحص."
    return True, "آمن"

def execute_command_auto(cmd, valid_tools):
    safe, reason = is_safe_to_autorun(cmd, valid_tools)
    if not safe:
        return f"[حظر أمني تلقائي]: {reason}"
    with console.status(f"[bold yellow]⚡ جاري التنفيذ التلقائي: {cmd}[/bold yellow]", spinner="dots"):
        try:
            res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
            output = res.stdout if res.stdout else res.stderr
            return output[:4000] if output else "تم التنفيذ بنجاح بدون مخرجات نصية."
        except subprocess.TimeoutExpired:
            return "[تنبيه]: انتهت المهلة (300 ثانية). انتقل لأداة أسرع."
        except Exception as e:
            return f"خطأ أثناء التنفيذ: {str(e)}"

def decide_next_step(tools_db, target, history):
    tools_list_str = "\n".join([f"- {k}: {v['summary']}" for k, v in tools_db.items()])
    prompt_select = f"""
أنت وكيل تدقيق أمني مستقل تعمل داخل مختبر داخلي مصرح به على الهدف: {target}
سجل النتائج السابقة:
{history}

الأدوات المتوفرة في نظامك:
{tools_list_str}

بناءً على النتائج السابقة، اختر أداة واحدة فقط تناسب هذه اللحظة. إذا اكتملت المعلومات أو تأكدت الثغرات، ضع "done": true.
أجب بصيغة JSON فقط:
{{"tool": "اسم_الأداة", "reason": "سبب اختيار الأداة في هذا التوقيت", "done": false, "final_report": ""}}
"""
    res1 = ask_ai(prompt_select)
    if res1.get("done"):
        return res1

    chosen_tool = res1.get("tool", "").strip()
    if chosen_tool not in tools_db:
        return {"error": f"الأداة المختارة ({chosen_tool}) غير موجودة في القاعدة."}

    manual = tools_db[chosen_tool]["manual"]
    prompt_build = f"""
لقد اخترت أداة `{chosen_tool}` للسبب: {res1.get('reason')}
الهدف: {target}
سجل النتائج السابقة:
{history}

إليك الكتيب الكامل لجميع أوامر وخيارات `{chosen_tool}`:
====================
{manual}
====================

اقرأ الكتيب بدقة، واكتب الأمر الصحيح المناسب للحالة الحالية، واشرح الخيارات (Flags) التي استخدمتها.
ملاحظة: استخدم دائماً خيارات التشغيل الصامت/غير التفاعلي (مثل -silent أو --batch) وقوائم الكلمات الموجودة في /usr/share/wordlists/ إذا احتجت.
أجب بصيغة JSON فقط:
{{"command": "الأمر الكامل", "flags_info": "شرح الخيارات المستخدمة ولماذا"}}
"""
    res2 = ask_ai(prompt_build)
    return {
        "done": False,
        "tool": chosen_tool,
        "reason": res1.get("reason"),
        "command": res2.get("command", "").strip(),
        "flags_info": res2.get("flags_info", "")
    }

def save_report_to_desktop(target, steps_log, summary):
    desktop_path = os.path.join(os.path.expanduser("~"), "Desktop")
    if not os.path.exists(desktop_path):
        desktop_path = os.path.expanduser("~")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    clean_target = target.replace("http://", "").replace("https://", "").replace("/", "_").replace(":", "_")
    file_path = os.path.join(desktop_path, f"Security_Report_{clean_target}_{timestamp}.md")
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(f"# 🛡️ تقرير التدقيق الأمني المؤتمت\n")
        f.write(f"- **الهدف المفحوص:** `{target}`\n")
        f.write(f"- **تاريخ ووقت التقرير:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write("## 1. الملخص التنفيذي والتوصيات الأمنية\n")
        f.write(f"{summary}\n\n")
        f.write("---\n## 2. سجل الخطوات والأوامر المنفذة تلقائياً\n\n")
        for idx, item in enumerate(steps_log, 1):
            f.write(f"### الخطوة {idx}: أداة `{item['tool']}`\n")
            f.write(f"- **الأمر المنفذ:** `{item['command']}`\n")
            f.write(f"- **سبب الاستخدام:** {item['reason']}\n")
            f.write(f"- **شرح الخيارات (Flags):** {item['flags_info']}\n")
            f.write(f"```text\n{item['output']}\n```\n\n")
    console.print(Panel(
        f"[bold green]✔ تم حفظ التقرير النهائي بنجاح على سطح المكتب في المسار:[/bold green]\n"
        f"[bold white underline]{file_path}[/bold white underline]",
        border_style="green"
    ))

def main():
    try:
        tools_db = load_db()
    except FileNotFoundError:
        console.print("[bold red]يرجى تشغيل أمر (autokali-index) أولاً لفهرسة أدوات النظام![/bold red]")
        return

    show_banner(len(tools_db))
    target = console.input("\n[bold green]أدخل رابط أو IP الهدف في مختبرك الداخلي: [/bold green]").strip()
    if not target:
        return

    history = "بدء الفحص التلقائي. لا توجد نتائج سابقة.\n"
    executed_cmds = set()
    steps_log = []
    final_summary = "انتهت خطوات الفحص المحددة."

    for step in range(12):
        console.print(f"\n[bold magenta]━━━ المرحلة التلقائية {step + 1} ━━━[/bold magenta]")
        with console.status("[bold cyan]الوكيل يقرأ الكتيبات ويقرر الخطوة التالية...[/bold cyan]"):
            decision = decide_next_step(tools_db, target, history)

        if "error" in decision:
            console.print(f"[red]{decision['error']}[/red]")
            history += f"\nتنبيه: {decision['error']}. اختر من القائمة المتاحة فقط.\n"
            continue

        if decision.get("done"):
            final_summary = decision.get("final_report", "تم إكمال التدقيق بنجاح.")
            console.print("\n[bold green]★ اكتملت جميع مراحل الفحص التلقائي![/bold green]")
            break

        cmd = decision["command"]
        if cmd in executed_cmds:
            console.print(f"[yellow]⚠ منع التكرار التلقائي للأمر: {cmd}[/yellow]")
            history += f"\nتم تنفيذ '{cmd}' مسبقاً. انتقل لأداة أو مرحلة جديدة.\n"
            continue

        console.print(Panel(
            f"[bold cyan]الأداة:[/bold cyan] {decision['tool']}\n"
            f"[bold yellow]التوقيت والسبب:[/bold yellow] {decision['reason']}\n"
            f"[bold white]شرح الخيارات:[/bold white] {decision['flags_info']}\n"
            f"[bold green]الأمر المعتمد:[/bold green] [white on black] {cmd} [/white on black]",
            title="[bold blue]قرار الوكيل الذكي[/bold blue]",
            border_style="blue"
        ))

        executed_cmds.add(cmd)
        output = execute_command_auto(cmd, tools_db.keys())
        console.print(f"[dim]{output[:350]}...[/dim]")

        history += f"\nالأداة: {decision['tool']}\nالأمر: {cmd}\nالنتيجة:\n{output}\n"
        steps_log.append({
            "tool": decision["tool"],
            "command": cmd,
            "reason": decision["reason"],
            "flags_info": decision["flags_info"],
            "output": output
        })

    save_report_to_desktop(target, steps_log, final_summary)

if __name__ == "__main__":
    main()
