import os
import subprocess
import json
from rich.console import Console
from rich.progress import track

console = Console()

DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")

SECURITY_KEYWORDS = [
    "nmap", "masscan", "curl", "whatweb", "dig", "whois", "nikto", "gobuster",
    "ffuf", "feroxbuster", "wpscan", "nuclei", "enum4linux", "smbclient",
    "sslscan", "testssl", "hydra", "sqlmap", "subfinder", "amass", "assetfinder",
    "dirb", "dirsearch", "dnsenum", "dnsrecon", "fierce", "theharvester",
    "wafw00f", "arachni", "commix", "dalfox", "joomscan", "droopescan",
    "crackmapexec", "netexec", "impacket", "responder", "john", "hashcat",
    "tcpdump", "tshark", "arp-scan", "netdiscover", "searchsploit"
]

def scan_system_tools():
    bin_dirs = ["/usr/bin", "/usr/local/bin", "/bin", "/sbin", "/usr/sbin"]
    found_tools = {}
    for b_dir in bin_dirs:
        if not os.path.exists(b_dir):
            continue
        for item in os.listdir(b_dir):
            full_path = os.path.join(b_dir, item)
            if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
                if any(kw in item.lower() for kw in SECURITY_KEYWORDS):
                    found_tools[item] = full_path
    return found_tools

def extract_manual(tool_name):
    for flag in ["--help", "-h", "help"]:
        try:
            res = subprocess.run([tool_name, flag], capture_output=True, text=True, timeout=4)
            output = res.stdout if len(res.stdout) > len(res.stderr) else res.stderr
            if output and len(output.strip()) > 30:
                return output.strip()[:6000]
        except Exception:
            continue
    return "أداة فحص قياسية. استخدم الخيارات المعروفة لها."

def main():
    console.print("[bold cyan]جاري المسح التلقائي لمجلدات النظام واكتشاف أدوات كالي لينكس...[/bold cyan]")
    discovered = scan_system_tools()
    tools_db = {}
    for tool_name, path in track(discovered.items(), description="قراءة كتيبات الأوامر..."):
        manual = extract_manual(tool_name)
        summary = " ".join(manual.splitlines()[:3])[:180]
        tools_db[tool_name] = {
            "path": path,
            "summary": summary,
            "manual": manual
        }
    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump(tools_db, f, ensure_ascii=False, indent=4)
    console.print(f"\n[bold green]✔ تم بنجاح! اكتشف النظام وفهرس ({len(tools_db)}) أداة أمنية في {DB_PATH}[/bold green]")

if __name__ == "__main__":
    main()
