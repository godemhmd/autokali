import re
import os
import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn

console = Console()
DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")

SECURITY_TOOLS_CATALOG = {
    "1_Network_and_Ports": [
        "nmap", "masscan", "netdiscover", "arp-scan", "traceroute", "hping3", "unicornscan", "rustscan", "naabu", "fping"
    ],
    "2_Web_Auditing": [
        "whatweb", "nikto", "gobuster", "ffuf", "dirb", "dirsearch", "feroxbuster", "wpscan", "joomscan",
        "sqlmap", "wafw00f", "dalfox", "xsstrike", "httpx", "katana", "arjun", "wfuzz"
    ],
    "3_OSINT_and_DNS": [
        "whois", "dig", "host", "nslookup", "subfinder", "amass", "assetfinder", "theHarvester",
        "dnsenum", "dnsrecon", "fierce", "recon-ng", "sherlock", "sublist3r"
    ],
    "4_Vuln_and_Exploit": [
        "nuclei", "searchsploit", "commix", "nikto", "jaeles", "vulnx"
    ],
    "5_SMB_and_Internal": [
        "enum4linux", "enum4linux-ng", "nbtscan", "smbclient", "smbmap", "rpcclient",
        "netexec", "crackmapexec", "snmpwalk", "onesixtyone", "ldapsearch", "evil-winrm"
    ],
    "6_SSL_and_Crypto": [
        "sslscan", "sslyze", "testssl", "testssl.sh", "hashid", "hash-identifier", "openssl"
    ],
    "7_Auth_and_Wireless": [
        "hydra", "medusa", "ncrack", "john", "hashcat", "cewl", "crunch", "aircrack-ng", "wifite", "reaver", "bully"
    ]
}

SAFE_ENV = {
    **os.environ,
    "DISPLAY": "",
    "WAYLAND_DISPLAY": "",
    "XAUTHORITY": "/dev/null",
    "DBUS_SESSION_BUS_ADDRESS": "",
    "DEBIAN_FRONTEND": "noninteractive",
    "SUDO_ASKPASS": "/bin/false",
    "SSH_ASKPASS": "/bin/false",
    "GIT_ASKPASS": "/bin/false",
    "TERM": "dumb"
}

def extract_flags(help_text):
    flags = re.findall(r"(?:^|\s)(--?[a-zA-Z0-9][a-zA-Z0-9_-]*)", help_text)
    seen = []
    for f in flags:
        if f not in seen and len(f) <= 25:
            seen.append(f)
    return seen[:35]

def get_tool_help(full_path):
    for flag in ["--help", "-h"]:
        try:
            res = subprocess.run(
                [full_path, flag],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2,
                start_new_session=True,
                cwd="/tmp",
                env=SAFE_ENV
            )
            output = res.stdout if res.stdout else res.stderr
            if output and len(output.strip()) > 30:
                return output[:3500]
        except Exception:
            continue
    return None

def process_single_tool(tool, category, full_path, cached_entry):
    try:
        st = os.stat(full_path)
        mtime, size = st.st_mtime, st.st_size
    except OSError:
        return tool, None, False

    if (
        cached_entry
        and cached_entry.get("path") == full_path
        and cached_entry.get("mtime") == mtime
        and cached_entry.get("size") == size
        and cached_entry.get("category") == category
    ):
        return tool, cached_entry, True

    help_text = get_tool_help(full_path)
    if not help_text:
        help_text = f"أداة {tool} المصنفة ضمن {category}"

    lines = [l.strip() for l in help_text.splitlines() if l.strip()]
    summary = lines[0][:140] if lines else f"أداة {tool}"
    entry = {
        "path": full_path,
        "mtime": mtime,
        "size": size,
        "category": category,
        "summary": summary,
        "flags": extract_flags(help_text),
        "manual": help_text
    }
    return tool, entry, False

def index_kali_tools():
    console.print("[bold cyan]⚡ جاري الفهرسة المتوازية (6 خيوط) والتحديث التفاضلي لأدوات الأمن السيبراني المعتمدة...[/bold cyan]")
    existing_db = {}
    if os.path.exists(DB_PATH):
        try:
            with open(DB_PATH, "r", encoding="utf-8") as f:
                existing_db = json.load(f)
        except Exception:
            existing_db = {}

    extra_path = os.pathsep.join([os.environ.get("PATH", ""), "/usr/sbin", "/sbin", "/usr/local/sbin"])
    candidates = []
    seen_tools = set()

    for category, tools in SECURITY_TOOLS_CATALOG.items():
        for tool in tools:
            if tool in seen_tools:
                continue
            full_path = shutil.which(tool, path=extra_path)
            if full_path and os.path.isfile(full_path):
                seen_tools.add(tool)
                candidates.append((tool, category, full_path))

    tools_db = {}
    reused_count = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold green]{task.description}[/bold green]"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console
    ) as progress:
        task_id = progress.add_task("فهرسة الأدوات الأمنية بالتوازي (6 Threads)...", total=len(candidates))
        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = {
                executor.submit(process_single_tool, tool, category, full_path, existing_db.get(tool)): tool
                for tool, category, full_path in candidates
            }
            for future in as_completed(futures):
                tool, entry, was_cached = future.result()
                if entry:
                    tools_db[tool] = entry
                    if was_cached:
                        reused_count += 1
                progress.advance(task_id)

    sorted_db = {tool: tools_db[tool] for tool, _, _ in candidates if tool in tools_db}

    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump(sorted_db, f, ensure_ascii=False, indent=4)

    console.print(
        f"[bold green]✔ تم فهرسة ({len(sorted_db)}) أداة أمنية معتمدة بأمان وسرعة فائقة! "
        f"(منها {reused_count} أداة محدّثة تفاضلياً)[/bold green]"
    )

def main():
    index_kali_tools()

if __name__ == "__main__":
    main()
