import sys
import re
import os
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn

console = Console()
DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")

PRIORITY_TOOLS = [
    "nmap", "masscan", "netdiscover", "traceroute", "hping3",
    "whatweb", "nikto", "gobuster", "ffuf", "dirb", "feroxbuster", "wpscan", "sqlmap", "wafw00f", "dalfox",
    "whois", "dig", "subfinder", "amass", "assetfinder", "theHarvester", "dnsenum", "dnsrecon", "fierce",
    "nuclei", "searchsploit", "commix",
    "enum4linux", "enum4linux-ng", "nbtscan", "smbclient", "rpcclient", "snmpwalk", "onesixtyone",
    "sslscan", "sslyze", "testssl", "hashid",
    "hydra", "medusa", "john", "hashcat", "cewl", "crunch"
]

CATEGORIES_KEYWORDS = {
    "1_Network_and_Ports": ["nmap", "masscan", "netdiscover", "arp", "traceroute", "hping", "unicornscan", "port scan", "network scanner"],
    "2_Web_Auditing": ["dirb", "gobuster", "ffuf", "feroxbuster", "nikto", "wpscan", "whatweb", "sqlmap", "dalfox", "wafw00f", "joomscan", "web vulnerability", "directory brute"],
    "3_OSINT_and_DNS": ["whois", "dig", "subfinder", "amass", "assetfinder", "harvester", "osint", "subdomain", "fierce", "dnsenum", "dnsrecon"],
    "4_Vuln_and_Exploit": ["nuclei", "searchsploit", "commix", "xsstrike", "exploit-db", "vulnerability scanner"],
    "5_SMB_and_Internal": ["enum4linux", "netexec", "crackmapexec", "smbclient", "rpcclient", "nbtscan", "responder", "snmpwalk", "onesixtyone"],
    "6_SSL_and_Crypto": ["testssl", "sslscan", "sslyze", "hashid", "hash-identifier", "tls scan", "ssl cipher"],
    "7_Auth_and_Wireless": ["hydra", "medusa", "john", "hashcat", "aircrack", "wifite", "reaver", "cewl", "crunch", "password cracker"]
}

def classify_tool(name, summary):
    name_low = name.lower()
    for cat, keywords in CATEGORIES_KEYWORDS.items():
        if any(kw in name_low for kw in keywords):
            return cat
    text = f"{name_low} {summary}".lower()
    for cat, keywords in CATEGORIES_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return cat
    return None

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
                cwd="/tmp"
            )
            output = res.stdout if res.stdout else res.stderr
            if output and len(output.strip()) > 30:
                return output[:3500]
        except Exception:
            continue
    return None

def process_single_tool(tool, full_path, cached_entry):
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
        and cached_entry.get("category")
    ):
        return tool, cached_entry, True

    help_text = get_tool_help(full_path)
    if not help_text:
        return tool, None, False

    category = classify_tool(tool, help_text[:600])
    if not category:
        return tool, None, False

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
    console.print("[bold cyan]⚡ جاري الفهرسة المتوازية (6 خيوط) والتحديث التفاضلي لأدوات كالي الأمنية...[/bold cyan]")
    existing_db = {}
    if os.path.exists(DB_PATH):
        try:
            with open(DB_PATH, "r", encoding="utf-8") as f:
                existing_db = json.load(f)
        except Exception:
            existing_db = {}

    search_paths = ["/usr/bin", "/usr/local/bin", "/usr/sbin"]
    excluded_prefixes = (
        "FileCheck", "llvm", "clang", "gcc", "g++", "python", "perl", "ruby", "php",
        "tex", "mktex", "updmap", "fmtutil", "git", "dpkg", "apt", "systemd", "dbus", "xdg", "x86_64"
    )
    excluded = {
        "ls", "cp", "mv", "rm", "cat", "echo", "bash", "sh", "zsh", "sudo", "su",
        "autokali", "autokali-index", "msfconsole", "msfdb", "setoolkit",
        "wireshark", "burpsuite", "zaproxy", "maltego", "armitage", "ettercap", "kismet",
        "vim", "nano", "less", "more", "man", "top", "htop", "tmux", "screen", "ssh", "ftp", "mysql", "mysqldump"
    }

    found_paths = {}
    for path in search_paths:
        if os.path.exists(path):
            for item in os.listdir(path):
                if item not in found_paths and item not in excluded and not item.startswith(excluded_prefixes):
                    full_path = os.path.join(path, item)
                    if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
                        found_paths[item] = full_path

    ordered_candidates = [t for t in PRIORITY_TOOLS if t in found_paths] + sorted(
        [t for t in found_paths if t not in PRIORITY_TOOLS]
    )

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
        task_id = progress.add_task("فهرسة وتصنيف الأدوات بالتوازي (6 Threads)...", total=len(ordered_candidates))
        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = {
                executor.submit(process_single_tool, tool, found_paths[tool], existing_db.get(tool)): tool
                for tool in ordered_candidates
            }
            for future in as_completed(futures):
                tool, entry, was_cached = future.result()
                if entry:
                    tools_db[tool] = entry
                    if was_cached:
                        reused_count += 1
                progress.advance(task_id)

    sorted_db = {k: tools_db[k] for k in ordered_candidates if k in tools_db}

    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump(sorted_db, f, ensure_ascii=False, indent=4)

    console.print(
        f"[bold green]✔ تم فهرسة ({len(sorted_db)}) أداة أمنية بنجاح! "
        f"(منها {reused_count} أداة محدّثة تفاضلياً من الذاكرة المؤقتة)[/bold green]"
    )

def main():
    if os.geteuid() != 0:
        console.print("[bold yellow]🔐 مطلوب صلاحيات Root مرة واحدة لفهرسة أدوات النظام والأمن بسلاسة...[/bold yellow]")
        os.execvp("sudo", ["sudo", "-E", sys.executable, "-m", "autokali.indexer"])
    index_kali_tools()
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid and os.path.exists(DB_PATH):
        os.chown(DB_PATH, int(sudo_uid), int(sudo_gid))

if __name__ == "__main__":
    main()
