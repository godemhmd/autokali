import re
import os
import json
import subprocess
from rich.console import Console
from rich.progress import track

console = Console()
DB_PATH = os.path.join(os.path.expanduser("~"), ".kali_auto_db.json")

CATEGORIES_KEYWORDS = {
    "1_Network_and_Ports": ["nmap", "masscan", "netdiscover", "arp", "ping", "traceroute", "hping", "unicornscan", "port", "network", "tcp", "udp", "scan"],
    "2_Web_Auditing": ["http", "web", "url", "dirb", "gobuster", "ffuf", "feroxbuster", "nikto", "wpscan", "whatweb", "sqlmap", "dalfox", "xss", "waf", "cms", "joomscan", "curl"],
    "3_OSINT_and_DNS": ["dns", "whois", "dig", "subfinder", "amass", "assetfinder", "harvester", "recon", "osint", "subdomain", "fierce", "dnsenum", "dnsrecon"],
    "4_Vuln_and_Exploit": ["vuln", "exploit", "cve", "nuclei", "searchsploit", "msf", "commix", "xsstrike", "template"],
    "5_SMB_and_Internal": ["smb", "enum4linux", "netexec", "crackmapexec", "ldap", "kerberos", "rpc", "nbtscan", "responder", "active directory", "snmp"],
    "6_SSL_and_Crypto": ["ssl", "tls", "cert", "testssl", "sslscan", "sslyze", "cipher", "crypto", "hashid", "hash-identifier"],
    "7_Auth_and_Wireless": ["hydra", "medusa", "john", "hashcat", "wifi", "wireless", "aircrack", "wifite", "reaver", "password", "brute", "wordlists", "cewl", "crunch"]
}

def classify_tool(name, summary):
    text = f"{name} {summary}".lower()
    for cat, keywords in CATEGORIES_KEYWORDS.items():
        if any(kw in text for kw in keywords):
            return cat
    return "8_General_Security_Tools"

def get_tool_help(tool_name):
    for flag in ["--help", "-h"]:
        try:
            res = subprocess.run(
                [tool_name, flag],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2,
                start_new_session=True
            )
            output = res.stdout if res.stdout else res.stderr
            if output and len(output.strip()) > 30:
                return output[:3500]
        except Exception:
            continue
    return None

def index_kali_tools():
    console.print("[bold cyan]🔍 جاري مسح وتصنيف جميع أدوات كالي لينكس إلى مجالات تخصصية...[/bold cyan]")
    search_paths = ["/usr/bin", "/usr/local/bin", "/usr/sbin"]
    excluded = {
        "ls", "cp", "mv", "rm", "cat", "echo", "bash", "sh", "zsh", "python", "python3",
        "apt", "apt-get", "dpkg", "systemctl", "sudo", "su", "autokali", "autokali-index",
        "creddump7", "cachedump", "lsadump", "pwdump", "msfconsole", "msfdb", "setoolkit",
        "wireshark", "burpsuite", "zaproxy", "maltego", "armitage", "ettercap", "kismet",
        "vim", "nano", "less", "more", "man", "top", "htop", "tmux", "screen", "ssh", "ftp"
    }
    
    candidates = []
    for path in search_paths:
        if os.path.exists(path):
            for item in os.listdir(path):
                full_path = os.path.join(path, item)
                if os.path.isfile(full_path) and os.access(full_path, os.X_OK) and item not in excluded:
                    candidates.append(item)

    candidates = sorted(list(set(candidates)))
    tools_db = {}

    for tool in track(candidates, description="[green]فهرسة وتصنيف الأدوات...[/green]"):
        help_text = get_tool_help(tool)
        if help_text:
            lines = [l.strip() for l in help_text.splitlines() if l.strip()]
            summary = lines[0][:140] if lines else f"أداة {tool}"
            category = classify_tool(tool, help_text[:600])
            tools_db[tool] = {
                "category": category,
                "summary": summary,
                "manual": help_text
            }

    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump(tools_db, f, ensure_ascii=False, indent=4)

    console.print(f"[bold green]✔ تم فهرسة وتصنيف ({len(tools_db)}) أداة بالكامل في {DB_PATH}![/bold green]")

def main():
    index_kali_tools()

if __name__ == "__main__":
    main()
