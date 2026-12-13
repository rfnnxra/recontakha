#!/usr/bin/env python3
"""
Mini Research PoC: Automated Reconnaissance Pipeline (Subfinder -> ffuf -> Nmap)
Output: Ringkasan eksplisit (tampilkan temuan atau "Tidak ada") + file JSON AI-Ready.
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from urllib.parse import urlparse


def extract_host(target_input: str) -> tuple[str, str]:
    raw = target_input.strip()
    if not raw.startswith(("http://", "https://")):
        url = f"https://{raw}"
    else:
        url = raw
    parsed = urlparse(url)
    host = parsed.hostname or raw
    return host, f"{parsed.scheme}://{parsed.netloc}"


def is_allowed_scope(host: str) -> bool:
    if host.endswith((".web-security-academy.net", ".thm", ".local", ".test")) or host == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        return False


def is_portswigger_lab(host: str) -> bool:
    return host.endswith(".web-security-academy.net")


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def run_command(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Timeout setelah {timeout} detik."
    except FileNotFoundError:
        return -2, "", f"Perkakas '{cmd[0]}' tidak ditemukan."


def run_subfinder(host: str) -> dict:
    if is_ip_address(host):
        return {
            "status": "skipped",
            "summary": "Tidak ada (target berupa IP tunggal)",
            "subdomains": [],
        }

    if not shutil.which("subfinder"):
        return {
            "status": "error",
            "summary": "Tidak ada (tool subfinder belum terpasang)",
            "subdomains": [],
        }

    code, out, err = run_command(["subfinder", "-d", host, "-silent"], timeout=60)
    if code != 0:
        return {
            "status": "error",
            "summary": f"Tidak ada (gagal: {err.strip()})",
            "subdomains": [],
        }

    subdomains = sorted({line.strip() for line in out.splitlines() if line.strip()})
    summary = ", ".join(subdomains) if subdomains else "Tidak ada"
    return {
        "status": "success",
        "summary": summary,
        "subdomains": subdomains,
    }


def get_light_wordlist() -> str:
    common_paths = [
        "admin", "login", "logout", "my-account", "register", "dashboard",
        "api", "uploads", "images", "files", "backup", "config", "secret",
        "robots.txt", "sitemap.xml", ".git/config", "resources", "static",
        "filter", "product", "cart", "checkout", "post", "comment", "search"
    ]
    tmp = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt")
    tmp.write("\n".join(common_paths) + "\n")
    tmp.close()
    return tmp.name


def run_ffuf(base_url: str) -> dict:
    if not shutil.which("ffuf"):
        return {
            "status": "error",
            "summary": "Tidak ada (tool ffuf belum terpasang)",
            "endpoints": [],
        }

    wordlist_path = get_light_wordlist()
    tmp_json = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
    tmp_json.close()

    try:
        cmd = [
            "ffuf",
            "-u", f"{base_url}/FUZZ",
            "-w", wordlist_path,
            "-mc", "200,204,301,302,307,401,403",
            "-t", "5",
            "-rate", "10",
            "-maxtime", "45",
            "-o", tmp_json.name,
            "-of", "json",
            "-s",
        ]
        code, _, err = run_command(cmd, timeout=60)

        endpoints = []
        if os.path.isfile(tmp_json.name) and os.path.getsize(tmp_json.name) > 0:
            with open(tmp_json.name, "r", encoding="utf-8") as f:
                raw_data = json.load(f)
                for item in raw_data.get("results", []):
                    path = f"/{item.get('input', {}).get('FUZZ', '')}"
                    status = item.get("status")
                    endpoints.append({
                        "path": path,
                        "status_code": status,
                        "length": item.get("length"),
                    })

        if code != 0 and not endpoints:
            return {
                "status": "error",
                "summary": f"Tidak ada (gagal: {err.strip()})",
                "endpoints": [],
            }

        if endpoints:
            summary = ", ".join(f"{e['path']} [{e['status_code']}]" for e in endpoints)
        else:
            summary = "Tidak ada"

        return {
            "status": "success",
            "summary": summary,
            "endpoints": endpoints,
        }
    finally:
        if os.path.isfile(tmp_json.name):
            os.remove(tmp_json.name)
        if os.path.isfile(wordlist_path):
            os.remove(wordlist_path)


def run_nmap(host: str) -> dict:
    if not shutil.which("nmap"):
        return {
            "status": "error",
            "summary": "Tidak ada (tool nmap belum terpasang)",
            "open_ports": [],
        }

    if is_portswigger_lab(host):
        cmd = ["nmap", "-Pn", "-sT", "-sV", "-p", "80,443", host]
    else:
        cmd = ["nmap", "-sV", "--top-ports", "100", "-T4", host]

    code, out, err = run_command(cmd, timeout=90)
    if code != 0:
        return {
            "status": "error",
            "summary": f"Tidak ada (gagal: {err.strip()})",
            "open_ports": [],
        }

    open_ports = []
    pattern = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$")
    for line in out.splitlines():
        match = pattern.match(line.strip())
        if match:
            port_num = int(match.group(1))
            proto = match.group(2)
            service = match.group(3)
            version = match.group(4).strip() or "unknown"
            open_ports.append({
                "port": port_num,
                "protocol": proto,
                "service": service,
                "version": version,
            })

    if open_ports:
        summary = ", ".join(
            f"{p['port']}/{p['protocol']} ({p['service']} - {p['version']})"
            for p in open_ports
        )
    else:
        summary = "Tidak ada"

    return {
        "status": "success",
        "summary": summary,
        "open_ports": open_ports,
    }


def main():
    if len(sys.argv) != 2:
        print("Penggunaan: python3 recontakha.py <url_lab>")
        sys.exit(1)

    target_input = sys.argv[1]
    host, base_url = extract_host(target_input)

    if not is_allowed_scope(host):
        print("[!] DITOLAK (Scope Guard): Hanya mengizinkan lab *.web-security-academy.net atau jaringan lab lokal.")
        sys.exit(1)

    start_time = time.time()
    print(f"[*] Memindai target: {base_url}\n")

    print("[1/3] Menjalankan Subfinder...")
    res_subfinder = run_subfinder(host)

    print("[2/3] Menjalankan ffuf...")
    res_ffuf = run_ffuf(base_url)

    print("[3/3] Menjalankan Nmap...")
    res_nmap = run_nmap(host)

    elapsed = round(time.time() - start_time, 2)

    # Ringkasan teks yang langsung mudah dibaca
    ringkasan_teks = (
        "==================================================\n"
        "           HASIL PEMINDAIAN RECONNAISSANCE        \n"
        "==================================================\n"
        f"Target      : {base_url}\n"
        f"Waktu Scan  : {elapsed} detik\n"
        "--------------------------------------------------\n"
        f"1. Subfinder (Subdomain) : {res_subfinder['summary']}\n"
        f"2. ffuf (Direktori)      : {res_ffuf['summary']}\n"
        f"3. Nmap (Port Terbuka)   : {res_nmap['summary']}\n"
        "=================================================="
    )

    print("\n" + ringkasan_teks)

    # Simpan ke file TXT (mudah dibaca manusia) & JSON (siap diolah AI)
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", host[:32])
    txt_file = f"hasil_recon_{safe_name}.txt"
    json_file = f"hasil_recon_{safe_name}.json"

    with open(txt_file, "w", encoding="utf-8") as f:
        f.write(ringkasan_teks + "\n")

    report_json = {
        "metadata": {
            "target": base_url,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "duration_seconds": elapsed,
        },
        "summary": {
            "subfinder": res_subfinder["summary"],
            "ffuf": res_ffuf["summary"],
            "nmap": res_nmap["summary"],
        },
        "details": {
            "subfinder": res_subfinder,
            "ffuf": res_ffuf,
            "nmap": res_nmap,
        },
    }

    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(report_json, f, indent=2, ensure_ascii=False)

    print(f"\n[✓] Laporan teks tersimpan di : {txt_file}")
    print(f"[✓] Laporan JSON tersimpan di : {json_file}")


if __name__ == "__main__":
    main()