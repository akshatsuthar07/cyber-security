import os
import hashlib
import sqlite3
import shutil
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timedelta


# ---------------- FILE HASH ----------------
def get_hashes(file):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(file, "rb") as f:
        while data := f.read(4096):
            md5.update(data)
            sha1.update(data)
            sha256.update(data)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


# ---------------- FILE ANALYSIS ----------------
def analyze_file(path):
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    size = os.path.getsize(path)
    md5, sha1, sha256 = get_hashes(path)

    with open(path, "rb") as f:
        magic = f.read(8).hex().upper()

    types = {
        "25504446": "PDF", "FFD8FF": "JPEG", "89504E47": "PNG",
        "504B0304": "ZIP", "4D5A": "Windows EXE"
    }
    file_type = next((v for k, v in types.items() if magic.startswith(k)), "Unknown")
    suspicious = ext in [".exe", ".bat", ".cmd", ".vbs", ".js", ".scr"]

    return f"""
{'=' * 55}
DIGITAL FORENSICS REPORT
{'=' * 55}

FILE INFORMATION
{'-' * 55}
Name: {name}
Extension: {ext}
Size: {size} bytes
Path: {path}

TIMELINE
{'-' * 55}
Created:  {datetime.fromtimestamp(os.path.getctime(path))}
Modified: {datetime.fromtimestamp(os.path.getmtime(path))}
Accessed: {datetime.fromtimestamp(os.path.getatime(path))}

HASH ANALYSIS
{'-' * 55}
MD5:    {md5}
SHA1:   {sha1}
SHA256: {sha256}

FILE SIGNATURE
{'-' * 55}
Magic Bytes: {magic}
Detected Type: {file_type}

SUSPICIOUS FILE CHECK
{'-' * 55}
Executable/Script: {'YES' if suspicious else 'NO'}
Hidden File: {'YES' if name.startswith('.') else 'NO'}

{'=' * 55}
Investigation Completed
{'=' * 55}
"""


# ---------------- CHROME HISTORY ----------------
def find_history():
    base = os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "Local",
                         "Google", "Chrome", "User Data")
    for profile in ["Default"] + [f"Profile {i}" for i in range(1, 21)]:
        path = os.path.join(base, profile, "History")
        if os.path.isfile(path):
            return path
    return None


def browser_forensics():
    original = find_history()
    if not original:
        return "Chrome History was not found on this computer."

    folder = tempfile.mkdtemp()
    copy = os.path.join(folder, "History")

    try:
        shutil.copy2(original, copy)
        db = sqlite3.connect(copy)
        cur = db.cursor()
        cur.execute("SELECT url,title,visit_count,last_visit_time FROM urls "
                    "ORDER BY last_visit_time DESC")
        rows = cur.fetchall()

        report = f"""
{'=' * 55}
BROWSER FORENSICS REPORT
{'=' * 55}

Chrome History Found:
{original}

Total Records: {len(rows)}

TOP VISITED DOMAINS
{'-' * 55}
"""
        domains = {}
        for url, title, visits, time in rows:
            domain = urlparse(url).netloc.replace("www.", "")
            if domain:
                domains[domain] = domains.get(domain, 0) + (visits or 0)

        for i, item in enumerate(
            sorted(domains.items(), key=lambda x: x[1], reverse=True)[:10], 1
        ):
            report += f"{i}. {item[0]} - {item[1]} visits\n"

        report += f"\nGOOGLE SEARCHES\n{'-' * 55}\n"
        searches = []
        for url, title, visits, time in rows:
            if "google.com/search" in url:
                q = parse_qs(urlparse(url).query).get("q")
                if q and q[0] not in searches:
                    searches.append(q[0])
                if len(searches) == 10:
                    break
        for i, search in enumerate(searches, 1):
            report += f"{i}. {search}\n"

        report += f"\nRECENT HISTORY\n{'-' * 55}\n"
        for i, (url, title, visits, time) in enumerate(rows[:15], 1):
            try:
                date = datetime(1601, 1, 1) + timedelta(microseconds=time)
            except Exception:
                date = "Unknown"
            report += f"\n{i}. {title}\nURL: {url}\nVisits: {visits}\nTime: {date}\n"

        db.close()
        return report

    except Exception as e:
        return "Browser analysis error: " + str(e)
    finally:
        try:
            shutil.rmtree(folder)
        except Exception:
            pass


# ---------------- GUI ----------------
def file_analysis():
    path = filedialog.askopenfilename()
    if not path:
        return
    try:
        result = analyze_file(path)
        output.delete("1.0", tk.END)
        output.insert("1.0", result)
    except Exception as e:
        messagebox.showerror("Error", str(e))


def browser_analysis():
    output.delete("1.0", tk.END)
    output.insert("1.0", "Finding Chrome History...\n")
    window.update()
    result = browser_forensics()
    output.delete("1.0", tk.END)
    output.insert("1.0", result)


def save_report():
    text = output.get("1.0", tk.END)
    if not text.strip():
        return
    path = filedialog.asksaveasfilename(defaultextension=".txt",
                                         filetypes=[("Text File", "*.txt")])
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        messagebox.showinfo("Saved", "Report saved successfully.")


window = tk.Tk()
window.title("Digital Forensics Investigation Toolkit")
window.geometry("900x600")

ttk.Label(window, text="DIGITAL FORENSICS INVESTIGATION TOOLKIT",
          font=("Arial", 18, "bold")).pack(pady=15)

buttons = ttk.Frame(window)
buttons.pack(pady=10)
ttk.Button(buttons, text="File Analysis", command=file_analysis).pack(side="left", padx=5)
ttk.Button(buttons, text="Browser Forensics", command=browser_analysis).pack(side="left", padx=5)
ttk.Button(buttons, text="Save Report", command=save_report).pack(side="left", padx=5)

output = tk.Text(window, font=("Consolas", 10))
output.pack(fill="both", expand=True, padx=15, pady=10)

window.mainloop()