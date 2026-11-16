"""Render relatorio.html to relatorio.pdf with headless Chrome/Chromium."""
import shutil
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
candidates = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              "/Applications/Chromium.app/Contents/MacOS/Chromium",
              shutil.which("google-chrome") or "", shutil.which("chromium") or "",
              shutil.which("chromium-browser") or ""]
chrome = next((c for c in candidates if c and Path(c).exists()), None)
if not chrome:
    sys.exit("Chrome/Chromium not found: open relatorio.html in a browser and print to PDF (A4).")
subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                f"--print-to-pdf={here / 'relatorio.pdf'}", (here / "relatorio.html").as_uri()],
               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(here / "relatorio.pdf")
