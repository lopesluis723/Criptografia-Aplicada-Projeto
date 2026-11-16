import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("SIREN_SCRYPT_N", str(2 ** 12))  # fast key stores in tests
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
