# PassGuard

PassGuard is a beginner-friendly command-line password strength checker built with Python. It scores passwords using length and character variety, checks against a local common-password list, and provides improvement tips.

## Run

Desktop UI (Windows, macOS, or Linux):

```bash
python passguard.py --gui
```

Command line (Windows):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python passguard.py
```

macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python passguard.py
```

No external packages are required. Password input is hidden and is not stored or printed.

## Test

```bash
python -m unittest -v
```
