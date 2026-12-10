$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
python .\backend\demo_seed.py
& .\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001 --reload
