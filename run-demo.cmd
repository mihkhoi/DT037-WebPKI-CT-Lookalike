@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Khong tim thay moi truong Python. Xem README.md de cai dat.
  exit /b 1
)
echo Mo trinh duyet tai http://127.0.0.1:8037
echo Ctrl+C de dung. Du lieu thi nghiem khong bi sua.
".venv\Scripts\python.exe" -X utf8 15_review_ui.py
