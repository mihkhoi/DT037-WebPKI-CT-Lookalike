@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Khong tim thay Python cua du an trong .venv.
  exit /b 1
)
".venv\Scripts\python.exe" -X utf8 09_compare_unicode.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -X utf8 10_evaluate_references.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -X utf8 11_analyze_reference_errors.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -X utf8 12_export_presentation_assets.py
if errorlevel 1 exit /b 1
echo Da xong. Xem outputs\for_presentation\latest.json de mo goi hinh va bang moi.
