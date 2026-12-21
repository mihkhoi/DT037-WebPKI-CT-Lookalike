@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" exit /b 1
".venv\Scripts\python.exe" -X utf8 -m unittest discover -s tests -v > outputs\latest-tests.log 2>&1
set "TEST_RESULT=%ERRORLEVEL%"
type outputs\latest-tests.log
if not "%TEST_RESULT%"=="0" exit /b 1
".venv\Scripts\python.exe" -X utf8 16_evaluate_ct_reviews.py
if errorlevel 1 exit /b 1
if exist "outputs\prospective_evaluation\latest.json" (
  ".venv\Scripts\python.exe" -X utf8 16_evaluate_ct_reviews.py --prospective
  if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -X utf8 17_reproduce_paper.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -X utf8 18_measure_operations.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -X utf8 12_export_presentation_assets.py
if errorlevel 1 exit /b 1
echo Da kiem tra. Xem docs\START_HERE.md de chay demo va doc ket qua.
