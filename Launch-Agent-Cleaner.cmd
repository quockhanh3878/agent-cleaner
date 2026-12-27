@echo off
setlocal
cd /d "%~dp0"
py -3 -X utf8 -B agent_cleaner.py gui
if errorlevel 1 (
  echo.
  echo Khong mo duoc GUI. Can Python 3.10+ co Tkinter.
  pause
)
endlocal
