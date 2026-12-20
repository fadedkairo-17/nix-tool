@echo off
rem Nix Tool launcher for Windows.
where py >nul 2>nul
if not errorlevel 1 goto usepy
where python >nul 2>nul
if not errorlevel 1 goto usepython
echo nix-tool: Python 3.8 or newer is required. Install it from python.org or the Microsoft Store.
exit /b 127
:usepy
py -3 "%~dp0nix-tool.py" %*
exit /b %ERRORLEVEL%
:usepython
python "%~dp0nix-tool.py" %*
exit /b %ERRORLEVEL%
