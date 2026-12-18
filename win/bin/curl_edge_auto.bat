@echo off
setlocal
set "helper=%~dp0curl_edge_auto.py"
if not exist "%helper%" set "helper=%~dp0..\..\scripts\curl_edge_auto.py"
if defined CURL_EDGE_AUTO_PYTHON goto configured
where py >nul 2>nul
if not errorlevel 1 goto launcher
where python >nul 2>nul
if not errorlevel 1 goto python
>&2 echo [edge-auto] Python unavailable; fallback edge159
"%~dp0curl-impersonate.exe" --disable --impersonate edge159 --compressed %*
exit /b %errorlevel%
:configured
"%CURL_EDGE_AUTO_PYTHON%" "%helper%" --edge-auto-curl "%~dp0curl-impersonate.exe" %*
exit /b %errorlevel%
:launcher
py -3 "%helper%" --edge-auto-curl "%~dp0curl-impersonate.exe" %*
exit /b %errorlevel%
:python
python "%helper%" --edge-auto-curl "%~dp0curl-impersonate.exe" %*
exit /b %errorlevel%
