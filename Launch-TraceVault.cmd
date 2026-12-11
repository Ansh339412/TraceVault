@echo off
set "OPENSSL_DIR=C:\Program Files\OpenSSL-Win64"
set "OPENSSL_LIB_DIR=C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD"
set "OPENSSL_INCLUDE_DIR=C:\Program Files\OpenSSL-Win64\include"
set "PATH=%USERPROFILE%\.cargo\bin;C:\Program Files\OpenSSL-Win64\bin;%PATH%"
cd /d "%~dp0"
npm.cmd run tauri dev
pause
