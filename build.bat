@echo off
rem SPDX-License-Identifier: MIT - Copyright (c) 2026-2027 DreamerMist
rem MemToolShell - https://github.com/DreamerMist-gif/MemToolShell
rem Build MemToolShell.exe (64-bit, zero third-party deps) with the real memory backend.
setlocal
cd /d "%~dp0"
x86_64-w64-mingw32-gcc -std=gnu11 -O2 -Wall -Wextra -municode -mwindows -static -static-libgcc ^
    main_win32.c config_store.c mem_backend_real.c -o MemToolShell.exe ^
    -lcomdlg32 -lgdi32 -luser32 -lcomctl32 -ladvapi32 -lshell32 -lole32
if errorlevel 1 (
    echo BUILD FAILED
    exit /b 1
)
echo BUILD OK: MemToolShell.exe
endlocal