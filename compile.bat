@echo off
REM Скрипт компиляции checksums.dpr для Delphi XE8

set DELPHI_ROOT=C:\Program Files (x86)\Embarcadero\Studio\16.0

if not exist "%DELPHI_ROOT%\bin\dcc32.exe" (
    echo Ошибка: Компилятор dcc32.exe не найден в %DELPHI_ROOT%\bin
    echo Пожалуйста, проверьте путь к установке Delphi XE8
    pause
    exit /b 1
)

echo Компиляция checksums.dpr...
"%DELPHI_ROOT%\bin\dcc32.exe" -CC -B checksums.dpr

if %ERRORLEVEL% EQU 0 (
    echo.
    echo Компиляция успешно завершена!
    echo Исполняемый файл: checksums.exe
) else (
    echo.
    echo Ошибка компиляции!
    echo.
    echo Если возникают ошибки "Unit not found", попробуйте:
    echo 1. Убедитесь, что Delphi XE8 установлен правильно
    echo 2. Запустите скрипт из командной строки Delphi (Start -^> Embarcadero RAD Studio -^> Command Prompt)
    echo 3. Или установите переменные окружения BDS, BDSLIB, BDSINCLUDE
)

pause

