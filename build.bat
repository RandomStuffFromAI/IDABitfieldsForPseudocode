@echo off
setlocal

set "PROJECT_NAME=IDABitfieldsForPseudocode"
set "ROOT=%~dp0."
set "BUILD_DIR=%ROOT%\build"
set "OUT_DIR=%ROOT%\out\%PROJECT_NAME%"

if "%IDASDK%"=="" (
  echo IDASDK is not set. Set it to the IDA SDK root and run this script again.
  exit /b 1
)

cmake -S "%ROOT%" -B "%BUILD_DIR%"
if errorlevel 1 exit /b %errorlevel%

cmake --build "%BUILD_DIR%" --config Release --target %PROJECT_NAME% -- /p:PostBuildEventUseInBuild=false
if errorlevel 1 exit /b %errorlevel%

if exist "%OUT_DIR%" rmdir /s /q "%OUT_DIR%"
mkdir "%OUT_DIR%"

copy /y "%IDASDK%\src\bin\plugins\%PROJECT_NAME%\%PROJECT_NAME%.dll" "%OUT_DIR%\%PROJECT_NAME%.dll"
if errorlevel 1 exit /b %errorlevel%

copy /y "%ROOT%\ida-plugin.json" "%OUT_DIR%\ida-plugin.json"
if errorlevel 1 exit /b %errorlevel%

echo Built plugin staged in "%OUT_DIR%"
