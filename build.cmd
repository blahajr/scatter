@echo off
setlocal
set "vs_tools=C:\Program Files\Microsoft Visual Studio\18\Community\Common7"
if not defined VSCMD_ARG_TGT_ARCH call "%vs_tools%\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64
if errorlevel 1 exit /b %errorlevel%
set "cmake_exe=cmake"
where cmake >nul 2>&1
if errorlevel 1 set "cmake_exe=%vs_tools%\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
set "ninja_exe=ninja"
where ninja >nul 2>&1
if errorlevel 1 set "ninja_exe=%vs_tools%\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
"%cmake_exe%" -S "%~dp0." -B "%~dp0build\release" -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_MAKE_PROGRAM=%ninja_exe%"
if errorlevel 1 exit /b %errorlevel%
"%cmake_exe%" --build "%~dp0build\release" --parallel
if errorlevel 1 exit /b %errorlevel%
copy /y "%~dp0build\release\scatter-patcher.exe" "%~dp0build\scatter-patcher.exe" >nul
if errorlevel 1 exit /b %errorlevel%
copy /y "%~dp0build\release\scatter-patcher.exe" "%~dp0scatter-patcher.exe" >nul
exit /b %errorlevel%
