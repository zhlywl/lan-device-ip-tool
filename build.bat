@echo off
chcp 65001 >nul
rem 局域网设备 IP 修改工具 - 一键编译
rem 依赖 Windows 自带 .NET Framework 编译器(C# 5)，无需安装开发环境
setlocal

set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
set OUT=LanIpTool.exe

if not exist "%CSC%" (
  echo [错误] 未找到 .NET Framework 编译器: %CSC%
  echo 请确认系统已安装 .NET Framework 4.x
  pause
  exit /b 1
)

taskkill /f /im %OUT% >nul 2>nul

"%CSC%" /target:winexe /out:%OUT% /platform:anycpu /optimize+ /win32manifest:app.manifest ^
 /r:System.dll /r:System.Core.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
 src\*.cs

if exist "%OUT%" (
  echo [成功] 已生成 %OUT%
) else (
  echo [失败] 编译未通过，请检查上面的错误信息
)

pause
