Unicode true
!include "x64.nsh"
!include "MUI2.nsh"
Name "AutoVPN"
OutFile "AutoVPN-Setup-x64.exe"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\AutoVPN"
SetCompressor /SOLID lzma
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Russian"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\AutoVPN"

Section
  ${IfNot} ${RunningX64}
    Abort "Требуется Windows x64"
  ${EndIf}
  ${DisableX64FSRedirection}
  SetRegView 64
  SetShellVarContext current
  nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /End /TN AutoVPN11'
  Pop $0
  SetOutPath "$INSTDIR"
  File /r "dist\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "AutoVPN"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "1.0.2"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\pythonw.exe"
  CreateDirectory "$LOCALAPPDATA\AutoVPN"
  IfFileExists "$LOCALAPPDATA\AutoVPN\subscriptions.json" done
  IfFileExists "$EXEDIR\subscriptions.json" 0 done
  CopyFiles /SILENT "$EXEDIR\subscriptions.json" "$LOCALAPPDATA\AutoVPN"
  done:
  nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$ErrorActionPreference='Stop'; $$u=[Security.Principal.WindowsIdentity]::GetCurrent().Name; $$a=New-ScheduledTaskAction -Execute '$INSTDIR\pythonw.exe' -WorkingDirectory '$INSTDIR' -Argument 'main.py'; $$p=New-ScheduledTaskPrincipal -UserId $$u -LogonType Interactive -RunLevel Highest; $$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); Register-ScheduledTask -TaskName AutoVPN11 -Action $$a -Principal $$p -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $$u) -Settings $$s -Force"`
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Не удалось создать задание AutoVPN11. Проверьте Планировщик заданий Windows."
    SetErrorLevel 1
    Abort
  ${EndIf}
  CreateShortcut "$SMPROGRAMS\AutoVPN.lnk" "$SYSDIR\schtasks.exe" "/Run /TN AutoVPN11" "$INSTDIR\pythonw.exe" 0 SW_SHOWMINIMIZED
  nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /Run /TN AutoVPN11'
  Pop $0
SectionEnd

Section "Uninstall"
  ${DisableX64FSRedirection}
  SetRegView 64
  SetShellVarContext current
  nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /End /TN AutoVPN11'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /Delete /F /TN AutoVPN11'
  Pop $0
  Delete "$SMPROGRAMS\AutoVPN.lnk"
  DeleteRegKey HKLM "${UNKEY}"
  RMDir /r "$PROGRAMFILES64\AutoVPN"
  MessageBox MB_YESNO|MB_DEFBUTTON2 "Удалить подписки, HWID и настройки AutoVPN?" /SD IDNO IDNO keep
  RMDir /r "$LOCALAPPDATA\AutoVPN"
  keep:
SectionEnd
