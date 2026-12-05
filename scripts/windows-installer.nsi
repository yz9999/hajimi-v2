; NSIS Installer Script for Hajimi Desktop v0.9.4 (Windows x64)
Unicode True
!include "MUI2.nsh"

Name "Hajimi Desktop v0.9.4"
OutFile "..\release-installer\Hajimi-Desktop-v0.9.4-Windows-x64-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\HajimiDesktop"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "Hajimi Desktop Core & Native GPU Client" SecMain
  SetOutPath "$INSTDIR"
  File "..\release-bundle\Hajimi-Desktop.exe"
  File "..\release-bundle\hajimi-daemon.exe"
  File "..\release-bundle\wintun.dll"
  IfFileExists "$INSTDIR\hajimi.conf" +2 0
  File "..\release-bundle\hajimi.conf"

  CreateDirectory "$SMPROGRAMS\Hajimi Desktop"
  CreateShortcut "$SMPROGRAMS\Hajimi Desktop\Hajimi Desktop.lnk" "$INSTDIR\Hajimi-Desktop.exe"
  CreateShortcut "$DESKTOP\Hajimi Desktop.lnk" "$INSTDIR\Hajimi-Desktop.exe"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\Hajimi Desktop.lnk"
  Delete "$SMPROGRAMS\Hajimi Desktop\Hajimi Desktop.lnk"
  RMDir "$SMPROGRAMS\Hajimi Desktop"
  Delete "$INSTDIR\Hajimi-Desktop.exe"
  Delete "$INSTDIR\hajimi-daemon.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
