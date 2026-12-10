; NSIS Installer Script for Hajimi Desktop (Windows x64 / arm64)
; Build: makensis /DVERSION=1.0.3 /DARCH=x64 windows-installer.nsi   (run from scripts/)
;
; Per-machine install into %ProgramFiles%\Hajimi (admin-only writable), so that the
; elevated TUN path never loads wintun.dll from a user-writable directory.
Unicode True
!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !error "Pass /DVERSION=<x.y.z> (taken from core/Cargo.toml)"
!endif
!ifndef ARCH
  !define ARCH "x64"
!endif

!define APP_NAME "Hajimi Desktop"
!define APP_EXE "Hajimi-Desktop.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\HajimiDesktop"

Name "${APP_NAME} v${VERSION}"
OutFile "..\release-installer\Hajimi-Desktop-v${VERSION}-Windows-${ARCH}-Setup.exe"
InstallDir "$PROGRAMFILES64\Hajimi"
InstallDirRegKey HKLM "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${APP_NAME} Installer"
VIAddVersionKey "LegalCopyright" "Apache-2.0"

!define MUI_ICON "..\ui\assets\images\tray_icon.ico"
!define MUI_UNICON "..\ui\assets\images\tray_icon.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}
FunctionEnd

Function un.onInit
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}
FunctionEnd

Section "Hajimi Desktop" SecMain
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  File "..\release-bundle\${APP_EXE}"
  File "..\release-bundle\hajimi-daemon.exe"
  File "..\release-bundle\wintun.dll"
  File /nonfatal "..\release-bundle\LICENSE"
  File /nonfatal "..\release-bundle\THIRD_PARTY_NOTICES.txt"
  ; Example config only; user profiles live in %LOCALAPPDATA%\Hajimi
  File "/oname=hajimi.example.conf" "..\release-bundle\hajimi.conf"

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "Hajimi Open Source"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  ; Best effort: remove the privileged service if the user ever installed it.
  ExecWait '"$INSTDIR\hajimi-daemon.exe" --uninstall-service'
  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\hajimi-daemon.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.txt"
  Delete "$INSTDIR\hajimi.example.conf"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINST_KEY}"
SectionEnd
