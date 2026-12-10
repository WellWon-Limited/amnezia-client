; Tribe VPN for Windows 7 - the outer setup file people download.
; The real installer is the Qt Installer Framework 4.5.2 one (built on Qt 5.15, so it starts on Windows 7) that
; CPack makes; it is packed inside this file. This NSIS stub starts on any Windows from XP on, so it can say in
; plain words why Tribe cannot be installed on this computer before anything else runs:
;   Vista/XP, Windows 7 without SP1, 32-bit Windows, a missing KB2533623 (SetDefaultDllDirectories) or, on
;   Windows 7, a missing KB2670838 Platform Update (Direct3D 11.1, which the Qt Quick window needs).
; On Windows 10/11 it asks first and points to the normal Windows build.
; Exit codes: the inner installer's code, or 10..15 for the refusals below (CI checks 15 on its runner).
; makensis /DINNER=<ifw exe> /DOUTFILE=<out exe> /DVERSION=<a.b.c.d> /DICON=<ico> tribe-win7.nsi
Unicode true
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "x64.nsh"

Name "Tribe VPN"
Caption "Tribe VPN"
OutFile "${OUTFILE}"
Icon "${ICON}"
RequestExecutionLevel user
ShowInstDetails nevershow
VIProductVersion "${VERSION}"
VIAddVersionKey "ProductName" "Tribe VPN"
VIAddVersionKey "FileDescription" "Tribe VPN для Windows 7, 8 и 8.1"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "Tribe"
VIAddVersionKey "LegalCopyright" "Tribe"

!macro Refuse code text
  MessageBox MB_ICONSTOP|MB_OK "${text}" /SD IDOK
  SetErrorLevel ${code}
  Quit
!macroend

Function .onInit
  ${IfNot} ${AtLeastWin7}
    !insertmacro Refuse 10 "Tribe VPN работает на Windows 7 SP1 и новее. На этом компьютере более старая Windows (Vista или XP), и установить Tribe VPN на него нельзя.$\r$\n$\r$\nTribe VPN есть для телефона: tribevpn.com"
  ${EndIf}
  ${If} ${IsWin7}
  ${AndIf} ${AtMostServicePack} 0
    !insertmacro Refuse 11 "Для Tribe VPN нужен Windows 7 с пакетом обновления 1 (SP1). Установите SP1 (обновление KB976932) через «Центр обновления Windows» и запустите установку снова."
  ${EndIf}
  ${IfNot} ${RunningX64}
    !insertmacro Refuse 12 "Эта версия Tribe VPN - для 64-разрядной Windows. На этом компьютере 32-разрядная Windows, версии Tribe VPN для неё пока нет."
  ${EndIf}
  ; KB2533623: kernel32!SetDefaultDllDirectories (Qt and the MSVC runtime call it at start).
  System::Call 'kernel32::GetModuleHandle(t "kernel32.dll") p.r0'
  System::Call 'kernel32::GetProcAddress(p r0, m "SetDefaultDllDirectories") p.r1'
  ${If} $1 = 0
    !insertmacro Refuse 13 "Не хватает обновления Windows KB2533623. Установите его через «Центр обновления Windows» и запустите установку снова."
  ${EndIf}
  ; KB2670838 (Platform Update for Windows 7) brings d3d11.dll 6.2 = Direct3D 11.1.
  ${If} ${IsWin7}
    ${DisableX64FSRedirection}
    GetDLLVersion "$SYSDIR\d3d11.dll" $2 $3
    ${EnableX64FSRedirection}
    ; $2 = major << 16 | minor: Windows 7 SP1 ships 6.1, the Platform Update brings 6.2.
    ${If} $2 < 0x60002
      !insertmacro Refuse 14 "Не хватает обновления Windows KB2670838 («Обновление платформы для Windows 7»). Без него окно Tribe VPN не сможет отрисоваться. Установите его через «Центр обновления Windows» и запустите установку снова."
    ${EndIf}
  ${EndIf}
  ${If} ${AtLeastWin10}
    MessageBox MB_ICONQUESTION|MB_YESNO|MB_DEFBUTTON2 "На этом компьютере Windows 10 или новее. Для неё есть обычная версия Tribe VPN на tribevpn.com - в ней больше возможностей.$\r$\n$\r$\nВсё равно установить версию для Windows 7?" /SD IDNO IDYES win10_go_on
    SetErrorLevel 15
    Quit
    win10_go_on:
  ${EndIf}

  InitPluginsDir
  File "/oname=$PLUGINSDIR\TribeVPN-setup.exe" "${INNER}"
  ExecWait '"$PLUGINSDIR\TribeVPN-setup.exe"' $0
  SetErrorLevel $0
  Quit
FunctionEnd

Section
SectionEnd
