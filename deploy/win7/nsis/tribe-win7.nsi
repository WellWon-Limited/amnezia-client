; Tribe VPN for Windows 7 - the outer setup file people download.
; The real installer is the Qt Installer Framework 4.5.2 one (built on Qt 5.15, so it starts on Windows 7) that
; CPack makes; it is packed inside this file. This NSIS stub starts on any Windows from XP on, so it can say in
; plain words why Tribe cannot be installed on this computer before anything else runs:
;   Vista/XP, Windows 7 without SP1, 32-bit Windows, a missing KB2533623 (SetDefaultDllDirectories), and on
;   Windows 7 a missing KB2670838 Platform Update (Direct3D 11.1, which the Qt Quick window needs) or a missing
;   KB4474419 (SHA-2 code signing: without it Windows 7 refuses to load the Wintun network driver, so the app
;   would install but never connect; this one can be overridden, the detection reads the servicing registry:
;   the package must be in state Installed - staged or waiting for the restart does not count, code 18).
; On Windows 10/11 it asks first and points to the normal Windows build.
; It runs elevated (one UAC prompt), so the inner installer starts elevated as well: a non-elevated stub could
; not start an installer that asks for elevation (ERROR_ELEVATION_REQUIRED).
; Silent mode (/S): the inner installer runs unattended (IFW "install --accept-licenses --accept-messages
; --confirm-command"). /ALLOWWIN10 (CI only) answers "yes" to the Windows 10+ question, so a Windows Server
; runner exercises the real unpack-and-launch path.
; Exit codes: the inner installer's code; 10..16 and 18 for the refusals below (CI checks 15 on its runner); 17
; when the inner installer could not be started at all.
; makensis /DINNER=<ifw exe> /DOUTFILE=<out exe> /DVERSION=<a.b.c.d> /DICON=<ico> tribe-win7.nsi
Unicode true
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"

Name "Tribe VPN"
Caption "Tribe VPN"
OutFile "${OUTFILE}"
Icon "${ICON}"
RequestExecutionLevel admin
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
    ; KB4474419 (SHA-2 code signing support). Its servicing package stays registered under
    ; Component Based Servicing\Packages as Package_for_KB4474419~... (also when it was slipstreamed with DISM).
    ; No superseding update replaces it: later Windows 7 updates are signed with SHA-2 only and require it.
    ; The package's CurrentState tells installed (0x70) from staged or "install pending" (0x65, waiting for the
    ; restart): only an installed package lets the driver load. $5: 0 = no package, 1 = installed, 2 = only
    ; packages that are not installed yet.
    SetRegView 64
    StrCpy $4 0
    StrCpy $5 0
    sha2_loop:
      EnumRegKey $6 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages" $4
      StrCmp $6 "" sha2_done
      StrCpy $7 $6 21
      StrCmp $7 "Package_for_KB4474419" 0 sha2_next
        ReadRegDWORD $9 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages\$6" "CurrentState"
        ${If} $9 = 0x70
          StrCpy $5 1
          Goto sha2_done
        ${EndIf}
        StrCpy $5 2
      sha2_next:
      IntOp $4 $4 + 1
      Goto sha2_loop
    sha2_done:
    SetRegView 32
    ${If} $5 = 2
      MessageBox MB_ICONEXCLAMATION|MB_YESNO|MB_DEFBUTTON2 "Обновление Windows KB4474419 (поддержка подписи SHA-2) ещё не установлено до конца: Windows ждёт перезагрузки. До неё Windows 7 не загрузит сетевой драйвер Tribe VPN: программа установится, но подключиться не сможет.$\r$\n$\r$\nПерезагрузите компьютер и запустите установку снова.$\r$\n$\r$\nВсё равно установить?" /SD IDNO IDYES sha2_go_on
      SetErrorLevel 18
      Quit
    ${EndIf}
    ${If} $5 = 0
      MessageBox MB_ICONEXCLAMATION|MB_YESNO|MB_DEFBUTTON2 "Не найдено обновление Windows KB4474419 (поддержка подписи SHA-2). Без него Windows 7 не загрузит сетевой драйвер Tribe VPN: программа установится, но подключиться не сможет.$\r$\n$\r$\nУстановите KB4474419 (а перед ним - KB4490628) через «Центр обновления Windows», перезагрузите компьютер и запустите установку снова.$\r$\n$\r$\nВсё равно установить?" /SD IDNO IDYES sha2_go_on
      SetErrorLevel 16
      Quit
      sha2_go_on:
    ${EndIf}
  ${EndIf}
  StrCpy $8 0
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/ALLOWWIN10" $R1
  ${IfNot} ${Errors}
    StrCpy $8 1
  ${EndIf}
  ${If} ${AtLeastWin10}
  ${AndIf} $8 = 0
    MessageBox MB_ICONQUESTION|MB_YESNO|MB_DEFBUTTON2 "На этом компьютере Windows 10 или новее. Для неё есть обычная версия Tribe VPN на tribevpn.com - в ней больше возможностей.$\r$\n$\r$\nВсё равно установить версию для Windows 7?" /SD IDNO IDYES win10_go_on
    SetErrorLevel 15
    Quit
    win10_go_on:
  ${EndIf}

  InitPluginsDir
  File "/oname=$PLUGINSDIR\TribeVPN-installer.exe" "${INNER}"
  ClearErrors
  ${If} ${Silent}
    ExecWait '"$PLUGINSDIR\TribeVPN-installer.exe" install --accept-licenses --accept-messages --confirm-command' $0
  ${Else}
    ExecWait '"$PLUGINSDIR\TribeVPN-installer.exe"' $0
  ${EndIf}
  ${If} ${Errors}
    !insertmacro Refuse 17 "Не удалось запустить установщик Tribe VPN. Скачайте файл заново и запустите его ещё раз; если не поможет - напишите в поддержку на tribevpn.com."
  ${EndIf}
  SetErrorLevel $0
  Quit
FunctionEnd

Section
SectionEnd
