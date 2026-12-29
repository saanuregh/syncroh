; The installer for one user. It needs no administrator, and builds on Linux:
;
;   makensis -DVERSION=0.1.0 -DBIN_DIR=<the three .exe files> -DICON=<syncroh.ico> \
;     -DOUT_FILE=<installer.exe> packaging/windows/syncroh.nsi
;
; Silent (`/S`), it takes `/LOGIN` (start the tray icon at login) and `/PATH` (put `syncroh` into
; PATH). An update keeps what was chosen before. The uninstaller takes `/PURGE` (delete the
; settings, the state and the device key too). Both answer 2 when a program they may not stop is in
; the way, and change nothing then.

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma
; Two of the programs are almost the same; this finds what one has of the other.
SetCompressorDictSize 64
RequestExecutionLevel user

!include LogicLib.nsh
!include MUI2.nsh
!include FileFunc.nsh
!include Sections.nsh
!include StrFunc.nsh
!include WordFunc.nsh
!include x64.nsh

${Using:StrFunc} StrStr
${Using:StrFunc} UnStrStr

!define APP_ID "io.github.saanuregh.syncroh"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"
; The same value as `crates/syncroh-tray/src/autostart/run_key.rs`.
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define APPROVED_KEY "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
!define RUN_VALUE "${APP_ID}.tray"

Name "syncroh"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\syncroh"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
BrandingText "syncroh ${VERSION}"

; Windows wants four numbers, without the end of a version such as 1.2.0-rc.1.
!searchparse "${VERSION}-" "" VERSION_NUMBERS "-"
VIProductVersion "${VERSION_NUMBERS}.0"
VIAddVersionKey "ProductName" "syncroh"
VIAddVersionKey "FileDescription" "syncroh installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Licensed under MPL-2.0"

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_COMPONENTSPAGE_SMALLDESC
!define MUI_FINISHPAGE_TEXT "Set syncroh up in a terminal: `syncroh init` for a new cluster, or `syncroh device join` for one you have.$\r$\n$\r$\nThe icon in the taskbar's corner shows how it is doing."
!define MUI_FINISHPAGE_RUN "$INSTDIR\syncroh-tray.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Show the tray icon"

!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_COMPONENTS
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var TrayRan
Var DaemonRan

; Sets $0 to 1 while a program runs from `file`: Windows lets nobody write to it then.
!macro IsRunning file
  StrCpy $0 0
  ${If} ${FileExists} "${file}"
    ClearErrors
    FileOpen $1 "${file}" a
    ${If} ${Errors}
      StrCpy $0 1
    ${Else}
      FileClose $1
    ${EndIf}
  ${EndIf}
!macroend

!macro ProgramFunctions un find
  ; Asks the tray icon to quit, and sets $0 to 1 when a program still runs after 10 seconds.
  Function ${un}WaitForPrograms
    StrCpy $2 0
    ${Do}
      !insertmacro IsRunning "$INSTDIR\syncroh-tray.exe"
      StrCpy $3 $0
      ${If} $0 = 1
        ; Again each time: a tray icon that is just starting does not listen yet.
        ExecWait '"$INSTDIR\syncroh-tray.exe" --quit'
      ${EndIf}
      !insertmacro IsRunning "$INSTDIR\syncroh-background.exe"
      IntOp $3 $3 | $0
      !insertmacro IsRunning "$INSTDIR\syncroh.exe"
      IntOp $0 $3 | $0
      ${If} $0 = 0
      ${OrIf} $2 >= 50
        ${ExitDo}
      ${EndIf}
      IntOp $2 $2 + 1
      Sleep 200
    ${Loop}
  FunctionEnd

  ; Stops the tray icon and the daemon, or ends this program with nothing changed.
  Function ${un}StopPrograms
    !insertmacro IsRunning "$INSTDIR\syncroh-tray.exe"
    StrCpy $TrayRan $0
    DetailPrint "Closing the programs that run"
    !insertmacro IsRunning "$INSTDIR\syncroh-background.exe"
    StrCpy $DaemonRan $0
    ${If} $DaemonRan = 1
      nsExec::ExecToLog '"$INSTDIR\syncroh.exe" service stop'
      Pop $0
    ${EndIf}
    again:
    Call ${un}WaitForPrograms
    ${If} $0 = 1
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "A syncroh program in $INSTDIR is still running. Close it, for example the terminal with `syncroh run`, and try again." /SD IDCANCEL IDRETRY again
      Call ${un}StartPrograms
      SetErrorLevel 2
      Abort "Nothing was changed: syncroh is still running."
    ${EndIf}
  FunctionEnd

  ; Starts again what `StopPrograms` stopped.
  Function ${un}StartPrograms
    ${If} $DaemonRan = 1
      DetailPrint "Starting syncroh"
      nsExec::ExecToLog '"$INSTDIR\syncroh.exe" service start'
      Pop $0
      ${If} $0 != 0
        DetailPrint "syncroh did not start; choose Start syncroh in the tray icon's menu"
      ${EndIf}
    ${EndIf}
    ${If} $TrayRan = 1
      ; The entry for the login knows the options the tray icon was started with.
      ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE}"
      ${${find}} $1 $0 "$INSTDIR\syncroh-tray.exe"
      ${If} $1 == ""
        StrCpy $0 '"$INSTDIR\syncroh-tray.exe"'
      ${EndIf}
      Exec '$0'
    ${EndIf}
  FunctionEnd

  ; Changes the user's PATH: `$R0` is `+` to add the program's directory and `-` to remove it.
  ; NSIS holds texts of up to ${NSIS_MAX_STRLEN} characters, so a longer PATH is left alone rather
  ; than cut off.
  Function ${un}ChangePath
    ClearErrors
    ReadRegStr $0 HKCU "Environment" "Path"
    ${If} ${Errors}
      StrCpy $0 ""
      StrCpy $1 0
      ${Do}
        ClearErrors
        EnumRegValue $2 HKCU "Environment" $1
        ${If} ${Errors}
        ${OrIf} $2 == ""
          ${ExitDo}
        ${EndIf}
        ${If} $2 == "Path"
          Goto too_long
        ${EndIf}
        IntOp $1 $1 + 1
      ${Loop}
    ${EndIf}
    StrLen $1 "$0;$INSTDIR"
    IntOp $1 $1 + 1
    ${If} $1 >= ${NSIS_MAX_STRLEN}
      Goto too_long
    ${EndIf}
    ${If} $0 == ""
      ${If} $R0 == "-"
        Return
      ${EndIf}
      StrCpy $1 $INSTDIR
    ${Else}
      ${WordAdd} "$0" ";" "$R0$INSTDIR" $1
    ${EndIf}
    ${If} $1 != $0
      WriteRegExpandStr HKCU "Environment" "Path" "$1"
      SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=5000
    ${EndIf}
    Return
    too_long:
    DetailPrint "Your PATH is too long for this program to change"
    ${If} $R0 == "+"
      MessageBox MB_OK|MB_ICONINFORMATION "Your PATH is too long for this installer to change. To use `syncroh` in a terminal, add this directory to it:$\r$\n$\r$\n$INSTDIR" /SD IDOK
    ${EndIf}
  FunctionEnd
!macroend

!insertmacro ProgramFunctions "" StrStr
!insertmacro ProgramFunctions "un." UnStrStr

Section "syncroh" SectionPrograms
  SectionIn RO
  Call StopPrograms

  SetOutPath "$INSTDIR"
  File "${BIN_DIR}/syncroh.exe"
  File "${BIN_DIR}/syncroh-background.exe"
  File "${BIN_DIR}/syncroh-tray.exe"
  File "../../LICENSE"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateShortcut "$SMPROGRAMS\syncroh.lnk" "$INSTDIR\syncroh-tray.exe" "--open" "" "" "" "" "Open syncroh to see your folders and devices"
  CreateShortcut "$SMPROGRAMS\syncroh tray icon.lnk" "$INSTDIR\syncroh-tray.exe" "" "" "" "" "" "Show how syncroh is doing in the taskbar's corner"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "syncroh"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\syncroh-tray.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "saanuregh"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/saanuregh/syncroh"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K /G=0" $0 $1 $2
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "EstimatedSize" $0
SectionEnd

Section /o "Start the tray icon at login" SectionLogin
SectionEnd

Section /o "Use `syncroh` in terminals (PATH)" SectionPath
SectionEnd

; Applies the two choices, and starts what ran before.
Section "-finish"
  ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE}"
  ${StrStr} $1 $0 "syncroh-tray.exe"
  ${If} ${SectionIsSelected} ${SectionLogin}
    ; An entry that is there stays as it is, with its options and the user's off switch.
    ${If} $0 == ""
      WriteRegStr HKCU "${RUN_KEY}" "${RUN_VALUE}" '"$INSTDIR\syncroh-tray.exe"'
    ${EndIf}
  ${ElseIf} $1 != ""
    DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE}"
    DeleteRegValue HKCU "${APPROVED_KEY}" "${RUN_VALUE}"
  ${EndIf}

  ${If} ${SectionIsSelected} ${SectionPath}
    StrCpy $R0 "+"
  ${Else}
    StrCpy $R0 "-"
  ${EndIf}
  Call ChangePath

  Call StartPrograms
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SectionPrograms} "The daemon, the tray icon and the command line."
  !insertmacro MUI_DESCRIPTION_TEXT ${SectionLogin} "Shows how syncroh is doing whenever you log in. You can change this in the icon's menu."
  !insertmacro MUI_DESCRIPTION_TEXT ${SectionPath} "Adds syncroh to your PATH, so terminals opened from now on find it."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "syncroh needs a 64-bit Windows." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}
  ${GetParameters} $R1

  ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE}"
  ClearErrors
  ${GetOptions} "$R1" "/LOGIN" $1
  ${IfNot} ${Errors}
  ${OrIf} $0 != ""
    !insertmacro SelectSection ${SectionLogin}
  ${EndIf}

  ReadRegStr $0 HKCU "Environment" "Path"
  ${StrStr} $2 "$0;" "$INSTDIR;"
  ClearErrors
  ${GetOptions} "$R1" "/PATH" $1
  ${IfNot} ${Errors}
  ${OrIf} $2 != ""
    !insertmacro SelectSection ${SectionPath}
  ${EndIf}
FunctionEnd

Section "un.syncroh"
  SectionIn RO
  Call un.StopPrograms
  ; It leaves a service that something else set up alone.
  nsExec::ExecToLog '"$INSTDIR\syncroh.exe" service uninstall'
  Pop $0

  ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE}"
  ${UnStrStr} $1 $0 "$INSTDIR\syncroh-tray.exe"
  ${If} $1 != ""
    DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE}"
    DeleteRegValue HKCU "${APPROVED_KEY}" "${RUN_VALUE}"
  ${EndIf}
  StrCpy $R0 "-"
  Call un.ChangePath

  Delete "$SMPROGRAMS\syncroh.lnk"
  Delete "$SMPROGRAMS\syncroh tray icon.lnk"
  Delete "$INSTDIR\syncroh.exe"
  Delete "$INSTDIR\syncroh-background.exe"
  Delete "$INSTDIR\syncroh-tray.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\uninstall.exe"
  ; Only when nothing else is in it.
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd

; Deletes the directory `$R0` with everything in it, but of a link or junction only the link itself:
; `RMDir /r` deletes what is behind it, which can be a synced folder.
Function un.DeleteTree
  Push $0
  Push $1
  Push $2
  System::Call 'kernel32::GetFileAttributesW(w R0) i .r0'
  ${If} $0 <> -1
    IntOp $1 $0 & 0x400 ; FILE_ATTRIBUTE_REPARSE_POINT
    IntOp $2 $0 & 0x10 ; FILE_ATTRIBUTE_DIRECTORY
    ${If} $2 = 0
      Delete "$R0"
    ${Else}
      ${If} $1 = 0
        FindFirst $1 $2 "$R0\*"
        ${DoWhile} $2 != ""
          ${If} $2 != "."
          ${AndIf} $2 != ".."
            Push $R0
            StrCpy $R0 "$R0\$2"
            Call un.DeleteTree
            Pop $R0
          ${EndIf}
          FindNext $1 $2
        ${Loop}
        FindClose $1
      ${EndIf}
      RMDir "$R0"
    ${EndIf}
  ${EndIf}
  Pop $2
  Pop $1
  Pop $0
FunctionEnd

Section /o "un.Settings, state and device key" SectionPurge
  StrCpy $R0 "$LOCALAPPDATA\syncroh\config"
  Call un.DeleteTree
  StrCpy $R0 "$LOCALAPPDATA\syncroh\data"
  Call un.DeleteTree
  RMDir "$LOCALAPPDATA\syncroh"

  ; The key in the Credential Manager is named after a hash of the state directory. With several,
  ; the others belong to daemons with a state directory of their own.
  StrCpy $1 0
  System::Call 'advapi32::CredEnumerateW(w "device-seed-*", i 0, *i .r1, *p .r2) i .r0'
  ${If} $0 <> 0
    ${If} $1 = 1
      System::Call '*$2(p .r3)'
      System::Call '*$3(i, i .r4, w .r5)'
      System::Call 'advapi32::CredDeleteW(w r5, i r4, i 0) i .r0'
    ${Else}
      StrCpy $0 0
    ${EndIf}
    System::Call 'advapi32::CredFree(p r2)'
    ${If} $0 = 0
      DetailPrint "The device key is still in the Credential Manager"
      MessageBox MB_OK|MB_ICONINFORMATION "The device key is still in the Windows Credential Manager, where its name starts with device-seed-. Delete it there." /SD IDOK
    ${EndIf}
  ${EndIf}
SectionEnd

!insertmacro MUI_UNFUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SectionPurge} "This device then has to join the cluster again as a new one. Synced folders are never deleted."
!insertmacro MUI_UNFUNCTION_DESCRIPTION_END

Function un.onInit
  ${GetParameters} $R1
  ClearErrors
  ${GetOptions} "$R1" "/PURGE" $1
  ${IfNot} ${Errors}
    !insertmacro SelectSection ${SectionPurge}
  ${EndIf}
FunctionEnd
