; Trinetra NSIS hooks (Tauri bundler).
; Start at login (tauri-plugin-autostart) is a per-user Run entry that points at trinetra.exe.
; A real uninstall removes it; an upgrade (the old uninstaller runs with /UPDATE) keeps it.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Trinetra"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" "Trinetra"
  ${EndIf}
!macroend
