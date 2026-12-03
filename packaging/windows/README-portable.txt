Trinetra (portable build for Windows x64)
=========================================

Contents
  trinetra.exe                  the app
  trinetra-browser-host.exe     helper for the optional browser companion; keep it next to trinetra.exe

Requirements
  - Npcap (https://npcap.com) must be installed, exactly as for the installer build. Trinetra starts
    without it and explains what is missing, but cannot capture traffic.
  - Microsoft Edge WebView2 Runtime (included in Windows 10/11; otherwise install it from Microsoft).

Notes
  - "Portable" means no installer and no Start-menu entry. Trinetra still stores its history and
    settings in your per-user folder (%LOCALAPPDATA%\app.trinetra.desktop), the same folder the
    installed version uses, so do not run both at the same time.
  - Nothing runs as administrator and nothing is installed into the system.
  - Closing the window keeps Trinetra monitoring in the notification area (tray). Use the tray
    icon's menu, "Quit Trinetra", to stop it.
  - If you connect the browser companion, the browsers remember the path of
    trinetra-browser-host.exe: reconnect it from Trinetra after moving this folder.
  - To remove: quit Trinetra, delete this folder, and optionally delete the per-user folder above.
