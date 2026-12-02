/** Platform-specific wording. Capture and app identification work differently on each OS. */
const ua = navigator.userAgent;
export const os: "windows" | "macos" | "linux" = ua.includes("Windows")
    ? "windows"
    : ua.includes("Mac")
      ? "macos"
      : "linux";

export const text = {
    windows: {
        captureWorks:
            "Trinetra reads traffic through Npcap, the packet capture driver also used by Wireshark. It only reads; it never changes your traffic.",
        captureFix:
            "Trinetra reads traffic through Npcap, the packet capture driver also used by Wireshark. Install Npcap from npcap.com, then reopen this app.",
        captureNotice:
            "Trinetra uses the Npcap driver to see network activity. Make sure Npcap is installed (it comes with Wireshark), then reopen the app.",
        connectionList: "App identification from Windows’ connection list",
        exact: "Windows reports which app opened each connection.",
        fallback:
            "Most apps are identified by matching connections to Windows’ list of open connections. Starting Trinetra as administrator lets Windows report the app for every connection, including very short ones.",
        account: "for your Windows account only",
        system: "Windows and system",
    },
    linux: {
        captureWorks:
            "Trinetra reads traffic through its small capture helper, the only part with capture permission. It only reads; it never changes your traffic.",
        captureFix:
            "Capture permission belongs to Trinetra’s small capture helper, not the app. Add your account to the trinetra-capture group (sudo usermod -aG trinetra-capture $USER), sign out and back in, then reopen this app.",
        captureNotice:
            "Trinetra captures through its trinetra-capture helper. Install the Trinetra package, add your account to the trinetra-capture group, then sign out and back in.",
        connectionList: "App identification from Linux’s list of open sockets",
        exact: "The kernel (eBPF) reports which app opened each outgoing connection, including very short ones. Other traffic is matched with Linux’s list of open sockets.",
        fallback:
            "Apps are identified by matching connections to Linux’s list of open sockets. Very short connections, and other users’ apps, may show as unidentified. Membership of the trinetra-capture group also enables exact kernel identification.",
        account: "for your user account only",
        system: "System",
    },
    macos: {
        captureWorks:
            "Trinetra reads traffic through macOS packet capture (BPF). It only reads; it never changes your traffic.",
        captureFix:
            "macOS allows packet capture only to members of the access_bpf group. Run Trinetra’s capture access setup (or Wireshark’s ChmodBPF), then reopen this app.",
        captureNotice:
            "macOS allows packet capture only to members of the access_bpf group. Run Trinetra’s capture access setup (or install Wireshark’s ChmodBPF), then reopen the app.",
        connectionList: "App identification from macOS’s list of open sockets",
        exact: "The system reports which app opened each connection.",
        fallback:
            "Apps are identified by matching connections to macOS’s list of open sockets. Very short connections, and other users’ apps, may show as unidentified.",
        account: "for your user account only",
        system: "System",
    },
}[os];
