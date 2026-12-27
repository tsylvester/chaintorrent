# Primary-Source Capture: Daemon-Owned Local-Presence Confirmation (`XA-02`, `ST-05`) and Same-User / npm Supply-Chain Threat Model (`XA-09`)

- **Research area / question:** `root-custody-recovery-ux` / `Q-CROSS-SURFACE-UX-PRESENCE-AND-HYGIENE` (Step 7)
- **Capture date:** 2026-12-27
- **Evidence levels:** **reviewed** (official npm, GnuPG, OpenSSH, Apple LocalAuthentication, Microsoft Win32/WinRT, Linux kernel `TIOCSTI`/Yama, Polkit, and Wayland documentation).
- **Scope:** Establishes how `apps/daemon` enforces interactive local-presence confirmation across desktop GUI (Windows/macOS/Linux) and headless/SSH CLI surfaces without allowing same-user IPC callers or npm lifecycle scripts to auto-approve key export, restore, or binding changes.

---

## 1. The Same-User npm Lifecycle Script Threat Model (`XA-09`, `XA-02`)

- **Sources:**
  - Official npm CLI Docs — Scripts (`preinstall`, `install`, `postinstall`, `prepare`) & `--ignore-scripts`: `https://docs.npmjs.com/cli/v10/using-npm/scripts`
  - ChainTorrent `MVP Application Requirements.md` (`XA-02`, `XA-09`, `ST-05`)
- **Evidence level:** **reviewed**
- **Key Findings:**
  - Every `npm install` or `npm ci` (unless `--ignore-scripts` is configured) automatically executes `preinstall`, `install`, and `postinstall` hooks for direct and transitive dependencies as an **unsandboxed same-user OS process**.
  - Because the lifecycle script shares the installing developer's OS UID/SID, it can:
    1. Connect to the daemon's local Unix domain socket (`adapter-ipc-unix-socket`) or Windows Named Pipe (`adapter-ipc-named-pipe`) and pass OS peer-credential checks (`SO_PEERCRED` / `LOCAL_PEERCRED` / `GetNamedPipeClientProcessId`) or read a user-owned `0600` IPC auth token file.
    2. Allocate a synthetic pseudo-terminal (`posix_openpt`/`openpty`) on Unix and feed arbitrary scripted keystrokes into the master side.
    3. Send arbitrary IPC frames (`identity.export`, `identity.restore`, `settings.set`) mimicking `apps/cli`, `apps/desktop`, or `shells/vscode-extension`.
  - **Architectural Consequence:** Control-principal IPC authentication (peer credentials + token file) isolates *other* local OS users and remote callers, and `adapter-package-host-npm` holds only resolution/CAS handles, **but IPC authentication alone CANNOT stop a same-user npm lifecycle script**. Operations that export keys, restore/overwrite root custody, rotate bindings, or widen settings MUST require an out-of-band, OS-mediated or human-verified confirmation that no IPC message or background script can forge (`XA-02`).

---

## 2. GnuPG `pinentry` & OpenSSH `ssh-add -c` Isolation Precedents

- **Sources:**
  - GnuPG Agent Options (`allow-loopback-pinentry`, `pinentry`): `https://gnupg.org/documentation/manuals/gnupg/Agent-Options.html`
  - OpenSSH `ssh-add(1)` (`-c` confirmation, `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`): `https://man.openbsd.org/ssh-add.1`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **GnuPG `gpg-agent` + `pinentry`:** Isolates passphrase entry and user confirmation in a dedicated agent-spawned helper (`pinentry-mac`, `pinentry-qt`, `pinentry-gtk`, `pinentry-curses`/`pinentry-tty`) so calling clients never see the passphrase and cannot silently approve operations. Loopback mode (`allow-loopback-pinentry` + `--pinentry-mode loopback`) is **disabled by default** specifically because allowing the IPC client to supply passphrases/confirmations collapses the isolation boundary.
  - **OpenSSH `ssh-add -c`:** Forces `ssh-agent` to invoke an out-of-band confirmation prompt (`SSH_ASKPASS`) displaying the operation and requiring explicit human approval (exit `0`) before each key use.

---

## 3. OS-Native Local-Presence Mechanisms Across Desktop Platforms

- **Sources:**
  - Apple LocalAuthentication (`LAContext`, `LAPolicy.deviceOwnerAuthentication`): `https://developer.apple.com/documentation/localauthentication/lacontext`
  - Microsoft WinRT `UserConsentVerifier`: `https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier`
  - Microsoft Win32 `CredUIPromptForWindowsCredentialsW` & `CREDUIWIN_SECURE_PROMPT`: `https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-creduipromptforwindowscredentialsw`
  - Freedesktop Polkit (`polkit(8)`, `org.freedesktop.PolicyKit1`): `https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html`
  - Wayland Protocol Security Architecture (vs. X11 `XTest` / `XSendEvent`): `https://wayland.freedesktop.org/architecture.html`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **macOS (`LAContext` with `LAPolicy.deviceOwnerAuthentication`):** System-rendered Touch ID, Apple Watch, or OS login-password dialog backed by Secure Enclave / macOS system UI outside the calling process's address space and immune to IPC spoofing or synthetic user-space click injection.
  - **Windows (`UserConsentVerifier` & `CredUIPromptForWindowsCredentialsW` with `CREDUIWIN_SECURE_PROMPT`):**
    - `UserConsentVerifier` invokes Windows Hello (biometric or PIN) via OS-owned consent UI.
    - `CredUIPromptForWindowsCredentialsW` with `CREDUIWIN_SECURE_PROMPT` renders on the **Windows Secure Desktop** (the same isolated desktop used by UAC and `Ctrl+Alt+Del`), blocking unprivileged user-space screen-scraping and `SendInput` spoofing.
  - **Linux Desktop (`Polkit` `org.freedesktop.PolicyKit1` + Wayland isolation):**
    - Polkit delegates authorization for registered actions (e.g., `io.chaintorrent.custody.export`, `io.chaintorrent.custody.restore`) to the desktop session's privileged authentication agent (requiring OS user password/fingerprint), immune to unprivileged same-user IPC or synthetic X11 `XTest` clicks.
    - On Wayland, even a daemon-owned native dialog cannot be spoofed by synthetic input from other user apps (unlike X11 where `XTest`/`XSendEvent` can target same-UID windows — making Polkit strictly superior to an unauthenticated X11 popup).

---

## 4. Headless / SSH TTY Hardening & Honest Same-User Memory Residuals

- **Sources:**
  - Linux Kernel `CONFIG_LEGACY_TIOCSTI` / `sysctl dev.tty.legacy_tiocsti` (Linux 6.2+): `https://cateee.net/lkddb/web-lkddb/LEGACY_TIOCSTI.html`
  - Linux Yama LSM (`kernel.yama.ptrace_scope`) & `prctl(PR_SET_DUMPABLE, 0)`: `https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html`
  - macOS `ptrace(PT_DENY_ATTACH, 0, 0, 0)` (XNU kernel debugging restriction)
  - Windows Protected Process Light (PPL): `https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-`
- **Evidence level:** **reviewed**
- **Key Findings & Honest Residual Limits:**
  - **TTY Injection Mitigation (`TIOCSTI`):** Linux 6.2+ introduced `CONFIG_LEGACY_TIOCSTI` (`dev.tty.legacy_tiocsti = 0` default on modern distros), blocking same-user processes from pushing fake keystrokes into a shared controlling TTY.
  - **Fake-PTY (`openpty`) Attack on Naive Headless Checks:** An unprivileged same-user npm lifecycle script on Unix can call `posix_openpt()` to fabricate a PTY that satisfies `isatty(fd) == true` and script its own `"yes"` response! Therefore, on headless/SSH hosts without a GUI, **interactive TTY confirmation alone is NOT enough to stop a malicious same-user script from exporting `holder_seed`**. Headless `XA-02` for sensitive exports MUST require **OS-authenticated presence** (e.g., Polkit text agent `pkttyagent` / PAM user-password re-authentication, or OS keychain unlock password) that the npm script does not possess — NOT merely typing `"y"` into a PTY!
  - **Process-Memory Same-UID Isolation Limits (Must Be Stated Honestly in `XA-09`):**
    - *Linux:* Setting `prctl(PR_SET_DUMPABLE, 0)` in `apps/daemon` blocks core dumps and non-root `ptrace` attachment even on systems where `kernel.yama.ptrace_scope = 0`. With `yama.ptrace_scope >= 1`, unrelated same-UID processes cannot attach.
    - *macOS:* `ptrace(PT_DENY_ATTACH, 0, 0, 0)` blocks debugger attachment, and Apple Hardened Runtime / notarization (`SI-04`, `XA-08`) blocks `DYLD_INSERT_LIBRARIES` and `task_for_pid` from unsigned/same-user processes.
    - *Windows:* **PPL (`Protected Process Light`) requires Microsoft-issued antimalware/system signing certificates and is unavailable to standard user-installed daemons.** When `apps/daemon` installs as an elevated Windows Service (`adapter-lifecycle-windows-service`, `SI-06`) running under a dedicated service account / LocalService with restricted DACLs, same-user npm scripts cannot open `PROCESS_VM_READ` handles to the daemon. When elevation is unavailable (`adapter-lifecycle-scheduled-task` same-user fallback), Windows same-integrity process memory inspection remains an explicit OS-level residual documented in the `XA-09` threat model (never overclaimed as eliminated).
