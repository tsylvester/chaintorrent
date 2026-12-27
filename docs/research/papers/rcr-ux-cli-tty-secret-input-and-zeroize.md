# Primary-Source Capture: CLI Hidden-Echo Secret Input, Non-TTY Pipes, Rust `zeroize` Limitations, and JS/WebView Memory Boundaries (`CR-07`, `AS-20`)

- **Research area / question:** `root-custody-recovery-ux` / `Q-CROSS-SURFACE-UX-PRESENCE-AND-HYGIENE` (Step 7)
- **Capture date:** 2026-12-27
- **Evidence levels:** See per-source entries below (`reviewed` from official crate documentation, RustSec advisory database, POSIX/Win32 API references, and GnuPG/OpenSSL/`age`/OWASP guidance).
- **Scope:** Grounds secret-input channels, CLI argument/environment hygiene, Rust `zeroize` guarantees and limits, OS memory/core-dump protections, and JavaScript/WebView string-immutability limits.

---

## 1. Hidden-Echo TTY Input & CLI Secret-Leak Vectors

- **Sources:**
  - Rust `rpassword` crate (`v7.5.5`, maintained by Conrad Kleinespel): `https://crates.io/crates/rpassword` and `https://docs.rs/rpassword`
  - POSIX `termios(3)` (`tcgetattr`/`tcsetattr`, `ECHO`, controlling terminal `/dev/tty`): IEEE Std 1003.1 (POSIX.1)
  - Microsoft Win32 Console API (`GetConsoleMode`, `SetConsoleMode`, `ENABLE_ECHO_INPUT`, `CONIN$`): `https://learn.microsoft.com/en-us/windows/console/setconsolemode`
  - RustSec Advisory Database: `https://rustsec.org/`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **POSIX TTY Echo Suppression:** Secure CLI prompts open `/dev/tty` (the process's controlling terminal, independent of redirected `stdin` fd 0), read `termios` via `tcgetattr`, clear `ECHO` (preserving canonical line editing or handling raw mode), apply via `tcsetattr`, read the passphrase, and restore original `termios` on drop/signal/error.
  - **Windows Console Echo Suppression:** Windows lacks `termios`; secure prompts open `CONIN$`, call `GetConsoleMode`, clear `ENABLE_ECHO_INPUT` (retaining `ENABLE_LINE_INPUT` and `ENABLE_PROCESSED_INPUT`), call `SetConsoleMode`, read input, and restore the prior console mode on exit/drop.
  - **`rpassword` Crate Posture (`NF-M13`):** Latest verified release `v7.5.5`; **zero active RustSec advisories**. Known hygiene nuance tracked upstream: standard library `BufReader`/`String` intermediate buffers used during line reading are not automatically zeroized by `std` unless explicitly wrapped/cleared (requiring `Zeroizing<String>` immediately on return and bounded pre-allocated reads or direct byte-slice TTY read if stricter hygiene is desired).
  - **Why CLI `argv` and Environment Variables Leak Secrets:**
    - Passing secrets as CLI flags (`--passphrase "..."`) leaks them to `/proc/<pid>/cmdline`, `ps`, Windows process-creation auditing/ETW/`GetCommandLine`, and shell history (`~/.bash_history`, `~/.zsh_history`, PowerShell `PSReadLine`).
    - Passing secrets via environment variables (`CT_PASSPHRASE=...`) leaks them into child-process inheritance trees, crash/panic dumps, and `/proc/<pid>/environ` (readable by same-UID processes). OWASP advises avoiding both `argv` and env vars for high-value secrets.

---

## 2. Non-TTY Automation & File-Descriptor Secret Input (`age`, GnuPG, OpenSSL)

- **Sources:**
  - `age` file encryption tool (Filippo Valsorda): `https://github.com/FiloSottile/age`
  - GnuPG Invoking GPG (`--batch`, `--no-tty`, `--pinentry-mode loopback`, `--passphrase-fd`): `https://gnupg.org/documentation/manuals/gnupg/GPG-Esoteric-Options.html`
  - OpenSSL `openssl-passphrase-options(1)` (`-pass fd:N`, `-pass file:pathname`): `https://docs.openssl.org/master/man1/openssl-passphrase-options/`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **`age`:** Refuses passphrases from CLI args, environment variables, or stdin pipes; `-p` requires an interactive `/dev/tty`, pushing non-interactive automation to `0600` keyfiles (`-i`).
  - **GnuPG:** Never recommends `--passphrase <str>` (process-table leak); scripted/piped entry uses `--passphrase-fd N` (e.g., fd 0 or fd 3) or `--passphrase-file` (`0600` perms), explicitly gated behind `--batch --no-tty --pinentry-mode loopback` (and agent `allow-loopback-pinentry`).
  - **OpenSSL:** Deprecates `-k <pass>` CLI flags; supports `-pass fd:N` (reading from an inherited pipe/heredoc file descriptor invisible to `ps`) and `-pass file:<path>` (`0600` file).
  - **ChainTorrent Deduction:** CLI MUST forbid `--passphrase <value>` and environment-variable passphrases. Interactive use reads hidden-echo from `/dev/tty` / `CONIN$`; non-TTY secret supply (e.g., piping from a password-manager CLI such as `op`/`bw`/`pass` for WCAG 2.2 SC 3.3.8 ergonomics or scripted test harnesses) uses `--passphrase-fd <N>` (or `--passphrase-stdin` reading fd 0 when stdin is not a TTY), **strictly separated from and NEVER bypassing `XA-02` daemon-owned local-presence confirmation**.

---

## 3. Rust `zeroize` Crate Guarantees, Limitations, and OS Hardening

- **Sources:**
  - RustCrypto `zeroize` crate (`v1.8.x`): `https://docs.rs/zeroize/` and `https://github.com/RustCrypto/utils/tree/master/zeroize`
  - RustSec Advisories: `RUSTSEC-2021-0115` (`zeroize_derive` enum `#[zeroize(drop)]`, fixed in `1.2.0+`), `RUSTSEC-2026-0590` (`secure-gate` marker-only `ZeroizeOnDrop` without `Drop`), and `RUSTSEC-2021-0130` (`clear_on_drop` unmaintained -> replaced by `zeroize`): `https://rustsec.org/`
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **Mechanism:** `zeroize` writes zeros using `core::ptr::write_volatile` paired with compiler optimization barriers (`core::sync::atomic::compiler_fence` / inline asm barrier) to prevent LLVM dead-store elimination. `zeroize` `v1.8.x` has **zero active unpatched RustSec advisories** and is already privately wrapped by ChainTorrent's Ring 1 `boundary-wrappers/secret_wrapper`.
  - **Documented Hard Limitations (Best-Effort, Not Airtight):**
    1. *Move semantics:* Moving a stack value performs a bitwise `memcpy` and does **not** zero the source stack slot.
    2. *LLVM stack spills & registers:* Register allocation can spill intermediate secret bytes to compiler-managed stack slots not cleared when the Rust binding drops.
    3. *Dynamic `Vec` / `String` reallocations:* Growing a `Vec<u8>` or `String` copies to a larger allocation and frees the old buffer unzeroed into allocator free lists. Mitigation: pre-allocate fixed capacities (`Vec::with_capacity` / fixed `[u8; N]` inside `Box` / `Zeroizing<Box<[u8]>>` / `SecretWrapper`) so no reallocation occurs during input reading or KDF/AEAD operations.
    4. *`ZeroizeOnDrop` marker trap (`RUSTSEC-2026-0590`):* Manually implementing `ZeroizeOnDrop` without an actual `Drop` calling `.zeroize()` silently leaks secrets; always derive `ZeroizeOnDrop` or wrap in `Zeroizing<T>` / ChainTorrent's `SecretWrapper` with unit-tested drop erasure.
  - **OS Memory & Core-Dump Hardening:**
    - Prevent swap-to-disk of live secret pages where permitted (`mlock` on Unix; `VirtualLock` on Windows, bounded to small secret buffers like `holder_seed` and passphrase buffers so OS `RLIMIT_MEMLOCK` ceilings are never exceeded).
    - Disable core dumps for `apps/daemon` and recovery CLI processes (`prctl(PR_SET_DUMPABLE, 0)` on Linux, `RLIMIT_CORE = 0` on POSIX, `SetProcessMitigationPolicy` / WER exclusion on Windows) so crashes never write `holder_seed` or passphrases to disk.

---

## 4. JavaScript / TypeScript V8 & WebView Memory Boundary

- **Sources:**
  - MDN / ECMAScript String Immutability & TypedArray (`Uint8Array`) semantics; OWASP Node.js / Client-Side Secret Handling guidance.
- **Evidence level:** **reviewed**
- **Key Findings:**
  - **Immutable JS Strings Cannot Be Zeroized:** Every DOM `<input type="password">.value`, JSON IPC string, and VS Code `postMessage` string allocates immutable heap strings in V8 (Chromium/WebView2/Electron) or JavaScriptCore (WKWebView/WebKitGTK). JavaScript cannot overwrite them in place; they persist in heap memory until non-deterministic garbage collection reuses those pages (without zeroing freed memory).
  - **Even `Uint8Array.fill(0)` Has Limits:** While `Uint8Array` is mutable (and ChainTorrent's `tech-stack.md` mandates `.fill(0)` disposal on TypeScript secret buffers), ingesting a secret from a DOM `<input>` or JSON string already creates an immutable string copy before conversion, and V8's compacting generational GC can copy buffers during heap compaction.
  - **Architectural Consequence for ChainTorrent:** `shells/vscode-extension` and `apps/desktop`'s TypeScript webview MUST NEVER receive `holder_seed`, `publisher_derivation_seed`, or decrypted recovery payloads. Even recovery passphrases should enter directly into Rust (`apps/daemon`'s native prompt or `apps/cli`'s `/dev/tty`/`--passphrase-fd`) rather than passing through VS Code extension-host JS strings, extension logs, OutputChannels, or telemetry pipelines.
