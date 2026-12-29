# Desktop UI toolkit: open a research area to replace or confirm Tauri

- **Kind:** decision
- **Status:** `open`
- **Source:** Owner statements in a session with the owner outside orchestration, 2026-12-27; no role run and no `validate-discovery` verdict.
  - "I've been thinking about reworking the requirements to spec Rust GPUI instead of Tauri, the Tauri choice reflexive for supporting a multi-head application, but I'm not sure that reflex stands for this specific implementations needs."
  - "Your change would be a research item, much like the root recovery ceremony was a research item that resolved last night."
  - "Don't move to an active workspace yet, write it up as an owner's queue item and I'll pick it up from there."
- **Question:** Should research area `desktop-ui-toolkit` be opened with the frame below, and what does the owner add, change, or remove in it?
- **Blocks:** research area `desktop-ui-toolkit` (not opened). This item holds no build path and no milestone's refine; see **Timing**.
- **Resolution:** (pending owner)

## Where the choice is fixed

- [MVP Application Requirements.md](<../research/MVP Application Requirements.md>), line 26: a deployable application with a graphical user interface MUST use Tauri. The planning documents carry this forward, including `technical-approach.md`, `system-architecture.md`, `tech-stack.md` ("Fixed"), `technical-requirements.md`, and `milestones.md`.
- [concept.md](../planning/concept.md), Constraints: TypeScript is restricted to the VS Code extension and the `npx` launcher. The planned Tauri webview is plain TypeScript. Existing planning documents prevail over the concept record where they conflict, so this is a tension to settle, not a ruling against Tauri.
- [root-custody-recovery-ux-conclusion.md](../research/root-custody-recovery-ux-conclusion.md): webviews never receive recovery secrets (`X-UX-01`), and desktop passphrase entry is a "daemon-owned native accessible Rust dialog". Its [notebook](../research/root-custody-recovery-ux-research-notebook.md) (line 246) names AppKit, Win32/WinUI, and GTK for that dialog.
- `apps/desktop` and `apps/daemon` are not started, so no built folder changes.

## Proposed frame

For the owner to confirm or change. Only the owner's statements enter a requirements file.

- **Objective:** Find how ChainTorrent draws its desktop application and its passphrase dialog, derived from what this product needs, without assuming Tauri.
- **Gated document:** `technical_approach`, proposed as the earliest revisable chain document that makes the choice. `feature_spec` is earlier and names Tauri as a surface; it changes through the owner record, not the conclusion.

| Proposed requirement | Basis |
| --- | --- |
| Runs on Windows, macOS, and Linux | supported platforms, `tech-stack.md` |
| Meets the platform accessibility baselines on each | `IC-10`, `SC 3.3.8` |
| No recovery secret enters a webview | `X-UX-01`, `CR-07` |
| Settings, health, and repair match the CLI and the extension | `IC-04`, `IC-08`, `SI-16`, `RO-05` |
| Dependencies pass the license and advisory rules | `NF-M13`, `deny.toml` |
| The concluded recovery ceremony is unchanged | `IW-05`, root custody recovery conclusion |

| Open interpretation | Settled by |
| --- | --- |
| Whether any MVP desktop surface needs a webview | mapping the desktop requirements to surfaces |
| Whether one toolkit serves both the application and the passphrase dialog | comparing candidates against both |
| Which toolkits meet `IC-10` with real screen readers on each OS | primary sources and measured checks |
| Which process shows the passphrase dialog when the daemon runs as an OS service | each OS's service and session model |
| How `C-KIT-COMPANION-SHEET` is printed without a webview | each OS's print facilities |
| How much visual finish matters | the owner |

## Unverified leads

Gathered 2026-12-27 for this discussion. None is evidence until the area reads and checks it.

- **GPUI:** crates.io lists 0.3.0, Apache-2.0, for Windows, macOS, and Linux; its README warns of breaking changes before 1.0. Its accessibility [tracking issue](https://github.com/zed-industries/gpui/issues/679) shows 0 of 8 sub-issues complete, including [editable text fields](https://github.com/zed-industries/gpui/issues/274). As it stands it appears not to meet `IC-10`.
- **`egui`:** a search summary reports AccessKit support on by default in `eframe`, with Linux screen-reader support the weaker case.
- **Slint:** its [pricing page](https://slint.dev/pricing) offers GPLv3, a free individual license, and paid licenses.
- **Tauri 2:** search results show it still using GTK3 bindings on Linux, which are [listed as unmaintained](https://osv.dev/vulnerability/RUSTSEC-2024-0413). `deny.toml` sets `unmaintained = "all"`, so it would probably need an exception.
- **Service sessions:** Windows services generally cannot show windows on the user's desktop (general knowledge, no source read). A search of `docs/research` for session 0 and its launch APIs found nothing.

## Timing

- Gating `technical_approach` does not hold any milestone's refine: [refine](../agents/process/roles/planning/refine.md) waits only for areas gated as `milestone <name>`, and an area names one document or one milestone.
- "Shared installation coordinator and local daemon composition roots" includes the passphrase dialog, and "Onboarding TypeScript shells and desktop/CLI control surfaces" includes `apps/desktop`. Both serve `US-DEV-SELF-HOST`. If either is refined before the area concludes, it is refined against Tauri and the dialog as now written.
- **Second decision for the owner:** whether to hold those two refines until the area concludes. Holding them can delay Story 1. To hold them, add both to **Blocks**, and keep them held after the status becomes `awaiting research desktop-ui-toolkit`: [owner-queue.md](../agents/process/orchestration/owner-queue.md) states the hold only for `open` and `answered, awaiting planning update`.

## When the owner picks it up

An [interview](../agents/process/roles/document/interview.md) turn writes `docs/research/desktop-ui-toolkit-requirements.md` from the owner's answers, adds the area's line to Research Areas in `concept.md`, and sets this item to `awaiting research desktop-ui-toolkit`. Nothing is opened or changed before then.
