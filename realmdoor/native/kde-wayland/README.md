# Native desktop helpers: KDE Plasma on Wayland (KWin)

These are the helpers `realmdoor` calls for a surface whose `backend` is `wayland`
(see `nativeOp()` in `realmdoor/src/realmdoor.mjs`). They are copied from the reference
deployment, where they run from `~/.local/bin`. Standing: **TESTED on the reference
deployment** (CachyOS, KDE Plasma 6, KWin Wayland); not yet packaged by the installer.

| File | What it does | Talks to |
|---|---|---|
| `new4-capture` | One full-workspace frame through KWin `ScreenShot2.CaptureWorkspace`, written as PNG with an atomic rename. The gateway falls back to `spectacle` if it fails. | KWin D-Bus (fd passing) |
| `new4-io-worker` | Persistent JSON-lines worker kept by the gateway: capture (PNG, or JPEG preview at native resolution), pointer read, verified move, click. Opens the bus and the ydotoold socket once; PNG deflate runs on all cores as one valid zlib stream. Multi-monitor: capture pixels are mapped to KWin logical coordinates through `kscreen-doctor -j`. | KWin D-Bus, ydotoold socket |
| `new4-cursor-dbus.py` | Owns `org.new4.Cursor`; keeps one KWin script loaded that reports every `cursorPosChanged`, writes the latest sample to `$XDG_RUNTIME_DIR/new4-kwin-pointer.json` with a 2 s heartbeat. Readers reject samples older than 5 s. | KWin scripting |
| `new4-pointer` | One-shot cursor query (temporary KWin script) and **verified** absolute positioning built from relative `ydotool` motion: the gain is recalibrated from what each step actually did, so pointer acceleration or device scaling converges instead of drifting. | KWin scripting, ydotool |
| `new4-type` | Layout-aware text input: reads the active KDE layout, resolves every character to evdev key + modifiers with xkbcommon, sends one `ydotool key` batch. No clipboard, no XWayland. Never sends Enter (newline/tab dropped and counted); refuses with Caps Lock on; refuses the whole string if any character is not on the layout (exit 3 = nothing sent). `--selftest` decodes the plan back through an xkb state. | KDE `org.kde.keyboard`, xkbcommon, ydotool |

## Why it is shaped this way

- **No screenshot-only guessing of the cursor.** Position comes from the compositor, and a
  move is reported as `verified` only when the compositor confirms the target.
- **Exit codes separate "nothing sent" from "outcome unknown".** The gateway relies on this:
  an unknown outcome is never retried blindly (`outcome_unknown`, see `new4_input`).
- **Non-US layouts work.** The reference deployment types through a Turkish Q layout.

## Known limits (not hidden)

- KDE/KWin only. GNOME/Mutter has no `ScreenShot2` or KWin scripting; it would need the
  xdg-desktop-portal ScreenCast/RemoteDesktop path.
- Input goes through `ydotoold` (uinput). Whoever can write to its socket can inject input;
  the socket must stay user-only.
- `new4-pointer` bounds targets to a configured 1920x1080 surface; `new4-io-worker` reads
  `NEW4_SURFACE_W` / `NEW4_SURFACE_H` and handles multi-monitor through kscreen.
- The opt-in paste path of `new4-type` (`NEW4_TYPE_MODE=paste`) needs a separate binary that
  is not part of this directory.

Requirements: python3, python-gobject, python-xkbcommon, ydotool (ydotoold running as the
user), qdbus6, kscreen-doctor, optional Pillow for JPEG previews.
