<p align="center">
  <a href="README.md"><img alt="English" src=".github/readme/lang-en-on.svg"></a>
  <a href="README-AR.md"><img alt="العربية" src=".github/readme/lang-ar-off.svg"></a>
</p>

# Rattib — instant file search and disk cleanup (Windows, Linux, macOS)

A native desktop app written in Rust with a Slint UI (no browser, no WebView). It scans your disk once, keeps an index of every file name, and then lets you:

- **Search** any file or folder instantly (`*.pdf`, several words, Arabic letter variants).
- See **where your space went**: a space map, largest files, forgotten files, duplicates.
- **Clean up safely**: temp files, browser and app caches, Recycle Bin, Windows updates — nothing is deleted until you confirm, and whatever would not go to the Recycle Bin says in red that you will lose it.
- **Bring deleted files back** (like Recuva, PhotoRec with TestDisk, and Disk Drill): by name from the drive's own lists, by contents from its free space, and from deleted partitions (below).
- Work on your servers over **SSH** like Termius: tabbed terminal, saved hosts, keys, tunnels, SFTP files, snippets, split view, a security check with a report and fixes, encrypted sync (below).
- **Update itself** with one click; releases are signed (below).
- Watch **performance** like Task Manager (CPU, memory, each disk, network, each GPU), read the **full device specs**, and check **disk health** (e.g. 92% healthy, 8% worn or faulty).

## Download

<p align="center">
  <a href="https://github.com/MalekHasan/Rattib/releases/latest/download/rattib-windows-x64.zip"><img alt="Download for Windows" src="https://img.shields.io/badge/Windows-Download-2ea44f?style=for-the-badge&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0xMSAzaDJ2MTAuMTdsMy41OS0zLjU4TDE4IDExbC02IDYtNi02IDEuNDEtMS40MUwxMSAxMy4xN3pNNSAxOWgxNHYySDV6Ii8%2BPC9zdmc%2B"></a>
  <a href="https://github.com/MalekHasan/Rattib/releases/latest/download/rattib-macos-arm64.dmg"><img alt="Download for macOS (Apple silicon)" src="https://img.shields.io/badge/macOS_(Apple_silicon)-Download-2ea44f?style=for-the-badge&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0xMSAzaDJ2MTAuMTdsMy41OS0zLjU4TDE4IDExbC02IDYtNi02IDEuNDEtMS40MUwxMSAxMy4xN3pNNSAxOWgxNHYySDV6Ii8%2BPC9zdmc%2B"></a>
  <a href="https://github.com/MalekHasan/Rattib/releases/latest/download/rattib-macos-x86_64.dmg"><img alt="Download for macOS (Intel)" src="https://img.shields.io/badge/macOS_(Intel)-Download-2ea44f?style=for-the-badge&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0xMSAzaDJ2MTAuMTdsMy41OS0zLjU4TDE4IDExbC02IDYtNi02IDEuNDEtMS40MUwxMSAxMy4xN3pNNSAxOWgxNHYySDV6Ii8%2BPC9zdmc%2B"></a>
  <a href="https://github.com/MalekHasan/Rattib/releases/latest/download/rattib-linux-x64.tar.gz"><img alt="Download for Linux" src="https://img.shields.io/badge/Linux-Download-2ea44f?style=for-the-badge&logo=data:image/svg%2Bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0xMSAzaDJ2MTAuMTdsMy41OS0zLjU4TDE4IDExbC02IDYtNi02IDEuNDEtMS40MUwxMSAxMy4xN3pNNSAxOWgxNHYySDV6Ii8%2BPC9zdmc%2B"></a>
</p>

| System | File | Needs |
|---|---|---|
| Windows | `rattib-windows-x64.zip` | Windows 10 or 11, 64-bit |
| macOS, Apple silicon (M1 and later) | `rattib-macos-arm64.dmg` | macOS 11 or later |
| macOS, Intel | `rattib-macos-x86_64.dmg` | macOS 11 or later |
| Linux | `rattib-linux-x64.tar.gz` | 64-bit, glibc 2.28 or later |

Not sure which Mac you have? Apple menu → **About This Mac**: "Chip: Apple M…" means Apple silicon, "Processor: Intel" means Intel. All files, older versions and the remote-control server (`rattib-server-linux-x64`) are on the [releases page](https://github.com/MalekHasan/Rattib/releases/latest).

## Getting started (Windows)

1. Unzip and run `rattib.exe`. If Windows shows "Windows protected your PC", click **More info → Run anyway** (the app isn't code-signed).
2. Click **Start scan**. Most PCs take one to three minutes.
3. Click **Install** (bottom of the sidebar) to add Desktop and Start-menu shortcuts.

Pages that belong together share a row in the sidebar: **Files & space**, **Clean up**, **My computer** and **Computers & servers**. Click a row to see its pages and click it again to close it; opening one closes the other, so the menu stays short.

The two buttons at the bottom of the sidebar switch the **language** (عربي / English) and the **theme** (dark / light). Your choice is saved in `%LOCALAPPDATA%\Rattib\settings.json`.

Some features (Windows Update files, component cleanup, health of some drives) need **administrator** rights: use the in-app "Restart as admin" button.

Works on Windows 10 and 11 (64-bit).

## Linux and macOS

- **Linux (x86-64, glibc 2.28+, X11 or Wayland):** unpack `rattib-linux-x64.tar.gz` and run `rattib`; **Install** in the sidebar adds it to the applications menu. Folder and file choosers use `zenity` or `kdialog`. The Trash is the system's own; Quick clean covers app, browser and developer caches in your home folder; Installed programs lists apt, Flatpak and Snap (rpm and pacman too). You can control any computer; to let someone control *this* one you need an **X11 (Xorg)** session — on Wayland the app says so. The system service (UAC / lock screen) is Windows-only.
- **macOS (11 or later):** download `rattib-macos-arm64.dmg` for Apple silicon (M1 and later) or `rattib-macos-x86_64.dmg` for Intel from [Download](#download), open it and drag Rattib to Applications. Open it the first time with right-click → Open (it isn't notarised). To build it yourself on a Mac: `cargo build --release && packaging/macos-bundle.sh target/release/rattib`. Being controlled needs the **Screen Recording** and **Accessibility** permissions. The Mac code type-checks but has **not been run on a real Mac yet** — treat it as experimental.
- There is no tray icon on Linux and macOS: with unattended access on, closing the window keeps Rattib running minimized; "Quit Rattib" is in Access settings.
- The window adapts to any screen size and display scaling (the sidebar collapses to icons, cards stack). If Rattib ever closes because of an error it says so and writes `crash.log` in its data folder (`%LOCALAPPDATA%\Rattib`, `~/.local/share/rattib`, `~/Library/Application Support/Rattib`).

## Recover deleted files (like Recuva, PhotoRec and Disk Drill)

What was in a deleted file stays on the drive until something else is written there. **Files & space → Recover deleted** looks for it, shows you what is still whole, and saves what you pick somewhere else. **Rattib never writes to the drive it searches.**

- **Quick scan (minutes):** reads the lists the drive itself keeps, so files come back with their names, folders and dates. NTFS, FAT32/FAT16/FAT12 and exFAT. Files that went through the Recycle Bin get their old name and folder back, even after it was emptied. On Windows it also looks in the Recycle Bin itself and in **restore points**.
- **Deep scan (an hour or more on a large drive):** does the quick scan, then reads all of the free space and recognises files by what is in them: photos (JPEG, PNG, GIF, WebP, HEIC, TIFF, PSD, and raw files such as CR2, CR3, NEF, ARW, DNG), video and sound (MP4, MOV, MKV, AVI, WMV, MTS, MP3, WAV, M4A, OGG/Opus, FLAC), documents (PDF, Word, Excel, PowerPoint, OpenDocument, EPUB, RTF), archives (ZIP, RAR, 7z), SQLite and Outlook files. These have no name, but photos and videos keep the date they were taken. It is the one for a drive that was **formatted** or is damaged; on NTFS it also finds names left over from before formatting.
- **Deleted partitions:** the space of a disk that no drive letter covers is listed separately. The deep scan finds the volumes that used to be there and lists their files. (It reads files out of them; it does not repair the partition table.)
- **The whole computer** searches every drive in one go. You can also open a **disk image** (`.img`, `.dd`, `.iso`), which needs no administrator rights.
- **Before saving** you see what to expect of each file (intact, likely intact, damaged, lost) and a look at photos and text files. Files whose contents are gone are counted but not offered. Saving keeps the old folders if you like, never writes over an existing file, and warns you when the folder is on the drive you are recovering from.
- **SSDs are different.** Windows has them wipe a file within minutes of its deletion (TRIM), and no program can bring that back. What usually can be: files in the Recycle Bin, very small files, and files that a restore point has a copy of. Rattib says so instead of listing files that would come back empty.
- **Stop using the drive** as soon as you miss a file: every download or installation may be written over it. If the drive makes odd noises, take it to a specialist first.

Reading a drive below its files needs administrator rights: on Windows Rattib restarts as administrator and comes back to this page; on Linux it asks for the password (through `pkexec`) and only a small helper that can do nothing but read runs as root. On Linux's own file systems (ext4 and others) deleting wipes the names, so only the deep scan finds files there. On macOS only drives you plug in are listed (the Mac's own disk is encrypted), and this has not been tried on a real Mac yet.

## Remote control (like TeamViewer)

See and control another computer that runs Rattib, as long as both are online.

- **On the computer that needs help:** open **Remote control**, click **Copy connection info** and send it to the helper. When they connect you are asked to **Allow** or **Decline**; a red bar shows while someone is connected, with a **Disconnect** button.
- **On the helper's computer:** open **Remote control**, paste the message into "Connect to another computer" and click **Connect**.
- End-to-end encrypted (iroh). The device ID is the encryption key, so it can't be impersonated. A password *and* approval are required; the password changes after every session; 5 wrong passwords pause incoming connections for 5 minutes.
- Direct connection when possible, otherwise through an encrypted relay (iroh's free public relays by default, or your own server — see below).
- In a session: switch between the other computer's **screens**, a two-way **shared clipboard** (text), and **Send files** in both directions (saved in Downloads → Rattib). Video is H.264, typically 1–5 Mbit/s; on a slower link frames are dropped instead of lagging.
- **Your own server, short numbers:** run `rattib-server` on any machine with a public address (`./rattib-server-linux --public <IP>`, open UDP 21116 and TCP 21117; or `--domain <name> --email <address>` for HTTPS with a free Let's Encrypt certificate, TCP 443 + UDP 7842). Paste the `rattib://…` code it prints into **Remote control → Access settings → Your own server** on each computer. Computers then get 9-digit numbers like `482 913 557`, and all traffic goes through your server, which only sees encrypted data. "Copy connection info" adds the server code to the message, so the helper just pastes it. A systemd unit is in `server/rattib-server.service`.
- **Unattended access:** set a permanent password (8+ characters, kept only as a PBKDF2 hash) to get into your own computer from anywhere without anyone approving. "Start Rattib with Windows" keeps it running hidden next to the clock; closing the window then leaves it in the tray.
- **UAC prompt and lock screen:** **Install the service** (asks for admin once). Rattib copies itself to `C:\Program Files\Rattib` and adds the **Rattib Remote Control** service, which runs an agent as SYSTEM in your session: it can see and use the UAC prompt, the lock screen and the sign-in screen, and keeps the computer reachable after a restart (use the permanent password then). If the window is closed when someone connects with the one-time password, a Windows message box asks Yes/No. Its settings live in `C:\ProgramData\Rattib` (SYSTEM and admins only). Ctrl+Alt+Del isn't supported.
- **Picture and speed:** the screen is sent as H.264 at exactly the size of your window (no blurry scaling), lighter while things move and sharpened as soon as they stop, up to 30 pictures a second, adapting to the link. When the other screen is larger than your window it has to shrink to fit, and shrunken text is always a little soft: **Actual size 1:1** above the picture shows it pixel for pixel instead and pans when the pointer nears an edge (like TeamViewer's "Original"); it is remembered. On Windows the controlled computer's wallpaper is replaced by black during a session, as TeamViewer does (roughly a third fewer bits while windows move), and put back afterwards; switch it off in Access settings.
- **Connection security:** everything between the two computers is end-to-end encrypted (QUIC with TLS 1.3, each device has its own key); relay servers, public or your own, only pass ciphertext. The password is never sent to anyone: each side proves it knows it (SPAKE2, bound to both device keys), so an impostor or a machine in the middle learns nothing and Rattib disconnects. Five wrong passwords pause incoming connections for five minutes, and the one-time password still needs a yes on the screen. Device key and settings are readable by your account only. Without HTTPS on your own server the session is still end-to-end encrypted, but the server token crosses the network in the clear: use `--domain` on networks you do not trust.

## SSH (like Termius)

The **SSH** page is a real terminal (colours, `top`, `vim`, `htop`, copy and paste, scrollback) in tabs, with what you need to manage servers:

- **Hosts:** save a server once (name, address, port, user, group, tags, key or password, and a snippet to run after connecting) and connect with one click; hosts are shown in groups. Or type `user@server:22` in the box at the top and press Enter for a quick connection. **Import from ~/.ssh/config** brings in the servers you already have.
- **From Termius:** **Import from Termius** reads the files that can be had from it, one or several at once: a CSV in Termius's own template (groups, labels, tags, addresses, ports, users, passwords), `~/.termius/sshconfig` as written by its command line tool (`termius export-ssh-config`) together with the keys it names, and private key files. Servers and keys you already have are left alone, and Telnet entries are skipped. The Termius app itself has no button that exports saved hosts, and Rattib does not open its encrypted data. A CSV with passwords can be read by anyone who opens it: delete it afterwards.
- **First connection:** Rattib shows the server's SHA256 fingerprint for you to check and remembers it. If it ever changes you are stopped with a red warning before anything is sent, since someone may be sitting in the middle.
- **Sign-in:** the chosen key, otherwise the keys in your `~/.ssh`, otherwise the password (saved, or asked — 3 tries), and keyboard-interactive servers too.
- **Keys:** **New key** makes an Ed25519 key and copies its public text for `~/.ssh/authorized_keys` on the server. Or paste an existing key (OpenSSH or PEM, with its passphrase if it has one).
- **Tunnels (port forwarding):** local (a port here reaches something behind the server, e.g. a database), remote (a port on the server reaches something here), and SOCKS5 (internet goes out through the server). Start and stop with one click and see how many connections are open. A listen address other than 127.0.0.1 gets a warning that the tunnel opens to the whole network.
- **Files (SFTP):** **Files** next to a host (or above the terminal) opens a two-pane tab: this computer and the server. Upload and download files and whole folders with progress and a **Stop** button, make folders, rename, and delete (after a confirmation — there is no recycle bin on the server). Downloads go to a temporary file first, so stopping leaves no half file, and nothing overwrites an existing file (it gets a name like `file (2).txt`). **Right-click** a file or folder of the server to open, download, rename or delete it, or to add a new file or folder; right-click beside them to add only. Opening a text file (up to 256 KB) shows it inside Rattib, where you can change it and save it back: it keeps its owner and permissions, and if someone changed it on the server in the meantime you are told before anything is written over. Other files are downloaded first and opened on this computer.
- **Snippets:** save a command or a few lines and run it from **Snippets** above the terminal, in the current session or in **all open sessions** at once. A snippet can also run by itself when you connect to a chosen host.
- **Security check:** **Security check** next to a host (or above the terminal) compares the server's settings with the known hardening standards (CIS, STIG, NIST, PCI-DSS): 130 checks on Linux, 102 on Windows Server 2016 and later. You get a score out of 100 and what is missing, the most dangerous first: why it matters, what was found, what to watch out for before you change it, and the command that fixes it. Save the report as a page for the browser, or the fixes as a script in which every command is commented out, for you to read first. Nothing starts until you press the button. Rattib then copies the checker (ServerGuard, about 2 MB, source in `serverguard/`) over the same SSH connection to a temporary folder that only you can open, runs it, with sudo if you allow it, and removes it when it is done, when you stop it, and when the connection breaks. It only reads: it changes no setting, and the result goes to you and nowhere else.
- **Split view:** **Split** opens a second session to the same server next to the first. Keys go to the half you clicked (green frame).
- **Copy and paste:** select with the mouse (double-click for a word, triple-click for a line); Ctrl+Shift+C / Ctrl+Shift+V (Cmd on a Mac, or Shift+Insert); right-click copies the selection, or pastes when nothing is selected. Programs that use the mouse (`htop`, `mc`) get the clicks.
- **Sync between your computers:** hosts, keys, saved passwords, snippets, tunnels and fingerprints sync **end-to-end encrypted** (ChaCha20-Poly1305) through your own `rattib-server` (version 1.1 or newer). On the first computer: SSH → Sync → **Turn on sync**, copy the code (`rattib-sync:…`), and on each other computer paste it and click **Join**. The server only sees ciphertext and never has the key. The code is a secret: whoever has it can see your servers and their passwords. Sync runs after every change and every 10 minutes; if two computers change the same host the newest change wins, and deletions reach everyone.
- **Where it is kept:** `ssh.json` in Rattib's data folder, readable by your account only. Passwords and private keys are sealed with DPAPI on Windows (they only open under your account on that computer); on Linux and macOS they are protected by the file's permissions (your account only), not yet by the system keychain.
- **Not there yet:** Telnet, serial ports, Mosh, and jump hosts (ProxyJump). They come in a later phase.

## Updates

Rattib checks for a new version by itself (shortly after it opens, then every 6 hours) and shows a **New version** card in the sidebar. **Update** shows what is new; **Update now** downloads it, verifies it, replaces itself and opens again. The service (if installed) is updated too, with one administrator prompt on Windows. Nothing is updated without your click, and automatic checks can be switched off from **Check for updates** under the sidebar.

- Every release is **signed** (Ed25519). Rattib only installs it if the signature is valid for the key built into it, the version is newer than yours, and the downloaded file has exactly the size and SHA-256 written in the signed list; otherwise the file is deleted and nothing changes.
- Updates come from the project's [GitHub Releases](https://github.com/MalekHasan/Rattib/releases). Windows and Linux replace the program file; on macOS the new dmg is opened for you.

**Publishing a release (for the project owner):**

1. Once: in the repository, **Settings → Secrets and variables → Actions → New repository secret**, name `RATTIB_SIGN_KEY`, value the secret signing key (64 hex characters). Keep a copy somewhere safe off the computer: if it is lost you cannot sign releases that existing installations accept. Never put it in the code or send it to anyone.
2. Bump `version` in `Cargo.toml`, add the release notes to `res/notes.json` (Arabic and English), and push the commit to `main`.
3. Tag and push, for example `git tag v1.0.1 && git push origin v1.0.1`. The workflow builds Windows, Linux and macOS (Apple silicon and Intel), writes `rattib-update.json` and its signature `rattib-update.json.sig`, and publishes them with the files as a release. If `RATTIB_SIGN_KEY` is not set it stops before publishing anything.
4. The [Download](#download) buttons always point at the newest release, and installed copies offer it within six hours (or right away from **Check for updates**).

This repository stores its history with SHA-256 object IDs, which `actions/checkout` cannot fetch, so the workflow checks the code out with plain `git` commands.

To test without GitHub, `RATTIB_UPDATE_URL=<folder URL with rattib-update.json and .sig>` makes Rattib look there instead (the signature must still be valid); `rattib --update-check` prints the result as JSON.

## Use it from Claude Code or any LLM

Rattib is also a **tool for language models**: the model asks Rattib, and Rattib answers from its saved index in milliseconds instead of the model crawling the disk file by file. It is the same `rattib` / `rattib.exe` file; the window does not need to be open. The **Connect to AI** page in the app shows every line below with your own path and a copy button.

- **Claude Code** (once, in a terminal): `claude mcp add --scope user rattib -- "<path to rattib>" --mcp`, then check with `claude mcp list` (rattib … Connected). Now just ask: "what are my 10 biggest files?", "find my rental contract", "why is the disk full, and what can I clean?".
- **Any MCP client** (Claude Desktop, Cursor, VS Code, Windsurf…): add `{"mcpServers": {"rattib": {"command": "<path to rattib>", "args": ["--mcp"]}}}` to the client's MCP settings file.
- **Any other model with function calling** (OpenAI, Gemini, Ollama, local models…), no MCP needed: `rattib --tools` prints the tool definitions as JSON (OpenAI format; `--tools anthropic` or `--tools mcp` for the others), and `rattib --call <tool> "query=*.pdf" limit=5` runs one tool and prints its result as JSON. Arguments are `name=value` pairs (repeat a name for a list: `paths=a paths=b`), one JSON object, or `-` to read JSON from stdin (best from a program). Exit code 0 = result, 1 = the tool reported an error (`{"error": "…"}`), 2 = wrong usage.

```python
import json, subprocess
RATTIB = "/path/to/rattib"
tools = json.loads(subprocess.run([RATTIB, "--tools"], capture_output=True).stdout)   # pass to the model

def call(name, args):                                                                 # when it asks for a tool
    r = subprocess.run([RATTIB, "--call", name, "-"], input=json.dumps(args).encode(), capture_output=True)
    return r.stdout.decode("utf-8")
```

**Tools:** `status` (drives, last scan, whether changes are allowed), `search_files` (instant name search: patterns, several words, kind, size, inside a folder), `list_folder` (contents biggest first, with sub-folder totals), `largest_files`, `file_types`, `cleanup_plan` (suggestions with sizes, "safe" or "review"), `find_duplicates` (by content), `installed_programs`, `system_info` (hardware, disk health and temperature, current load), `rescan`, `show_in_file_manager`, and — only when allowed — `move_to_trash` and `clean_up`.

**Permissions and privacy**

- **Read-only by default.** `move_to_trash` and `clean_up` are not even listed unless you switch on **Let the AI make changes** on the Connect to AI page (or start the server with `--allow-changes`); `--read-only` forces it off.
- **No model can remove anything by itself, even when allowed.** Every `move_to_trash` / `clean_up` call opens a window of Rattib's own (not the AI program's) on your screen. It takes two steps. First you see **what removing each item would do**: its name, place and size, how many files it holds and of what kind, when it was last changed, and what goes with it (a code project with work you have not pushed, a program's settings, the copy in OneDrive), next to a tick box that is **not ticked**. Then, for what you ticked, it says once more what is about to happen, with a **red warning if you will lose the files for good**, and shows the button that confirms it. Only what you tick and confirm is removed, and the model is told what you approved and what you did not. Refusing, closing the window, not answering for five minutes, or having no screen to show it on all mean nothing is removed. No flag or command skips the window (`--allow-changes` does not), and after a refusal the model cannot pop it up again straight away.
- Even with your approval: your files only ever go to the Recycle Bin / Trash (what has no bin to go to, for example on a USB stick, is refused), system files, programs and your main folders (home, Desktop, Documents…) are refused, and uninstalling programs and remote control are not exposed at all. `clean_up` permanently empties only the "safe" suggestions (caches, temporary files, the Recycle Bin itself).
- The link is a local pipe on your computer (stdin/stdout between the two programs). Rattib opens no network port for it, so nothing outside the computer can reach it.
- The model only ever gets file **names**, paths, sizes and dates, never file contents (finding duplicates reads files on your computer to compare them; nothing of their contents leaves it). Rattib itself sends nothing anywhere. But whatever the model asks for (names, paths, sizes) goes to the AI program you connected, which passes it to the model's provider. Use a local model if nothing may leave the computer.
- If the model runs `rescan` while Rattib's window is open, the window keeps showing its older scan until you rescan there or reopen it. If you move the Rattib file, connect again (the path changed) — best click **Install** first.
- **Updating while Claude is open:** **Install** in the new version works even while Claude is using Rattib, but Claude keeps running the old version until you quit it completely (also from next to the clock) and open it again.

For developers: MCP over stdio, both the stateless revision (2026-07-28, `server/discover`) and the handshake versions (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05). `python3 tools/mcp_check.py <path to rattib>` exercises everything on a temporary folder without touching your files (and checks that a removal nobody approved on screen removes nothing).

## Contributing

Rattib is not open source, but anyone can read the code and [open an issue](https://github.com/MalekHasan/Rattib/issues). Only collaborators the owner invites can push, and changes reach `main` only after the owner approves them. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright (c) 2026 MalekHasan. All rights reserved. You may download and use the official releases for free, read the code and build it unchanged for yourself; you may not modify it, redistribute it or reuse it in other programs without written permission. Third-party parts (fonts, Rust libraries) keep their own licenses. Full terms: [LICENSE](LICENSE).
