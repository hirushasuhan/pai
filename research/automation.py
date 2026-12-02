"""Lightweight, pure-stdlib computer and browser automation for PAI Shell.

Handles natural-language (English and Singlish) and slash-command desktop/web
automation without third-party GUI dependencies or ctypes imports:
  - AI-drafted (or offline-template) email composition in Gmail / Outlook / mailto:
  - Google and YouTube searches in the default web browser
  - Opening common web apps, URLs, and user folders (Downloads, Desktop, Documents)
  - Launching safe allowlisted desktop applications (e.g. Notepad, Calculator)
  - Typing/pasting text into Notepad via safe PowerShell stdin + clipboard
"""

from __future__ import annotations

import base64
import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_URL_RE = re.compile(r"\b((?:https?://|www\.)[^\s<>'\"]+)\b", re.IGNORECASE)

_WEB_SHORTCUTS: Dict[str, str] = {
    "gmail": "https://mail.google.com/",
    "mail": "https://mail.google.com/",
    "youtube": "https://www.youtube.com/",
    "yt": "https://www.youtube.com/",
    "google": "https://www.google.com/",
    "github": "https://github.com/",
    "drive": "https://drive.google.com/",
    "google drive": "https://drive.google.com/",
    "calendar": "https://calendar.google.com/",
    "maps": "https://maps.google.com/",
    "google maps": "https://maps.google.com/",
    "translate": "https://translate.google.com/",
    "chatgpt": "https://chatgpt.com/",
    "outlook": "https://outlook.live.com/mail/",
    "docs": "https://docs.google.com/",
    "sheets": "https://sheets.google.com/",
    "telegram": "https://web.telegram.org/",
}

# Strict allowlist of safe user-facing desktop applications (no shell=True).
_APP_ALLOWLIST: Dict[str, Tuple[str, List[str]]] = {
    "notepad": ("Notepad", ["notepad.exe"]),
    "note pad": ("Notepad", ["notepad.exe"]),
    "calculator": ("Calculator", ["calc.exe"]),
    "calc": ("Calculator", ["calc.exe"]),
    "paint": ("Paint", ["mspaint.exe"]),
    "mspaint": ("Paint", ["mspaint.exe"]),
    "explorer": ("File Explorer", ["explorer.exe"]),
    "file explorer": ("File Explorer", ["explorer.exe"]),
    "task manager": ("Task Manager", ["taskmgr.exe"]),
    "taskmgr": ("Task Manager", ["taskmgr.exe"]),
    "settings": ("Windows Settings", ["explorer.exe", "ms-settings:"]),
    "vscode": ("VS Code", ["code"]),
    "vs code": ("VS Code", ["code"]),
    "terminal": ("Windows Terminal", ["wt.exe"]),
    "powershell": ("PowerShell", ["powershell.exe"]),
    "snipping tool": ("Snipping Tool", ["snippingtool.exe"]),
    "chrome": ("Google Chrome", ["chrome.exe"]),
    "google chrome": ("Google Chrome", ["chrome.exe"]),
    "edge": ("Microsoft Edge", ["msedge.exe"]),
    "microsoft edge": ("Microsoft Edge", ["msedge.exe"]),
    "brave": ("Brave Browser", ["brave.exe"]),
    "firefox": ("Mozilla Firefox", ["firefox.exe"]),
    "spotify": ("Spotify", ["spotify.exe"]),
    "discord": ("Discord", ["discord.exe"]),
    "telegram": ("Telegram", ["telegram.exe"]),
    "telegram desktop": ("Telegram", ["telegram.exe"]),
    "word": ("Microsoft Word", ["winword.exe"]),
    "excel": ("Microsoft Excel", ["excel.exe"]),
    "powerpoint": ("Microsoft PowerPoint", ["powerpnt.exe"]),
    "zoom": ("Zoom", ["zoom.exe"]),
    "slack": ("Slack", ["slack.exe"]),
    "whatsapp": ("WhatsApp", ["explorer.exe", "whatsapp:"]),
    "whatsapp desktop": ("WhatsApp", ["explorer.exe", "whatsapp:"]),
    "antigravity": ("Antigravity IDE", ["C:\\Users\\hp\\AppData\\Local\\Programs\\Antigravity IDE\\Antigravity IDE.exe"]),
    "antigravity ide": ("Antigravity IDE", ["C:\\Users\\hp\\AppData\\Local\\Programs\\Antigravity IDE\\Antigravity IDE.exe"]),
}

_FOLDER_MAP: Dict[str, str] = {
    "downloads": "Downloads",
    "download": "Downloads",
    "desktop": "Desktop",
    "documents": "Documents",
    "document": "Documents",
    "pictures": "Pictures",
    "music": "Music",
    "videos": "Videos",
}

_CODE_OR_QUESTION_GUARD = (
    "what is ",
    "how to ",
    "how does ",
    "explain ",
    "define ",
    "write a script",
    "write code",
    "write a python",
    "create a script",
    "generate code",
    "python script",
    "code to ",
    "index.html",
    "script.js",
    "style.css",
    ".py",
    ".js",
    ".html",
    ".css",
    ".json",
)

_DANGEROUS_CMD_GUARD = (
    "rm -rf",
    "rmdir",
    "del /",
    "del *",
    "/c del",
    "-command remove-item",
    "remove-item",
    "format ",
    "drop database",
    "drop table",
)


def _emit(stream: Any, msg: str) -> None:
    if stream is None:
        return
    try:
        stream.write(msg + "\n")
        stream.flush()
    except Exception:
        pass


def format_automation_help() -> str:
    """Return concise help text for /auto, /mail, /whatsapp, /antigravity, /web, and /weather commands."""
    return (
        "Computer, Browser & Antigravity Automation (/auto, /mail, /whatsapp, /antigravity, /web, /weather):\n"
        "  /antigravity <prompt>     - Open Antigravity IDE and steer autonomous agy agent until task completion\n"
        "  /agy <prompt>             - Alias for /antigravity\n"
        "  /weather [city]           - Get real-time live weather forecast (Open-Meteo API)\n"
        "  /web <query>              - Search live web knowledge and Wikipedia/DuckDuckGo online\n"
        "  /mail [to/topic]          - Draft email and open Gmail/Outlook compose with To, Subject & Body\n"
        "  /whatsapp [who/msg]       - Open WhatsApp desktop app or pre-fill message to contact/phone\n"
        "  /auto <instruction>       - Automate browser search, weather, web apps, folders, or safe apps\n"
        "Examples:\n"
        "  antigravity open karala Three.js 3D game ekak hadanna\n"
        "  /agy create a snake game with sound effects in HTML5 canvas\n"
        "  mata ada wether eka hoyala denna\n"
        "  /weather Kandy | /web python asyncio tutorial\n"
        "  mail ekak danna john@example.com ta meeting eka postpone karanna kiyala\n"
        "  whatsapp eke Kasun ta Hello kiyala yawanna\n"
        "  notepad open karala Hello Hirusha type karanna\n"
        "  open calculator | open downloads | copy Hello World to clipboard\n"
        "Allowed desktop apps: " + ", ".join(sorted({label for label, _ in _APP_ALLOWLIST.values()}))
    )


def build_compose_url(
    to: str = "",
    subject: str = "",
    body: str = "",
    provider: str = "gmail",
) -> str:
    """Build a browser compose URL with pre-filled To, Subject, and Body."""
    prov = (provider or "gmail").strip().lower()
    if prov == "outlook":
        params: Dict[str, str] = {}
        if to:
            params["to"] = to
        if subject:
            params["subject"] = subject
        if body:
            params["body"] = body
        qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        base = "https://outlook.live.com/mail/0/deeplink/compose"
        return f"{base}?{qs}" if qs else base

    if prov == "mailto":
        params = {}
        if subject:
            params["subject"] = subject
        if body:
            params["body"] = body
        qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        addr = urllib.parse.quote(to.strip()) if to else ""
        return f"mailto:{addr}?{qs}" if qs else f"mailto:{addr}"

    # Default: Gmail web compose
    params = {"view": "cm", "fs": "1"}
    if to:
        params["to"] = to
    if subject:
        params["su"] = subject
    if body:
        params["body"] = body
    qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    return f"https://mail.google.com/mail/?{qs}"


def copy_to_clipboard(text: str) -> bool:
    """Copy text to the OS clipboard using safe stdin (no shell string interpolation)."""
    if not text:
        return False
    try:
        if sys.platform.startswith("win") or os.name == "nt":
            ps_script = "$t = [Console]::In.ReadToEnd(); Set-Clipboard -Value $t"
            proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                input=text,
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=6,
                check=False,
            )
            return proc.returncode == 0
        if sys.platform == "darwin" and shutil.which("pbcopy"):
            proc = subprocess.run(
                ["pbcopy"],
                input=text,
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=5,
                check=False,
            )
            return proc.returncode == 0
        for cmd in (["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cmd[0]):
                proc = subprocess.run(
                    cmd,
                    input=text,
                    text=True,
                    encoding="utf-8",
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                return proc.returncode == 0
    except Exception:
        return False
    return False


def parse_email_intent(prompt: str) -> Dict[str, str]:
    """Extract recipient, provider, subject hint, and topic from natural email text."""
    text = (prompt or "").strip()
    lower = text.lower()

    email_match = _EMAIL_RE.search(text)
    to_addr = email_match.group(1) if email_match else ""

    provider = "gmail"
    if "outlook" in lower or "hotmail" in lower:
        provider = "outlook"
    elif "mailto" in lower or "default mail" in lower:
        provider = "mailto"

    subj_match = re.search(r"(?:subject|sub|title)\s*[:=]\s*[\"']?([^\"'\n;]+)", text, re.IGNORECASE)
    body_match = re.search(r"(?:body|message|msg|content)\s*[:=]\s*[\"']?(.+)$", text, re.IGNORECASE | re.DOTALL)

    explicit_subject = subj_match.group(1).strip() if subj_match else ""
    explicit_body = body_match.group(1).strip() if body_match else ""

    # Detect role recipient if no direct email address found
    recipient_role = ""
    if not to_addr:
        m_role = re.search(
            r"\b(?:to\s+(?:my\s+)?|ta\s+)(boss|manager|team|hr|teacher|doctor|client|colleague|[a-zA-Z0-9_-]{2,20})\b",
            text,
            re.IGNORECASE,
        )
        reserved_roles = ("mail", "email", "send", "write", "compose", "me", "tomorrow", "today", "leave", "office")
        if m_role and m_role.group(1).lower() not in reserved_roles:
            recipient_role = m_role.group(1).strip().title()

    # Clean conversational filler out of topic
    topic = text
    if email_match:
        topic = topic.replace(email_match.group(0), " ")
    if recipient_role:
        topic = re.sub(rf"\b(?:to\s+(?:my\s+)?)?{re.escape(recipient_role)}\b", " ", topic, flags=re.IGNORECASE)
    topic = re.sub(
        r"\b(can you|could you|please|pls|mata|oni|one|open|my|mail\s*box|mailbox|mail ekak|email ekak|e-mail|email|mail|danna|yawanna|send|write|compose|karanna|type|auto|browser|eke|wela|ta|to|kiyala|and|a|an)\b",
        " ",
        topic,
        flags=re.IGNORECASE,
    )
    topic = re.sub(r"\s+", " ", topic).strip(" ,.;:-")

    return {
        "to": to_addr,
        "recipient_role": recipient_role,
        "provider": provider,
        "explicit_subject": explicit_subject,
        "explicit_body": explicit_body,
        "topic": topic,
        "raw": text,
    }


def _build_fallback_email(prompt: str, parsed: Dict[str, str]) -> Tuple[str, str]:
    """Build a crisp deterministic subject & body when local AI is unavailable or fails."""
    explicit_subj = parsed.get("explicit_subject", "").strip()
    explicit_body = parsed.get("explicit_body", "").strip()
    topic = parsed.get("topic", "").strip()
    to_addr = parsed.get("to", "").strip()
    recipient_role = parsed.get("recipient_role", "").strip()

    if explicit_subj and explicit_body:
        return explicit_subj, explicit_body

    recipient_name = recipient_role or "Team"
    if to_addr and "@" in to_addr:
        local_part = to_addr.split("@", 1)[0]
        cleaned = re.sub(r"[._-]+", " ", local_part).strip()
        if cleaned:
            recipient_name = cleaned.title()

    # Check for leave / out-of-office intent
    topic_lower = topic.lower()
    is_leave = any(w in topic_lower for w in ("leave", "niwadu", "vacation", "day off", "absent", "off tomorrow", "leave tomorrow"))
    if is_leave:
        subject = explicit_subj or "Leave Request - Tomorrow"
        body = explicit_body or (
            f"Hi {recipient_name},\n\n"
            "I would like to formally request leave for tomorrow. "
            "I will ensure all urgent matters are completed or handed over beforehand, and I will be reachable by phone in case of an emergency.\n\n"
            "Thank you for your understanding.\n\n"
            "Best regards,"
        )
        return subject, body

    if explicit_subj:
        subject = explicit_subj
    elif topic:
        words = topic.split()
        short_topic = " ".join(words[:7])
        subject = short_topic[:1].upper() + short_topic[1:] if len(words) > 0 else "Quick Update"
    else:
        subject = "Quick Update"

    if explicit_body:
        body = explicit_body
    elif topic:
        body = (
            f"Hi {recipient_name},\n\n"
            f"I am writing regarding: {topic}.\n\n"
            "Please let me know your thoughts or if you need any further details.\n\n"
            "Best regards,"
        )
    else:
        body = (
            f"Hi {recipient_name},\n\n"
            "I hope you are doing well. Following up with a quick note.\n\n"
            "Best regards,"
        )
    return subject, body


def _is_repetitive_or_corrupt_draft(subject: str, body: str) -> bool:
    """Reject hallucinated repetition loops or oversized drafts unsuitable for compose URLs."""
    if not subject or not body:
        return True
    if len(body) > 1500:
        return True
    lower_all = f"{subject} {body}".lower()
    if any(leak in lower_all for leak in ("kiyala", "ekak danna", "ekak yawanna")):
        return True
    words = re.findall(r"[a-zA-Z]+", body.lower())
    if len(words) >= 24:
        unique_ratio = len(set(words)) / len(words)
        if unique_ratio < 0.35:
            return True
    return False


def _parse_ai_email_draft(raw_text: str) -> Optional[Tuple[str, str]]:
    """Parse SUBJECT: ... and BODY: ... from AI output with sanity/loop checks."""
    if not raw_text or not raw_text.strip():
        return None
    subj = ""
    body = ""
    m_subj = re.search(r"(?im)^\s*SUBJECT\s*:\s*(.+)$", raw_text)
    if m_subj:
        subj = m_subj.group(1).strip().strip('"').strip("'")
    m_body = re.search(r"(?ims)^\s*BODY\s*:\s*\n?(.+)$", raw_text)
    if m_body:
        body = m_body.group(1).strip()
    if subj and body and not _is_repetitive_or_corrupt_draft(subj[:160], body):
        return subj[:160], body
    return None


def compose_email_with_model(
    prompt: str,
    parsed: Optional[Dict[str, str]] = None,
    stream: Any = None,
    executor: Optional[Callable[[List[str]], int]] = None,
    model_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[str, str, bool]:
    """Draft email subject and body using local AI when reachable, else fallback.

    Returns (subject, body, used_ai).
    """
    info = parsed or parse_email_intent(prompt)
    if info["explicit_subject"] and info["explicit_body"]:
        return info["explicit_subject"], info["explicit_body"], False

    clean_topic = info.get("topic") or prompt
    recipient_hint = info.get("to") or info.get("recipient_role") or "(unspecified)"
    ai_prompt = (
        "Write a concise, polite English email in under 100 words with NO repetition. "
        "Output ONLY two sections in this exact format and nothing else:\n"
        "SUBJECT: <concise subject line>\n"
        "BODY:\n<3 to 5 clear sentences ready to send>\n\n"
        f"Recipient: {recipient_hint}\n"
        f"Topic: {clean_topic}"
    )

    # 1. Direct model callable (used by desktop bridge server or in-process callers)
    if model_fn is not None:
        try:
            raw_ai = model_fn(ai_prompt)
            if raw_ai:
                parsed_draft = _parse_ai_email_draft(raw_ai)
                if parsed_draft:
                    subj = info["explicit_subject"] or parsed_draft[0]
                    body = info["explicit_body"] or parsed_draft[1]
                    return subj, body, True
        except Exception:
            pass

    # 2. CLI executor (used by shell.py)
    if executor is not None:
        prev_failover = os.environ.get("PAI_DISABLE_CHAT_FAILOVER")
        os.environ["PAI_DISABLE_CHAT_FAILOVER"] = "1"
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                rc = executor(["chat", "--", ai_prompt])
            combined = buf_out.getvalue()
            if rc == 0:
                parsed_draft = _parse_ai_email_draft(combined)
                if parsed_draft:
                    subj = info["explicit_subject"] or parsed_draft[0]
                    body = info["explicit_body"] or parsed_draft[1]
                    return subj, body, True
        except Exception:
            pass
        finally:
            if prev_failover is None:
                os.environ.pop("PAI_DISABLE_CHAT_FAILOVER", None)
            else:
                os.environ["PAI_DISABLE_CHAT_FAILOVER"] = prev_failover

    subj, body = _build_fallback_email(prompt, info)
    return subj, body, False


def open_email_compose(
    to: str = "",
    subject: str = "",
    body: str = "",
    provider: str = "gmail",
    recipient_hint: str = "",
    stream: Any = None,
) -> Tuple[bool, str]:
    """Open the user's browser with a pre-filled email compose window."""
    url = build_compose_url(to=to, subject=subject, body=body, provider=provider)
    copied = copy_to_clipboard(body) if body else False
    try:
        opened = webbrowser.open(url, new=2)
    except Exception as exc:
        return False, f"Failed to open browser for email compose: {exc}"

    if not opened:
        # On some Windows setups webbrowser.open can return False even after ShellExecute;
        # attempt explicit cmd/start fallback only on Windows if webbrowser returned False.
        if sys.platform.startswith("win") or os.name == "nt":
            try:
                os.startfile(url)  # type: ignore[attr-defined]
                opened = True
            except Exception as exc:
                return False, f"Could not launch browser compose window: {exc}"

    target_display = to or (f"{recipient_hint} (fill in email address)" if recipient_hint else "(fill in recipient)")
    summary_lines = [
        f"Opened {provider.capitalize()} compose in browser:",
        f"  To      : {target_display}",
        f"  Subject : {subject}",
        f"  Body    : {body.splitlines()[0][:80]}{'...' if len(body) > 80 else ''}",
    ]
    if copied:
        summary_lines.append("  Clipboard: Email body copied to clipboard as backup.")
    summary_lines.append("Review the pre-filled email in your browser and click Send when ready.")
    msg = "\n".join(summary_lines)
    _emit(stream, msg)
    return bool(opened), msg


def _resolve_executable(cmd_args: List[str]) -> List[str]:
    """Resolve executable path on Windows if bare binary name is not in PATH."""
    if not cmd_args:
        return cmd_args
    exe = cmd_args[0]
    if os.path.isabs(exe) or exe.lower() in ("explorer.exe", "wt.exe", "calc.exe", "notepad.exe", "mspaint.exe", "cmd.exe"):
        return cmd_args
    found = shutil.which(exe)
    if found:
        return [found] + cmd_args[1:]

    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    app_data = os.environ.get("APPDATA", "")

    candidates_map: Dict[str, List[str]] = {
        "chrome.exe": [
            os.path.join(prog_files, r"Google\Chrome\Application\chrome.exe"),
            os.path.join(prog_files_x86, r"Google\Chrome\Application\chrome.exe"),
            os.path.join(local_app_data, r"Google\Chrome\Application\chrome.exe"),
        ],
        "msedge.exe": [
            os.path.join(prog_files_x86, r"Microsoft\Edge\Application\msedge.exe"),
            os.path.join(prog_files, r"Microsoft\Edge\Application\msedge.exe"),
        ],
        "brave.exe": [
            os.path.join(prog_files, r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            os.path.join(local_app_data, r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        ],
        "firefox.exe": [
            os.path.join(prog_files, r"Mozilla Firefox\firefox.exe"),
            os.path.join(prog_files_x86, r"Mozilla Firefox\firefox.exe"),
        ],
        "code": [
            os.path.join(local_app_data, r"Programs\Microsoft VS Code\Code.exe"),
            os.path.join(prog_files, r"Microsoft VS Code\Code.exe"),
        ],
        "spotify.exe": [
            os.path.join(app_data, r"Spotify\Spotify.exe"),
        ],
        "discord.exe": [
            os.path.join(local_app_data, r"Discord\Update.exe"),
        ],
        "telegram.exe": [
            os.path.join(app_data, r"Telegram Desktop\Telegram.exe"),
            os.path.join(local_app_data, r"Telegram Desktop\Telegram.exe"),
        ],
        "winword.exe": [
            os.path.join(prog_files, r"Microsoft Office\root\Office16\WINWORD.EXE"),
            os.path.join(prog_files_x86, r"Microsoft Office\root\Office16\WINWORD.EXE"),
        ],
        "excel.exe": [
            os.path.join(prog_files, r"Microsoft Office\root\Office16\EXCEL.EXE"),
            os.path.join(prog_files_x86, r"Microsoft Office\root\Office16\EXCEL.EXE"),
        ],
        "powerpnt.exe": [
            os.path.join(prog_files, r"Microsoft Office\root\Office16\POWERPNT.EXE"),
            os.path.join(prog_files_x86, r"Microsoft Office\root\Office16\POWERPNT.EXE"),
        ],
    }
    for cand in candidates_map.get(exe.lower(), []):
        if cand and os.path.isfile(cand):
            return [cand] + cmd_args[1:]
    return cmd_args


def _launch_app(app_key: str) -> Tuple[bool, str]:
    """Launch an allowlisted desktop app via subprocess (never shell=True)."""
    entry = _APP_ALLOWLIST.get(app_key)
    if not entry:
        return False, f"Application '{app_key}' is not in the safe automation allowlist."
    label, cmd = entry
    resolved_cmd = _resolve_executable(cmd)
    try:
        subprocess.Popen(
            resolved_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
        )
        return True, f"Launched {label}."
    except FileNotFoundError:
        return False, f"{label} ({cmd[0]}) was not found on this system."
    except Exception as exc:
        return False, f"Failed to launch {label}: {exc}"


def _open_notepad_and_type(text: str) -> Tuple[bool, str]:
    """Open Notepad and paste/type text safely via clipboard + SendKeys (no shell injection)."""
    copied = copy_to_clipboard(text)
    ok, launch_msg = _launch_app("notepad")
    if not ok:
        return False, launch_msg

    if sys.platform.startswith("win") or os.name == "nt":
        # Non-blocking background PowerShell helper reads nothing from user args;
        # text is already placed on clipboard safely via stdin above.
        ps_paste = (
            "$ws = New-Object -ComObject WScript.Shell; "
            "for ($i = 0; $i -lt 16; $i++) { "
            "Start-Sleep -Milliseconds 250; "
            "$p = Get-Process -Name Notepad -ErrorAction SilentlyContinue | "
            "Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1; "
            "$ok = $false; "
            "if ($p) { $ok = $ws.AppActivate($p.Id) } "
            "if (-not $ok) { $ok = ($ws.AppActivate('Untitled - Notepad') -or $ws.AppActivate('Notepad')) } "
            "if ($ok) { Start-Sleep -Milliseconds 200; $ws.SendKeys('^v'); break } "
            "}"
        )
        try:
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_paste],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            pass
    clip_note = " (text copied & auto-pasted into Notepad)" if copied else ""
    return True, f"Opened Notepad{clip_note}."


def _open_user_folder(folder_key: str) -> Tuple[bool, str]:
    rel = _FOLDER_MAP.get(folder_key)
    if not rel:
        return False, f"Unknown folder '{folder_key}'."
    target = Path.home() / rel
    if not target.exists():
        return False, f"Folder not found: {target}"
    try:
        if sys.platform.startswith("win") or os.name == "nt":
            os.startfile(str(target))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(["xdg-open", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, f"Opened folder: {target}"
    except Exception as exc:
        return False, f"Could not open folder {target}: {exc}"


def _open_url(url: str, label: Optional[str] = None) -> Tuple[bool, str]:
    target = url.strip()
    if target.lower().startswith("www."):
        target = "https://" + target
    try:
        opened = webbrowser.open(target, new=2)
        if not opened and (sys.platform.startswith("win") or os.name == "nt"):
            os.startfile(target)  # type: ignore[attr-defined]
            opened = True
        desc = label or target
        return bool(opened), f"Opened {desc} in browser ({target})."
    except Exception as exc:
        return False, f"Failed to open URL '{target}': {exc}"


def _extract_search_query(text: str, site_kw: str) -> str:
    q = re.sub(rf"\b{re.escape(site_kw)}\b", " ", text, flags=re.IGNORECASE)
    q = re.sub(
        r"\b(can you|could you|please|pls|mata|kiala|kiyala|eke|in|on|for|search|find|lookup|open|karanna|balanna|ahanna|play|watch|dala|danna|denna|hoyanna|hoyala|browser)\b",
        " ",
        q,
        flags=re.IGNORECASE,
    )
    return re.sub(r"\s+", " ", q).strip(" ,.;:?!'\"")


def _extract_weather_query(text: str) -> str:
    """Extract location and timing from weather query to construct Google search query."""
    cleaned = re.sub(
        r"\b(mata|ada|today|eka|hoyala|balala|denna|kiyanna|how is|what is|the|report|forecast|wether|weather|kaalaguna|kalagune|kaalagunayak|in|for|of|please|pls)\b",
        " ",
        text,
        flags=re.IGNORECASE,
    )
    loc = re.sub(r"\s+", " ", cleaned).strip(" ,.;:?!'\"")
    is_today = any(w in text.lower() for w in ("ada", "today", "now", "dan"))
    if loc and is_today:
        return f"weather {loc} today"
    if loc:
        return f"weather {loc}"
    return "weather today"


def _extract_messaging_fields(
    prompt: str,
    slash_pattern: str,
    reserved_words: Tuple[str, ...],
    filler_words: str,
) -> Dict[str, str]:
    """Shared parser for messaging apps (WhatsApp, Telegram): extracts phone, @handle, contact, message."""
    raw = (prompt or "").strip()
    text = re.sub(slash_pattern, "", raw, flags=re.IGNORECASE).strip()

    explicit_message = ""
    quote_match = re.search(r'["\']([^"\']+)["\']', text)
    if quote_match:
        explicit_message = quote_match.group(1).strip()
        text = text[:quote_match.start()] + " " + text[quote_match.end():]

    username = ""
    user_match = re.search(r"(?<!\S)@([A-Za-z0-9_]{3,32})\b", text)
    if user_match:
        username = user_match.group(1).strip()
        text = text[:user_match.start()] + " " + text[user_match.end():]

    phone = ""
    phone_match = re.search(r"(\+?\d[\d -]{7,15}\d)", text)
    if phone_match:
        phone = re.sub(r"[- ]", "", phone_match.group(1))
        text = text[:phone_match.start()] + " " + text[phone_match.end():]

    contact = ""
    if not phone and not username:
        m_ta = re.search(r"\b([A-Za-z0-9_-]{2,25})\s+ta\b", text, flags=re.IGNORECASE)
        m_to = re.search(r"\bto\s+([A-Za-z0-9_-]{2,25})\b", text, flags=re.IGNORECASE)
        if m_to and m_to.group(1).lower() not in reserved_words:
            contact = m_to.group(1).strip()
            text = text[:m_to.start()] + " " + text[m_to.end():]
        elif m_ta and m_ta.group(1).lower() not in reserved_words:
            contact = m_ta.group(1).strip()
            text = text[:m_ta.start()] + " " + text[m_ta.end():]

    if explicit_message:
        msg = explicit_message
    else:
        m_saying = re.search(r"\b(?:saying|telling|that)\s+(.+)$", text, flags=re.IGNORECASE)
        if m_saying:
            msg = m_saying.group(1).strip()
        else:
            msg = re.sub(filler_words, " ", text, flags=re.IGNORECASE)
            msg = re.sub(r"\s+", " ", msg).strip(" ,.;:?!\"'")

    return {
        "phone": phone,
        "username": username,
        "contact": contact,
        "message": msg,
        "raw": raw,
    }


def parse_whatsapp_intent(prompt: str) -> Dict[str, str]:
    """Parse WhatsApp recipient (contact name or phone) and message from text."""
    res = _extract_messaging_fields(
        prompt,
        slash_pattern=r"^/(?:whatsapp|wa)\b\s*",
        reserved_words=("whatsapp", "msg", "message", "mail", "email", "desktop", "web", "app", "me", "chat", "send"),
        filler_words=r"\b(can you|could you|please|pls|open|whatsapp|wa|and|send|a|message|msg|ekak|eke|karala|karanna|yawanna|danna|reply|kiyala|type|tell)\b",
    )
    return {
        "phone": res["phone"],
        "contact": res["contact"],
        "message": res["message"],
        "raw": res["raw"],
    }


def parse_telegram_intent(prompt: str) -> Dict[str, str]:
    """Parse Telegram recipient (@username, contact name, or phone) and message from text."""
    return _extract_messaging_fields(
        prompt,
        slash_pattern=r"^/(?:telegram|tg)\b\s*",
        reserved_words=("telegram", "tg", "msg", "message", "mail", "email", "desktop", "web", "app", "me", "chat", "send"),
        filler_words=r"\b(can you|could you|please|pls|open|telegram|tg|and|send|a|message|msg|ekak|eke|karala|karanna|yawanna|danna|reply|kiyala|type|tell)\b",
    )


def open_whatsapp(
    contact: str = "",
    phone: str = "",
    message: str = "",
    stream: Any = None,
) -> Tuple[bool, str]:
    """Open WhatsApp Desktop application or fallback to web, pre-filling contact/message."""
    copied = copy_to_clipboard(message) if message else False

    # 1. Build desktop URI
    desktop_uri = "whatsapp:"
    if phone and message:
        enc = urllib.parse.quote(message)
        desktop_uri = f"whatsapp://send?phone={phone}&text={enc}"
    elif phone:
        desktop_uri = f"whatsapp://send?phone={phone}"
    elif message:
        enc = urllib.parse.quote(message)
        desktop_uri = f"whatsapp://send?text={enc}"

    # 2. Build web fallback URL
    if phone and message:
        enc = urllib.parse.quote(message)
        web_url = f"https://web.whatsapp.com/send?phone={phone}&text={enc}"
    elif phone:
        web_url = f"https://web.whatsapp.com/send?phone={phone}"
    else:
        web_url = "https://web.whatsapp.com/"

    opened = False
    used_desktop = False

    # Attempt desktop launch first on Windows
    if sys.platform.startswith("win") or os.name == "nt":
        try:
            os.startfile(desktop_uri)  # type: ignore[attr-defined]
            opened = True
            used_desktop = True
        except Exception:
            try:
                proc = subprocess.run(
                    ["explorer.exe", desktop_uri],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0:
                    opened = True
                    used_desktop = True
            except Exception:
                opened = False

    if not opened:
        # Fallback to browser WhatsApp Web
        try:
            opened = webbrowser.open(web_url, new=2)
            if not opened and (sys.platform.startswith("win") or os.name == "nt"):
                os.startfile(web_url)  # type: ignore[attr-defined]
                opened = True
        except Exception as exc:
            return False, f"Failed to open WhatsApp: {exc}"

    # If opened on desktop and contact name is present, trigger safe background search
    if opened and used_desktop and contact and (sys.platform.startswith("win") or os.name == "nt"):
        b64_contact = base64.b64encode(contact.encode("utf-8")).decode("ascii")
        ps_find_contact = (
            "$ws = New-Object -ComObject WScript.Shell; "
            "for ($i = 0; $i -lt 12; $i++) { "
            "Start-Sleep -Milliseconds 300; "
            "$p = Get-Process -Name *WhatsApp* -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "$ok = $false; "
            "if ($p) { $ok = $ws.AppActivate($p.Id) } "
            "if (-not $ok) { $ok = $ws.AppActivate('WhatsApp') } "
            "if ($ok) { "
            "Start-Sleep -Milliseconds 250; "
            "$ws.SendKeys('^f'); "
            "Start-Sleep -Milliseconds 200; "
            f"$name = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64_contact}')); "
            "$ws.SendKeys($name); "
            "break } "
            "}"
        )
        try:
            win_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_find_contact],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                close_fds=True,
                creationflags=win_flags,
            )
        except Exception:
            pass

    dest_desc = "WhatsApp Desktop" if used_desktop else "WhatsApp Web in browser"
    summary_lines = [f"Opened {dest_desc}:"]
    if contact:
        summary_lines.append(f"  Contact : {contact}")
    if phone:
        summary_lines.append(f"  Phone   : {phone}")
    if message:
        summary_lines.append(f"  Message : {message[:80]}{'...' if len(message) > 80 else ''}")
    if copied:
        summary_lines.append("  Clipboard: Message copied to clipboard as backup.")
    msg = "\n".join(summary_lines)
    _emit(stream, msg)
    return bool(opened), msg


def open_telegram(
    contact: str = "",
    username: str = "",
    message: str = "",
    trigger_ui_search: bool = True,
    stream: Any = None,
) -> Tuple[bool, str]:
    """Open Telegram Desktop app (exe or tg: URI) or fallback to Telegram Web, staging contact/message."""
    copied = copy_to_clipboard(message) if message else False

    desktop_uri = "tg:"
    if username and message:
        enc = urllib.parse.quote(message)
        desktop_uri = f"tg://resolve?domain={urllib.parse.quote(username)}&text={enc}"
    elif username:
        desktop_uri = f"tg://resolve?domain={urllib.parse.quote(username)}"
    elif message:
        enc = urllib.parse.quote(message)
        desktop_uri = f"tg://msg?text={enc}"

    web_url = f"https://t.me/{urllib.parse.quote(username)}" if username else "https://web.telegram.org/"

    opened = False
    used_desktop = False

    # 1. Try installed Telegram Desktop executable first when no specific deep-link needed
    resolved_exe = _resolve_executable(["telegram.exe"])
    if resolved_exe and os.path.isabs(resolved_exe[0]) and os.path.isfile(resolved_exe[0]) and not username:
        try:
            win_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(
                resolved_exe,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                close_fds=True,
                creationflags=win_flags,
            )
            opened = True
            used_desktop = True
        except Exception:
            opened = False

    # 2. Try tg:// URI scheme on Windows (works for both Desktop & Store installs)
    if not opened and (sys.platform.startswith("win") or os.name == "nt"):
        try:
            os.startfile(desktop_uri)  # type: ignore[attr-defined]
            opened = True
            used_desktop = True
        except Exception:
            opened = False

    # 3. Fallback to Telegram Web in browser
    if not opened:
        try:
            opened = webbrowser.open(web_url, new=2)
            if not opened and (sys.platform.startswith("win") or os.name == "nt"):
                os.startfile(web_url)  # type: ignore[attr-defined]
                opened = True
        except Exception as exc:
            return False, f"Failed to open Telegram: {exc}"

    if opened and used_desktop and trigger_ui_search and contact and (sys.platform.startswith("win") or os.name == "nt"):
        b64_contact = base64.b64encode(contact.encode("utf-8")).decode("ascii")
        ps_find_contact = (
            "$ws = New-Object -ComObject WScript.Shell; "
            "for ($i = 0; $i -lt 12; $i++) { "
            "Start-Sleep -Milliseconds 300; "
            "$p = Get-Process -Name *Telegram* -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "$ok = $false; "
            "if ($p) { $ok = $ws.AppActivate($p.Id) } "
            "if (-not $ok) { $ok = $ws.AppActivate('Telegram') } "
            "if ($ok) { "
            "Start-Sleep -Milliseconds 250; "
            "$ws.SendKeys('^k'); "
            "Start-Sleep -Milliseconds 200; "
            f"$name = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64_contact}')); "
            "$ws.SendKeys($name); "
            "break } "
            "}"
        )
        try:
            win_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_find_contact],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                close_fds=True,
                creationflags=win_flags,
            )
        except Exception:
            pass

    dest_desc = "Telegram Desktop" if used_desktop else "Telegram Web in browser"
    summary_lines = [f"Opened {dest_desc}:"]
    if username:
        summary_lines.append(f"  Username : @{username}")
    if contact:
        summary_lines.append(f"  Contact  : {contact}")
    if message:
        summary_lines.append(f"  Message  : {message[:80]}{'...' if len(message) > 80 else ''}")
    if copied:
        summary_lines.append("  Clipboard: Message copied to clipboard as backup.")
    msg = "\n".join(summary_lines)
    _emit(stream, msg)
    return bool(opened), msg


def parse_automation_intent(prompt: str, sub_action: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Detect whether a prompt should trigger computer/browser automation.

    Returns an intent dict {'kind': ...} or None if the prompt is normal chat/coding.
    """
    raw = (prompt or "").strip()
    lower = raw.lower()

    if sub_action in ("antigravity", "agy"):
        return {"kind": "antigravity", "prompt": raw}

    if sub_action in ("youtube", "yt"):
        clean_y = re.sub(r"^/(?:youtube|yt)\b\s*", "", raw, flags=re.IGNORECASE).strip()
        q = _extract_search_query(clean_y, "youtube")
        return {"kind": "web_search", "engine": "youtube", "query": q or clean_y}

    if sub_action in ("web", "search"):
        clean_q = re.sub(r"^/(?:web|search)\b\s*", "", raw, flags=re.IGNORECASE).strip()
        return {"kind": "web_knowledge", "query": clean_q or raw}

    if sub_action == "weather":
        clean_w = re.sub(r"^/weather\b\s*", "", raw, flags=re.IGNORECASE).strip()
        return {"kind": "weather", "query": clean_w or raw}

    if sub_action == "mail":
        return {"kind": "email", "prompt": raw}

    if sub_action == "whatsapp":
        return {"kind": "whatsapp", "prompt": raw}

    if sub_action in ("telegram", "tg"):
        return {"kind": "telegram", "prompt": raw}

    if sub_action in ("desktop", "desktop_control", "mouse", "ui"):
        return {"kind": "desktop_control", "prompt": raw}

    explicit_auto = sub_action == "auto"

    # Guard against dangerous arbitrary shell execution or injection
    if any(dang in lower for dang in _DANGEROUS_CMD_GUARD):
        if explicit_auto:
            return {"kind": "unsupported", "prompt": raw}
        return None

    # Weather queries ("mata ada wether eka hoyala denna", "ada weather", "what is the weather today", "kalagune")
    weather_keywords = ("weather", "wether", "kaalaguna", "kalagune", "kaalagunayak")
    if any(k in lower for k in weather_keywords):
        query = _extract_weather_query(raw)
        return {"kind": "web_search", "engine": "google", "query": query}

    # Antigravity autonomous development trigger
    # Handles: "antigravity open karala Three.js game ekak hadanna", "/antigravity build snake game", etc.
    is_agy_mention = (
        "antigravity" in lower
        or bool(re.search(r"\b(?:agy)\b", lower))
        or lower.startswith(("/antigravity", "/agy"))
    )
    if is_agy_mention:
        is_info_query = any(lower.startswith(q) for q in ("what is ", "how does ", "explain ", "define "))
        if not is_info_query:
            return {"kind": "antigravity", "prompt": raw}

    if not explicit_auto:
        # Never hijack coding/file questions or explanations
        if any(guard in lower for guard in _CODE_OR_QUESTION_GUARD):
            return None
        # Do not hijack if user is explicitly referring to a local project file preview handled elsewhere
        if re.search(r"\b[\w./\\-]+\.(?:html?|css|js|py|md|txt|json)\b", lower):
            return None

    # Telegram automation ("open telegram", "telegram eke Kasun ta Hello kiyala yawanna", "/tg @kasun Hi")
    if any(k in lower for k in ("telegram", "/telegram")) or re.search(r"\btg\b", lower):
        return {"kind": "telegram", "prompt": raw}

    # WhatsApp automation ("open whatsapp", "whatsapp eke Kasun ta Hello kiyala yawanna", "/wa 07123... Hi")
    if any(k in lower for k in ("whatsapp", "/whatsapp")) or re.search(r"\bwa\b", lower):
        return {"kind": "whatsapp", "prompt": raw}

    # 1. Email automation ("mail ekak danna", "email ekak yawanna", "send email to ...")
    email_phrase = any(
        p in lower
        for p in (
            "mail ekak",
            "email ekak",
            "e-mail",
            "send mail",
            "send email",
            "send an email",
            "compose email",
            "compose mail",
            "write an email",
            "write a mail",
            "draft email",
            "mail danna",
            "mail yawanna",
            "email danna",
            "email yawanna",
            "email type",
            "mail type",
        )
    )
    if email_phrase or (_EMAIL_RE.search(raw) and any(k in lower for k in ("mail", "email", "yawanna", "danna", "send", "write"))):
        return {"kind": "email", "prompt": raw}

    # 2. Clipboard copy
    if "clipboard" in lower and any(k in lower for k in ("copy", "danna", "save")):
        m = re.search(r"copy\s+[\"']?(.+?)[\"']?\s+(?:to|ekata)\s+clipboard", raw, re.IGNORECASE)
        clip_text = m.group(1).strip() if m else re.sub(r"(?i)\b(copy|to|clipboard|ekata|danna)\b", "", raw).strip()
        if clip_text:
            return {"kind": "clipboard", "text": clip_text}

    # 3. Notepad + typing ("notepad open karala hello type karanna")
    if "notepad" in lower and any(k in lower for k in ("type", "write", "liyan", "paste", "danna")):
        m = re.search(
            r"(?:notepad\s+(?:open\s+karala|open\s+and|eka\s+open\s+karala)?\s*)(.+?)(?:\s+(?:type|write|paste)\s*(?:karanna)?$)",
            raw,
            re.IGNORECASE,
        )
        typed_text = ""
        if m:
            typed_text = m.group(1).strip(" \"'")
        if not typed_text:
            m2 = re.search(r"[\"']([^\"']+)[\"']", raw)
            if m2:
                typed_text = m2.group(1)
        if not typed_text:
            typed_text = re.sub(
                r"(?i)\b(notepad|eka|open|karala|and|type|write|paste|karanna|danna|please)\b",
                " ",
                raw,
            )
            typed_text = re.sub(r"\s+", " ", typed_text).strip(" ,.;:")
        if typed_text:
            return {"kind": "notepad_type", "text": typed_text}

    # 4. Web searches (YouTube / Google / Web)
    is_yt_slash = lower.startswith(("/youtube", "/yt"))
    is_yt = "youtube" in lower or re.search(r"\byt\b", lower)
    if is_yt_slash or (is_yt and (explicit_auto or any(k in lower for k in ("search", "play", "balanna", "hoyanna", "find", "dala", "danna", "ahanna", "open", "sindu", "song", "video", "music", "load", "denna")))):
        q = _extract_search_query(raw, "youtube")
        if any(g == q.lower() for g in ("monawa hari", "something", "anything", "sinduwak", "song ekak")):
            q = ""
        return {"kind": "web_search", "engine": "youtube", "query": q}

    is_google = "google" in lower or lower.startswith(("/google", "/search"))
    is_web = ("web eke" in lower or "internet eke" in lower or lower.startswith("/web")) and any(k in lower for k in ("search", "hoyanna", "find", "lookup", "balanna", "karanna", "denna"))
    if is_google or is_web:
        clean_kw = "google" if is_google else ("web" if "web" in lower else "internet")
        q = _extract_search_query(raw, clean_kw)
        if any(g == q.lower() for g in ("monawa hari", "something", "anything", "search")):
            q = ""
        return {"kind": "web_search", "engine": "google", "query": q or "latest news"}

    # 5. Explicit URL opening
    url_m = _URL_RE.search(raw)
    if url_m and (explicit_auto or any(k in lower for k in ("open", "browse", "visit", "yanna", "load"))):
        return {"kind": "open_url", "url": url_m.group(1)}

    # 6. Action verb required for implicit app/web/folder opens so normal questions never trigger
    has_open_action = explicit_auto or any(
        k in lower for k in ("open ", "open karanna", "launch ", "start ", "run ", "aranna", "arinna", "patanganna", "eka open")
    )
    if has_open_action:
        for folder_key in sorted(_FOLDER_MAP, key=len, reverse=True):
            if re.search(rf"\b{re.escape(folder_key)}\b", lower):
                return {"kind": "open_folder", "folder": folder_key}
        for app_key in sorted(_APP_ALLOWLIST, key=len, reverse=True):
            if re.search(rf"\b{re.escape(app_key)}\b", lower):
                return {"kind": "open_app", "app": app_key}
        for site_key, site_url in sorted(_WEB_SHORTCUTS.items(), key=lambda kv: len(kv[0]), reverse=True):
            if re.search(rf"\b{re.escape(site_key)}\b", lower):
                return {"kind": "open_url", "url": site_url, "label": site_key.title()}

    # 7. Explicit Desktop / Mouse / Keyboard / Screen UI Control
    desktop_ui_phrases = (
        "mouse eken",
        "click the ",
        "click on ",
        "double click",
        "right click",
        "scroll down",
        "scroll up",
        "take a screenshot",
        "take screenshot",
        "screenshot ekak",
        "screen eka balala",
        "move mouse",
        "move the mouse",
        "focus window",
        "press enter",
        "press tab",
    )
    if any(p in lower for p in desktop_ui_phrases) or lower.startswith(("/desktop ", "/mouse ", "/ui ")):
        return {"kind": "desktop_control", "prompt": raw}

    if explicit_auto:
        return {"kind": "unsupported", "prompt": raw}
    return None


def execute_automation_task(
    prompt: str,
    sub_action: Optional[str] = None,
    stream: Any = sys.stdout,
    executor: Optional[Callable[[List[str]], int]] = None,
    model_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[bool, str]:
    """Execute a computer or browser automation instruction safely."""
    raw = (prompt or "").strip()
    if not raw or raw.lower() in ("help", "--help", "-h", "?"):
        help_txt = format_automation_help()
        _emit(stream, help_txt)
        return True, help_txt

    intent = parse_automation_intent(raw, sub_action=sub_action)
    if intent is None:
        help_txt = "Could not recognize a supported automation action.\n\n" + format_automation_help()
        _emit(stream, help_txt)
        return False, help_txt

    kind = intent["kind"]
    if kind == "weather":
        try:
            from research.internet_service import fetch_live_weather
        except ModuleNotFoundError:
            from internet_service import fetch_live_weather
        _emit(stream, "🌤️ Fetching real-time weather from Open-Meteo...")
        ok, msg, _ = fetch_live_weather(intent["query"])
        _emit(stream, msg)
        return ok, msg

    if kind == "web_knowledge":
        try:
            from research.internet_service import search_web
        except ModuleNotFoundError:
            from internet_service import search_web
        _emit(stream, f"🔍 Searching online knowledge for '{intent['query']}'...")
        ok, msg, _ = search_web(intent["query"])
        _emit(stream, msg)
        return ok, msg

    if kind == "antigravity":
        try:
            from research.antigravity_driver import run_antigravity_continuous_task
        except ModuleNotFoundError:
            from antigravity_driver import run_antigravity_continuous_task
        clean_prompt = intent["prompt"]
        clean_prompt = re.sub(r"^/(?:antigravity|agy)\b\s*", "", clean_prompt, flags=re.IGNORECASE).strip()
        return run_antigravity_continuous_task(
            clean_prompt,
            stream=stream,
            executor=executor,
        )

    if kind == "whatsapp":
        info = parse_whatsapp_intent(intent["prompt"])
        return open_whatsapp(
            contact=info["contact"],
            phone=info["phone"],
            message=info["message"],
            stream=stream,
        )

    if kind == "telegram":
        info = parse_telegram_intent(intent["prompt"])
        return open_telegram(
            contact=info["contact"],
            username=info["username"],
            message=info["message"],
            stream=stream,
        )

    if kind == "email":
        parsed = parse_email_intent(intent["prompt"])
        _emit(stream, "Drafting email and opening browser compose window...")
        subject, body, used_ai = compose_email_with_model(
            intent["prompt"],
            parsed=parsed,
            stream=stream,
            executor=executor,
            model_fn=model_fn,
        )
        if used_ai:
            _emit(stream, "  (Subject & body drafted using local AI)")
        else:
            _emit(stream, "  (Using fast built-in email template)")
        return open_email_compose(
            to=parsed["to"],
            subject=subject,
            body=body,
            provider=parsed["provider"],
            recipient_hint=parsed.get("recipient_role", ""),
            stream=stream,
        )

    if kind == "web_search":
        engine = intent["engine"]
        query = intent["query"].strip()
        encoded = urllib.parse.quote_plus(query) if query else ""
        if engine == "youtube":
            if encoded:
                url = f"https://www.youtube.com/results?search_query={encoded}"
                label = f"YouTube search '{query}'"
            else:
                url = "https://www.youtube.com/"
                label = "YouTube"
            ok, msg = _open_url(url, label=label)
        else:
            if encoded:
                url = f"https://www.google.com/search?q={encoded}"
                label = f"Google search '{query}'"
            else:
                url = "https://www.google.com/"
                label = "Google"
            ok, msg = _open_url(url, label=label)
        _emit(stream, msg)
        return ok, msg

    if kind == "open_url":
        ok, msg = _open_url(intent["url"], label=intent.get("label"))
        _emit(stream, msg)
        return ok, msg

    if kind == "open_folder":
        ok, msg = _open_user_folder(intent["folder"])
        _emit(stream, msg)
        return ok, msg

    if kind == "notepad_type":
        ok, msg = _open_notepad_and_type(intent["text"])
        _emit(stream, msg)
        return ok, msg

    if kind == "open_app":
        ok, msg = _launch_app(intent["app"])
        _emit(stream, msg)
        return ok, msg

    if kind == "clipboard":
        ok = copy_to_clipboard(intent["text"])
        msg = "Copied text to clipboard." if ok else "Clipboard copy is unavailable on this environment."
        _emit(stream, msg)
        return ok, msg

    msg = (
        f"Unsupported automation request: '{raw}'. For safety, HUGUR only runs browser actions, "
        "email compose, folder opens, clipboard copy, and allowlisted desktop apps.\n\n"
        + format_automation_help()
    )
    _emit(stream, msg)
    return False, msg
