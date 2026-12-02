"""Create Desktop and Start Menu Shortcuts for HUGUR Studio."""
import os
import subprocess
import sys
from pathlib import Path


def create_shortcuts() -> bool:
    desktop = Path.home() / "Desktop"
    shortcut_path = desktop / "HUGUR Studio.lnk"
    legacy_shortcut_path = desktop / "PAI Studio.lnk"

    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    installed_dir = Path(local_app) / "Programs" / "HUGUR" if local_app else Path()
    if local_app and not installed_dir.is_dir():
        installed_dir = Path(local_app) / "Programs" / "PAI"

    native_exe = None
    if installed_dir and installed_dir.is_dir():
        for exe_name in ("hugur-desktop.exe", "pai-desktop.exe"):
            cand = installed_dir / exe_name
            if cand.is_file():
                native_exe = cand
                break
        app_dir = installed_dir
        ico_path = installed_dir / "assets" / "hugur.ico"
        if not ico_path.is_file():
            ico_path = installed_dir / "assets" / "pai.ico"
        if not ico_path.is_file():
            ico_path = native_exe if native_exe else (installed_dir / "desktop" / "ui" / "assets" / "hugur.ico")
        pythonw = installed_dir / "python" / "pythonw.exe"
        if not pythonw.is_file():
            pythonw = Path(sys.executable).parent / "pythonw.exe"
    else:
        app_dir = Path(__file__).resolve().parent.parent
        for rel in (
            app_dir / "desktop" / "src-tauri" / "target" / "release" / "hugur-desktop.exe",
            app_dir / "desktop" / "hugur-desktop.exe",
            app_dir / "desktop" / "src-tauri" / "target" / "release" / "pai-desktop.exe",
            app_dir / "desktop" / "pai-desktop.exe",
        ):
            if rel.is_file():
                native_exe = rel
                break
        ico_path = app_dir / "desktop" / "ui" / "assets" / "hugur.ico"
        if not ico_path.is_file():
            ico_path = app_dir / "packaging" / "assets" / "pai.ico"
        pythonw = Path(sys.executable).parent / "pythonw.exe"
        if not pythonw.is_file():
            pythonw = Path(sys.executable)

    if native_exe and native_exe.is_file():
        target_path = str(native_exe.resolve())
        target_args = ""
    else:
        target_path = str(pythonw.resolve())
        if (app_dir / "desktop" / "desktop_launcher.py").is_file():
            target_args = "-m desktop.desktop_launcher"
        else:
            target_args = "-m research.desktop_launcher"

    # Also update Start Menu shortcut if present
    start_menu_root = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    shortcut_targets = [shortcut_path]
    for sm_dir in ("HUGUR AI", "Personal Agentic AI"):
        cand_dir = start_menu_root / sm_dir
        if cand_dir.is_dir():
            shortcut_targets.append(cand_dir / "HUGUR Studio.lnk")
            legacy_sm = cand_dir / "PAI Studio.lnk"
            if legacy_sm.is_file():
                try:
                    legacy_sm.unlink()
                except Exception:
                    pass

    if legacy_shortcut_path.is_file():
        try:
            legacy_shortcut_path.unlink()
        except Exception:
            pass

    vbs_lines = ['Set oWS = WScript.CreateObject("WScript.Shell")']
    for s_target in shortcut_targets:
        vbs_lines.extend([
            f'Set oLink = oWS.CreateShortcut("{s_target}")',
            f'oLink.TargetPath = "{target_path}"',
            f'oLink.Arguments = "{target_args}"',
            f'oLink.WorkingDirectory = "{app_dir}"',
            f'oLink.IconLocation = "{ico_path}, 0"',
            'oLink.Description = "HUGUR AI (HUGUR Studio)"',
            'oLink.WindowStyle = 1',
            'oLink.Save',
        ])
    vbs_code = "\n".join(vbs_lines) + "\n"
    vbs_path = app_dir / "_temp_shortcut.vbs"
    try:
        vbs_path.write_text(vbs_code, encoding="utf-8")
        subprocess.run(["cscript", "//nologo", str(vbs_path)], check=True)
        print(f"[OK] Desktop shortcut created at: {shortcut_path}")
        return True
    except Exception as exc:
        print(f"[ERROR] Failed to create shortcut: {exc}")
        return False
    finally:
        if vbs_path.is_file():
            vbs_path.unlink()

if __name__ == "__main__":
    create_shortcuts()
