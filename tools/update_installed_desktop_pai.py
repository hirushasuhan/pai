"""Update the Desktop-installed PAI Studio installation with latest code and UI."""
import os
import shutil
import sys
from pathlib import Path

def update_pai_installation():
    repo_root = Path(__file__).resolve().parent.parent
    local_app_raw = os.environ.get("LOCALAPPDATA", "").strip()
    if not local_app_raw:
        print("[ERROR] LOCALAPPDATA is not set.")
        return False
    target_pai = Path(local_app_raw) / "Programs" / "HUGUR"
    if not target_pai.is_dir():
        target_pai = Path(local_app_raw) / "Programs" / "PAI"
    
    if not target_pai.is_dir():
        print(f"[ERROR] Target directory not found: {target_pai}")
        return False

    print(f"[+] Found installed HUGUR/PAI at: {target_pai}")
    
    # 0. Terminate running desktop and bridge server processes so files can be replaced
    print("[+] Ensuring old HUGUR Studio and bridge server processes are stopped...")
    if sys.platform == "win32":
        try:
            import subprocess
            import time
            flags = 0x08000000  # CREATE_NO_WINDOW
            subprocess.run("taskkill /F /IM hugur-desktop.exe", shell=True, creationflags=flags, capture_output=True)
            subprocess.run("taskkill /F /IM pai-desktop.exe", shell=True, creationflags=flags, capture_output=True)
            out = subprocess.check_output("netstat -ano -p tcp", shell=True, creationflags=flags, text=True)
            pids = set()
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 5 and ":8765" in parts[1] and parts[3] == "LISTENING":
                    try:
                        pid = int(parts[4])
                        if pid > 0 and pid != os.getpid():
                            pids.add(pid)
                    except ValueError:
                        pass
            for pid in pids:
                subprocess.run(f"taskkill /F /PID {pid}", shell=True, creationflags=flags, capture_output=True)
            time.sleep(0.4)
        except Exception as e:
            print(f"[WARN] Could not stop running PAI processes: {e}")

    # 1. Update native binary
    release_exe = repo_root / "desktop" / "src-tauri" / "target" / "release" / "hugur-desktop.exe"
    if not release_exe.is_file():
        release_exe = repo_root / "desktop" / "src-tauri" / "target" / "release" / "pai-desktop.exe"
    if release_exe.is_file():
        for exe_name in ("hugur-desktop.exe", "pai-desktop.exe"):
            dest_exe = target_pai / exe_name
            try:
                shutil.copy2(release_exe, dest_exe)
                print(f"[OK] Updated native binary: {dest_exe} ({release_exe.stat().st_size} bytes)")
            except Exception as e:
                print(f"[WARN] Could not copy {dest_exe}: {e}")
            repo_desktop_exe = repo_root / "desktop" / exe_name
            try:
                shutil.copy2(release_exe, repo_desktop_exe)
                print(f"[OK] Updated repo desktop binary: {repo_desktop_exe}")
            except Exception as e:
                print(f"[WARN] Could not copy {repo_desktop_exe}: {e}")

    # 2. Update UI files across canonical locations
    ui_src = repo_root / "desktop" / "ui"
    ui_destinations = [
        target_pai / "ui",                             # flat ui/
        target_pai / "desktop" / "ui",                 # canonical desktop/ui/
    ]
    if (target_pai / "index.html").is_file() or (target_pai / "app.js").is_file():
        ui_destinations.append(target_pai)

    for dest in ui_destinations:
        dest.mkdir(parents=True, exist_ok=True)
        for fname in ["index.html", "style.css", "app.js", "manifest.json"]:
            if fname == "manifest.json" and dest == target_pai:
                # Preserve root release/launcher manifest.json (never overwrite with PWA web manifest)
                continue
            src_f = ui_src / fname
            if src_f.is_file():
                dest_f = dest / fname
                shutil.copy2(src_f, dest_f)
                print(f"[OK] Synced UI {fname} -> {dest_f}")
        ui_assets = ui_src / "assets"
        if ui_assets.is_dir():
            shutil.copytree(ui_assets, dest / "assets", dirs_exist_ok=True)
            shutil.copytree(ui_assets, target_pai / "assets", dirs_exist_ok=True)

    # 2.1 Sync VERSION file across targets
    v_src = ui_src / "VERSION"
    if v_src.is_file():
        for dest in [target_pai, target_pai / "ui", target_pai / "desktop" / "ui"]:
            dest.mkdir(parents=True, exist_ok=True)
            shutil.copy2(v_src, dest / "VERSION")
            print(f"[OK] Synced VERSION -> {dest / 'VERSION'}")

    # 3. Update backend python files across canonical locations
    backend_files = [
        ("desktop/bridge_server.py", target_pai / "bridge_server.py"),
        ("desktop/bridge_server.py", target_pai / "desktop" / "bridge_server.py"),
        ("desktop/desktop_launcher.py", target_pai / "desktop_launcher.py"),
        ("desktop/desktop_launcher.py", target_pai / "desktop" / "desktop_launcher.py"),
        ("desktop/apply_pending_update.py", target_pai / "apply_pending_update.py"),
        ("desktop/apply_pending_update.py", target_pai / "desktop" / "apply_pending_update.py"),
        ("desktop/bin/pai_folder_picker.exe", target_pai / "bin" / "pai_folder_picker.exe"),
        ("desktop/bin/pai_folder_picker.exe", target_pai / "desktop" / "bin" / "pai_folder_picker.exe"),
    ]

    # Also sync core research modules & data files (do not let research/ shims overwrite canonical root files)
    for py_file in (repo_root / "research").glob("*.py"):
        if py_file.name not in {"desktop_launcher.py", "apply_pending_update.py"}:
            backend_files.append((f"research/{py_file.name}", target_pai / py_file.name))
        backend_files.append((f"research/{py_file.name}", target_pai / "research" / py_file.name))
    for data_name in ("model_profiles.json", "catalog.json", "trust.json", "agency_agents_catalog.json"):
        if (repo_root / "research" / data_name).is_file():
            backend_files.append((f"research/{data_name}", target_pai / "research" / data_name))
            backend_files.append((f"research/{data_name}", target_pai / data_name))
            if (target_pai / "router.py").is_file():
                backend_files.append((f"research/{data_name}", target_pai / data_name))

    for src_rel, dest_path in backend_files:
        src_path = repo_root / src_rel
        if src_path.is_file():
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(src_path, dest_path)
                print(f"[OK] Updated python module: {src_rel} -> {dest_path}")
            except Exception as e:
                print(f"[WARN] Could not copy {dest_path}: {e}")

    # 3b. Sync native core + CLI launchers (bin/hugur.exe, bin/pai.exe, bin/pai-core.exe) & User PATH
    bin_dir = target_pai / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for core_name in ("pai-core.exe", "hugur-core.exe"):
        core_src = repo_root / "core" / "target" / "release" / core_name
        if core_src.is_file():
            shutil.copy2(core_src, bin_dir / core_name)
            (target_pai / "core").mkdir(parents=True, exist_ok=True)
            shutil.copy2(core_src, target_pai / "core" / core_name)
            print(f"[OK] Updated core binary: {bin_dir / core_name}")

    try:
        sys.path.insert(0, str(repo_root))
        from packaging.build_launcher import build_launcher
        built_pai = build_launcher(bin_dir / "pai.exe")
        shutil.copy2(built_pai, bin_dir / "hugur.exe")
        stale_cmd = bin_dir / "hugur.cmd"
        if stale_cmd.is_file():
            stale_cmd.unlink()
        print(f"[OK] Built and installed CLI launchers: {bin_dir / 'hugur.exe'} & {bin_dir / 'pai.exe'}")
    except Exception as e:
        print(f"[WARN] Could not build native CLI launcher ({e}); installing hugur.cmd fallback")
        py_rel = "..\\python\\python.exe" if (target_pai / "python" / "python.exe").is_file() else "python"
        (bin_dir / "hugur.cmd").write_text(
            f'@echo off\r\nsetlocal\r\n"%~dp0{py_rel}" -B "%~dp0..\\research\\hugur.py" %*\r\n',
            encoding="utf-8",
        )

    # Restore/update root release manifest.json with current bin/pai-core.exe SHA-256
    pai_core_dest = bin_dir / "pai-core.exe"
    if pai_core_dest.is_file():
        import hashlib, json
        ver_str = "1.5.2-beta.2"
        if v_src.is_file():
            ver_str = v_src.read_text(encoding="utf-8").strip() or ver_str
        core_bytes = pai_core_dest.read_bytes()
        core_sha = hashlib.sha256(core_bytes).hexdigest().lower()
        root_manifest = {
            "format": 1,
            "product": "hugur",
            "version": ver_str,
            "tag": f"v{ver_str}",
            "files": {
                "bin/pai-core.exe": {
                    "size": len(core_bytes),
                    "sha256": core_sha,
                }
            },
        }
        (target_pai / "manifest.json").write_text(json.dumps(root_manifest, indent=2), encoding="utf-8")
        print(f"[OK] Updated root launcher manifest.json (bin/pai-core.exe sha256={core_sha[:12]}...)")

    # Ensure bin_dir is registered in HKCU User PATH
    try:
        from desktop.bridge_server import ensure_win32_user_path_dir
        if ensure_win32_user_path_dir(str(bin_dir)):
            print(f"[OK] Verified User PATH includes: {bin_dir}")
    except Exception as e:
        print(f"[WARN] Could not register PATH entry: {e}")

    # 4. Refresh Desktop shortcut
    desktop = Path.home() / "Desktop"
    shortcut_path = desktop / "HUGUR Studio.lnk"
    print(f"[+] Verifying Desktop shortcut at: {shortcut_path}")
    
    # Run shortcut creator
    sys.path.insert(0, str(repo_root / "tools"))
    try:
        import create_desktop_shortcut
        create_desktop_shortcut.create_shortcuts()
    except Exception as e:
        print(f"[WARN] Could not refresh shortcut: {e}")

    print("\n[SUCCESS] Desktop HUGUR Studio software successfully updated!")
    return True

if __name__ == "__main__":
    success = update_pai_installation()
    sys.exit(0 if success else 1)
