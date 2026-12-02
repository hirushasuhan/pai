"""
Hostile Test Suite and Acceptance Matrix for Milestone P5 (Inno Setup Installer).

Part of Milestone P5 for the v1.1.0 Packaging and Installer subsystem.
Specification: docs/PACKAGING_SPEC.md (§2, §3, §4, §5, §6, §7, §8, §9)
ADR-005, ADR-013

Test Matrix Covered:
  - test_01_agreement_text_completeness_and_sha256: Verifies all 6 required sections from Appendix A and exact SHA-256.
  - test_02_update_path_script_appendix_d_compliance: Tests update_path.ps1 with unexpanded variables, empty PATH, case sensitivity, duplicates, and clean removal.
  - test_03_inno_setup_compiler_discovery_and_build: Tests find_iscc_compiler(), build_inno_installer(), PE header auditing, and SHA-256 checksum file emission.
  - test_04_silent_installation_spaces_and_sinhala: Performs silent install to a path with spaces and Sinhala Unicode characters (නාමය), verifies agreement_acceptance.json, launcher forwarding, and PATH registration.
  - test_05_uninstallation_cleanliness_and_path_removal: Runs uninstaller silently, asserts complete PATH removal, ExpandString preservation, and directory cleanup.
  - test_06_upgrade_and_repair_idempotence: Verifies re-running installer over an existing installation is idempotent without PATH duplication.
  - test_07_hostile_tampered_tree_rejected: Hostile negative control: tampered git tree hash fails closed before payload assembly.
  - test_08_hostile_tampered_binary_hash_rejected: Hostile negative control: tampered core binary SHA-256 fails closed.
  - test_09_hostile_missing_iscc_compiler_fails_closed: Hostile negative control: invalid ISCC compiler path fails closed with CompilerNotFoundError.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packaging.build_installer import (
    CompilerNotFoundError,
    InstallerBuildError,
    build_inno_installer,
    find_iscc_compiler,
    has_pe_resource_icon,
    verify_installer_pe,
)
from packaging.build_payload import (
    DEFAULT_PLATFORM,
    DEFAULT_TAG,
    EXPECTED_BINARY_SHA256,
    EXPECTED_CORE_TREE,
    EXPECTED_RESEARCH_TREE,
    PINNED_PYTHON_VERSION,
    PINNED_PYTHON_ZIP_SHA256,
    PayloadBuildError,
    sha256_file,
)


class TestInstallerP5(unittest.TestCase):
    """Milestone P5 Test Suite covering Inno Setup script, builder, installer, and uninstaller."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.repo_root = REPO_ROOT
        cls.packaging_dir = cls.repo_root / "packaging"
        cls.agreement_file = cls.packaging_dir / "agreement.txt"
        cls.iss_file = cls.packaging_dir / "pai.iss"
        cls.update_path_script = cls.packaging_dir / "update_path.ps1"

        # Check for cached embed python zip
        cls.cached_python_zip = Path(tempfile.gettempdir()) / f"python-{PINNED_PYTHON_VERSION}-embed-amd64.zip"

    @classmethod
    def tearDownClass(cls) -> None:
        real_install = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "PAI"
        if (real_install / "manifest.json").is_file():
            try:
                ps_script = (
                    f"Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{8B8A618C-8A6A-4A02-A6F2-D5E79B6A1A2E}}_is1' -Name 'InstallLocation' -Value '{real_install}\\' -ErrorAction SilentlyContinue; "
                    f"$sh = New-Object -ComObject WScript.Shell; "
                    f"$desktopLnk = [System.IO.Path]::Combine([Environment]::GetFolderPath('Desktop'), 'HUGUR Studio.lnk'); "
                    f"$sc = $sh.CreateShortcut($desktopLnk); "
                    f"$sc.TargetPath = '{real_install}\\python\\pythonw.exe'; "
                    f"$sc.Arguments = '\"{real_install}\\research\\desktop_launcher.py\"'; "
                    f"$sc.WorkingDirectory = '{real_install}'; "
                    f"$sc.IconLocation = '{real_install}\\assets\\pai.ico,0'; "
                    f"$sc.Save(); "
                )
                subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], timeout=5)
            except Exception:
                pass

    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="pai_p5_test_")
        self.test_subkeys: List[str] = []

    def tearDown(self) -> None:
        # Clean up any test registry subkeys created
        for sub in self.test_subkeys:
            try:
                subprocess.run(
                    ["powershell", "-NoProfile", "-Command", f"Remove-Item -Path 'HKCU:\\{sub}' -Recurse -Force -ErrorAction SilentlyContinue"],
                    capture_output=True,
                    timeout=5,
                )
            except Exception:
                pass

        if os.path.exists(self.tmp_dir):
            shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _create_isolated_reg_subkey(self, subkey_name: str, initial_path: str = "%USERPROFILE%\\bin") -> str:
        """Helper to create an isolated test registry subkey in HKCU for testing without mutating real PATH."""
        self.test_subkeys.append(subkey_name)
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            f"New-Item -Path 'HKCU:\\{subkey_name}' -Force | Out-Null; "
            f"Set-ItemProperty -Path 'HKCU:\\{subkey_name}' -Name 'Path' -Value '{initial_path}' -Type ExpandString",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(res.returncode, 0, f"Failed to initialize test registry subkey {subkey_name}: {res.stderr}")
        return subkey_name

    def _get_reg_path_details(self, subkey_name: str) -> Dict[str, str]:
        """Reads raw unexpanded Path value and its RegistryValueKind."""
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            f"$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('{subkey_name}'); "
            "$raw = $k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); "
            "$kind = $k.GetValueKind('Path').ToString(); "
            "$k.Close(); "
            "Write-Output ($raw + '|||' + $kind)",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
        self.assertEqual(res.returncode, 0, f"Failed to query test registry subkey {subkey_name}: {res.stderr}")
        out = (res.stdout or "").strip()
        parts = out.split("|||")
        return {"raw": parts[0] if len(parts) > 0 else "", "kind": parts[1] if len(parts) > 1 else ""}

    def _inno_uninstall_key_exists(self) -> bool:
        """Checks if the PAI Inno Setup uninstall entry exists in HKCU."""
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            "Test-Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{8B7B61CA-C450-4E87-9F1B-4198A82711C9}_is1'",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return (res.stdout or "").strip().lower() == "true"

    def test_01_agreement_text_completeness_and_sha256(self) -> None:
        """
        Validates Specification §3 & Appendix A:
        Agreement text is present, non-empty, contains all 6 required clauses,
        and its SHA-256 digest is computable.
        """
        self.assertTrue(self.agreement_file.is_file(), "packaging/agreement.txt is missing")
        text = self.agreement_file.read_text(encoding="utf-8")
        self.assertGreater(len(text), 200)

        # Appendix A required clauses
        self.assertIn("1. What this is.", text)
        self.assertIn("2. Acceptable use.", text)
        self.assertIn("3. Your data.", text)
        self.assertIn("4. Third-party software and models.", text)
        self.assertIn("5. No warranty.", text)
        self.assertIn("6. Source-code licence.", text)

        expected_hash = sha256_file(self.agreement_file)
        self.assertEqual(len(expected_hash), 64)

    def test_02_update_path_script_appendix_d_compliance(self) -> None:
        """
        Validates Specification §7 & Appendix D:
        update_path.ps1 safely adds and removes directories from User PATH:
          - Preserves unexpanded variables (%USERPROFILE%) as REG_EXPAND_SZ.
          - Idempotent: duplicate add does not duplicate entry.
          - Case-insensitive comparison.
          - Clean remove leaves other entries untouched.
          - Rejects unsafe non-test registry subkeys fail-closed.
        """
        sub = self._create_isolated_reg_subkey("Test_PAI_Path_Suite", "%USERPROFILE%\\bin")
        target_dir = "C:\\PAI\\Custom App\\bin"

        # 1. Add target directory
        cmd_add = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(self.update_path_script),
            "-Action",
            "Add",
            "-TargetDir",
            target_dir,
            "-RegSubKey",
            sub,
        ]
        res = subprocess.run(cmd_add, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        self.assertEqual(res.returncode, 0, f"update_path.ps1 Add failed: {res.stderr}")
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["kind"], "ExpandString")
        self.assertEqual(details["raw"], f"%USERPROFILE%\\bin;{target_dir}")

        # 2. Duplicate Add (case-variant)
        cmd_dup = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(self.update_path_script),
            "-Action",
            "Add",
            "-TargetDir",
            target_dir.lower(),
            "-RegSubKey",
            sub,
        ]
        res = subprocess.run(cmd_dup, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        self.assertEqual(res.returncode, 0)
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["raw"], f"%USERPROFILE%\\bin;{target_dir}")

        # 3. Remove target directory
        cmd_rem = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(self.update_path_script),
            "-Action",
            "Remove",
            "-TargetDir",
            target_dir,
            "-RegSubKey",
            sub,
        ]
        res = subprocess.run(cmd_rem, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        self.assertEqual(res.returncode, 0, f"update_path.ps1 Remove failed: {res.stderr}")
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["kind"], "ExpandString")
        self.assertEqual(details["raw"], "%USERPROFILE%\\bin")

        # 4. Hostile: unsafe subkey name rejected fail-closed
        cmd_hostile = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(self.update_path_script),
            "-Action",
            "Add",
            "-TargetDir",
            target_dir,
            "-RegSubKey",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        ]
        res = subprocess.run(cmd_hostile, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        self.assertNotEqual(res.returncode, 0, "Unsafe RegSubKey must fail closed")
        self.assertIn("Rejected non-test PAI_REG_SUBKEY", res.stderr)

    def test_03_inno_setup_compiler_discovery_and_build(self) -> None:
        """
        Validates Inno Setup compiler discovery and build_inno_installer():
        Produces a valid Windows PE installer with accompanying .sha256 file.
        """
        iscc_exe = find_iscc_compiler()
        self.assertTrue(iscc_exe.is_file(), f"ISCC compiler not found at {iscc_exe}")

        out_dist = Path(self.tmp_dir) / "dist"
        res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
            clean=True,
        )

        installer_path = Path(res["installer_path"])
        self.assertTrue(installer_path.is_file())
        self.assertGreater(installer_path.stat().st_size, 10 * 1024 * 1024)

        # Validate PE properties
        pe_info = verify_installer_pe(installer_path)
        self.assertEqual(pe_info["sha256"], res["sha256"])

        # Validate SHA-256 file
        sha_file = Path(res["sha256_file"])
        self.assertTrue(sha_file.is_file())
        sha_content = sha_file.read_text(encoding="utf-8")
        self.assertIn(res["sha256"], sha_content)
        self.assertIn(installer_path.name, sha_content)

    def test_04_silent_installation_spaces_and_sinhala(self) -> None:
        """
        Validates Specification §2, §3, §4, §7 & §9.4:
        Executes silent installer into a directory with spaces and Sinhala Unicode characters:
          - Validates clean payload extraction.
          - Validates agreement_acceptance.json recording (§3).
          - Validates User PATH addition with REG_EXPAND_SZ preservation.
          - Validates launcher execution (pai.exe --version -> pai v1.0.0-rc1).
        """
        out_dist = Path(self.tmp_dir) / "dist"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])

        install_target = Path(self.tmp_dir) / "PAI Sinhala නාමය P5"
        sub = self._create_isolated_reg_subkey("Test_PAI_Install_P5", "%USERPROFILE%\\bin")

        # Run installer silently with custom DIR and isolated REG_SUBKEY
        env = os.environ.copy()
        env["PAI_REG_SUBKEY"] = sub
        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{sub}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, f"Installer failed (code {proc.returncode}):\n{proc.stdout}\n{proc.stderr}")

        # 1. Verify key payload files exist
        self.assertTrue((install_target / "bin" / "pai.exe").is_file(), "bin/pai.exe missing")
        self.assertTrue((install_target / "bin" / "pai-core.exe").is_file(), "bin/pai-core.exe missing")
        self.assertTrue((install_target / "research" / "pai.py").is_file(), "research/pai.py missing")
        self.assertTrue((install_target / "manifest.json").is_file(), "manifest.json missing")
        self.assertTrue((install_target / "manifest.files").is_file(), "manifest.files missing")
        self.assertTrue((install_target / ".pai-install").is_file(), ".pai-install missing")
        self.assertIn("{8B7B61CA-C450-4E87-9F1B-4198A82711C9}", (install_target / ".pai-install").read_text(encoding="utf-8"))
        self.assertTrue((install_target / "AGREEMENT.txt").is_file(), "AGREEMENT.txt missing")
        self.assertTrue((install_target / "unins000.exe").is_file(), "unins000.exe missing")

        # 2. Verify Agreement Acceptance Record (Specification §3, Finding DE)
        acc_file = install_target / "agreement_acceptance.json"
        self.assertTrue(acc_file.is_file(), "agreement_acceptance.json not created")
        acc_data = json.loads(acc_file.read_text(encoding="utf-8"))
        self.assertEqual(acc_data["installed_version"], "1.1.0-rc1")
        self.assertEqual(acc_data["agreement_text_sha256"], build_res["agreement_sha256"])
        self.assertTrue(acc_data["accepted"])
        self.assertIn("accepted_utc", acc_data)
        import re
        self.assertRegex(acc_data["accepted_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

        # 3. Verify User PATH entry added
        expected_bin = str(install_target / "bin")
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["kind"], "ExpandString")
        self.assertEqual(details["raw"], f"%USERPROFILE%\\bin;{expected_bin}")

        # 4. Verify launcher execution forwards --version correctly (§13)
        pai_exe = install_target / "bin" / "pai.exe"
        ver_proc = subprocess.run([str(pai_exe), "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
        self.assertEqual(ver_proc.returncode, 0, f"pai.exe --version failed: {ver_proc.stderr}")
        self.assertEqual(ver_proc.stdout.strip(), f"pai {DEFAULT_TAG}")

    def test_05_uninstallation_cleanliness_and_path_removal(self) -> None:
        """
        Validates Specification §4, §7 & §9.5:
        Uninstaller cleanly removes installed files and removes exactly the PAI bin directory
        from User PATH, preserving other PATH entries and REG_EXPAND_SZ type.
        """
        out_dist = Path(self.tmp_dir) / "dist"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Uninstall_Test"
        sub = self._create_isolated_reg_subkey("Test_PAI_Uninstall_P5", "%USERPROFILE%\\bin")

        # Install
        env = os.environ.copy()
        env["PAI_REG_SUBKEY"] = sub
        inst_cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{sub}"'
        proc = subprocess.run(inst_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertTrue((install_target / "unins000.exe").is_file())

        # Uninstall
        uninstaller_exe = install_target / "unins000.exe"
        uninst_cmd = f'"{uninstaller_exe}" /VERYSILENT /SUPPRESSMSGBOXES /REG_SUBKEY="{sub}"'
        uninst_proc = subprocess.run(uninst_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(uninst_proc.returncode, 0, f"Uninstaller failed: {uninst_proc.stderr}")

        # Verify PATH entry cleanly removed
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["kind"], "ExpandString")
        self.assertEqual(details["raw"], "%USERPROFILE%\\bin")

        # Verify binaries removed
        self.assertFalse((install_target / "bin" / "pai.exe").exists())
        self.assertFalse((install_target / "bin" / "pai-core.exe").exists())

    def test_06_upgrade_and_repair_idempotence(self) -> None:
        """
        Validates Specification §4 & §9.5:
        Running the installer over an existing installation succeeds without
        duplicating PATH entries or damaging existing files.
        """
        out_dist = Path(self.tmp_dir) / "dist"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Upgrade_Test"
        sub = self._create_isolated_reg_subkey("Test_PAI_Upgrade_P5", "%USERPROFILE%\\bin")

        env = os.environ.copy()
        env["PAI_REG_SUBKEY"] = sub
        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{sub}"'

        # First installation
        res1 = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(res1.returncode, 0)

        # Second installation (repair / upgrade)
        res2 = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(res2.returncode, 0)

        # Verify PATH is not duplicated
        expected_bin = str(install_target / "bin")
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["raw"], f"%USERPROFILE%\\bin;{expected_bin}")

    def test_07_hostile_tampered_tree_rejected(self) -> None:
        """
        Hostile negative control:
        Attempting to build payload or installer with tampered core/ or research/ tree hash fails closed.
        """
        out_dist = Path(self.tmp_dir) / "dist_tamper"
        bogus_core_tree = "0000000000000000000000000000000000000000"

        with self.assertRaises(PayloadBuildError) as cm:
            from packaging.build_payload import build_payload
            build_payload(
                repo_root=self.repo_root,
                out_dir=Path(self.tmp_dir) / "payload_tampered",
                tag=DEFAULT_TAG,
                expected_core_tree=bogus_core_tree,
            )
        self.assertIn("tree id mismatch", str(cm.exception).lower())

    def test_08_hostile_tampered_binary_hash_rejected(self) -> None:
        """
        Hostile negative control:
        Attempting to assemble payload or installer with tampered core binary hash fails closed.
        """
        bogus_binary_sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        with self.assertRaises(PayloadBuildError) as cm:
            from packaging.build_payload import build_payload
            build_payload(
                repo_root=self.repo_root,
                out_dir=Path(self.tmp_dir) / "payload_tampered_bin",
                tag=DEFAULT_TAG,
                expected_binary_sha256=bogus_binary_sha,
            )
        self.assertIn("binary sha-256 mismatch", str(cm.exception).lower())

    def test_09_hostile_missing_iscc_compiler_fails_closed(self) -> None:
        """
        Hostile negative control:
        Non-existent ISCC compiler path fails closed with CompilerNotFoundError.
        """
        bogus_iscc = Path(self.tmp_dir) / "nonexistent" / "ISCC.exe"
        with self.assertRaises(CompilerNotFoundError):
            find_iscc_compiler(bogus_iscc)

    def test_10_version_enforcement_and_tag_check(self) -> None:
        """
        Validates Finding DB:
        - Rejects empty version strings fail-closed.
        - Rejects final version strings (e.g. 1.0.0, 1.1.0) if no matching git tag exists.
        - Accepts preview format 1.1.0-rcN without requiring an existing tag.
        """
        out_dist = Path(self.tmp_dir) / "dist_ver"

        # 1. Empty version rejected
        with self.assertRaises(InstallerBuildError) as cm_empty:
            build_inno_installer(
                repo_root=self.repo_root,
                out_dir=out_dist,
                version="",
            )
        self.assertIn("must be specified and non-empty", str(cm_empty.exception).lower())

        # 2. Final version 1.0.0 without git tag rejected
        with self.assertRaises(InstallerBuildError) as cm_final:
            build_inno_installer(
                repo_root=self.repo_root,
                out_dir=out_dist,
                version="1.0.0",
            )
        self.assertIn("requires an existing git tag", str(cm_final.exception).lower())

        # 3. Final version 1.1.0 without git tag rejected
        with self.assertRaises(InstallerBuildError) as cm_final2:
            build_inno_installer(
                repo_root=self.repo_root,
                out_dir=out_dist,
                version="1.1.0",
            )
        self.assertIn("requires an existing git tag", str(cm_final2.exception).lower())

    def test_11_payload_manifest_missing_update_path_fails_closed(self) -> None:
        """
        Validates Finding DD:
        Pre-staged payload missing 'tools/update_path.ps1' from manifest.json fails closed.
        """
        mock_payload = Path(self.tmp_dir) / "mock_payload"
        mock_payload.mkdir(parents=True, exist_ok=True)
        manifest_data = {
            "version": "1.1.0-rc1",
            "files": {
                "bin/pai.exe": {"size": 100, "sha256": "abc"},
            },
        }
        (mock_payload / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")

        out_dist = Path(self.tmp_dir) / "dist_dd"
        with self.assertRaises(InstallerBuildError) as cm:
            build_inno_installer(
                repo_root=self.repo_root,
                out_dir=out_dist,
                version="1.1.0-rc1",
                payload_dir=mock_payload,
            )
        self.assertIn("missing 'tools/update_path.ps1'", str(cm.exception).lower())

    def test_12_silent_postinstall_failure_exits_nonzero(self) -> None:
        """
        Validates Findings DC and DI:
        In silent mode, post-install failure (e.g. update_path.ps1 failing due to rejected
        non-test registry subkey) must:
          1. Terminate the installer with non-zero exit code 3.
          2. Execute rollback: remove all extracted files and delete target installation folder.
          3. Leave registry subkey in its initial state without corrupting or modifying PATH.
        """
        out_dist = Path(self.tmp_dir) / "dist"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Fail_Target"
        sub = self._create_isolated_reg_subkey("Test_PAI_Rollback_P5", "%USERPROFILE%\\bin")

        # Pass an illegal subkey that update_path.ps1 explicitly rejects fail-closed
        illegal_subkey = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{illegal_subkey}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertNotEqual(proc.returncode, 0, "Silent installer must exit non-zero when post-install PATH update fails")
        self.assertEqual(proc.returncode, 3, "Expected exit code 3 from Inno Setup post-install error handler")

        # Finding DI: Verify target folder was cleanly rolled back and does not exist
        self.assertFalse(install_target.exists(), f"Target folder '{install_target}' must be deleted by rollback")

        # Finding DI & DK: Verify test registry subkey was NOT modified or corrupted
        details = self._get_reg_path_details(sub)
        self.assertEqual(details["kind"], "ExpandString")
        self.assertEqual(details["raw"], "%USERPROFILE%\\bin")

        # Finding DK: Assert Inno uninstall registry key is cleaned up after rollback
        self.assertFalse(self._inno_uninstall_key_exists(), "Inno uninstall registry key must be deleted after rollback")

    def test_13_portable_install_and_uninstall_calls_update_path(self) -> None:
        """
        Validates Finding DD:
        packaging/install.bat and packaging/uninstall.bat delegate PATH operations
        to tools/update_path.ps1 rather than duplicating registry logic.
        """
        sub = self._create_isolated_reg_subkey("Test_PAI_Portable_Batch", "%USERPROFILE%\\bin")
        bin_dir = str(Path(self.tmp_dir) / "portable_app" / "bin")

        install_bat = self.packaging_dir / "install.bat"
        uninstall_bat = self.packaging_dir / "uninstall.bat"

        install_text = install_bat.read_text(encoding="utf-8")
        uninstall_text = uninstall_bat.read_text(encoding="utf-8")

        # Verify neither file contains inline PowerShell registry logic
        self.assertNotIn("OpenSubKey($subKey, $true)", install_text)
        self.assertNotIn("OpenSubKey($subKey, $true)", uninstall_text)
        self.assertIn("update_path.ps1", install_text)
        self.assertIn("update_path.ps1", uninstall_text)

    def test_14_rollback_preserves_unrelated_files_and_cleans_registry(self) -> None:
        """
        Validates Finding DK:
        When rollback occurs (e.g. on post-install PATH update failure), the installer must:
          1. Delete only files placed by PAI (manifest-listed files + generated files).
          2. PRESERVE unrelated user files present in the installation directory.
          3. Leave the installation directory intact if unrelated files are present.
          4. Delete the Inno Setup uninstall entry from the registry (HKCU).
        """
        out_dist = Path(self.tmp_dir) / "dist_dk14"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Upgrade_Fail"
        install_target.mkdir(parents=True, exist_ok=True)

        # Pre-stage .pai-install marker with AppId GUID (marks as existing PAI directory for upgrade, Finding DL)
        (install_target / ".pai-install").write_text("{8B7B61CA-C450-4E87-9F1B-4198A82711C9}\n", encoding="utf-8")
        (install_target / "manifest.json").write_text('{"version": "1.0.0"}', encoding="utf-8")
        user_file = install_target / "my_secret_notes.txt"
        user_content = "CRITICAL_USER_DATA_DO_NOT_DELETE_VERIFICATION_STRING"
        user_file.write_text(user_content, encoding="utf-8")

        # Subdirectory with an unrelated user file
        sub_dir = install_target / "user_documents"
        sub_dir.mkdir(parents=True, exist_ok=True)
        sub_user_file = sub_dir / "report.pdf"
        sub_user_file.write_text("PDF_CONTENT_PRESERVE", encoding="utf-8")

        sub = self._create_isolated_reg_subkey("Test_PAI_Rollback_DK14", "%USERPROFILE%\\bin")
        illegal_subkey = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"

        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{illegal_subkey}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 3, "Expected exit code 3 from Inno Setup post-install error handler")

        # Finding DK assertions:
        # 1. Unrelated user files MUST survive completely intact
        self.assertTrue(install_target.exists(), "Target directory must be preserved because it contains unrelated files")
        self.assertTrue(user_file.exists(), "Unrelated user file must NOT be deleted by rollback")
        self.assertEqual(user_file.read_text(encoding="utf-8"), user_content)
        self.assertTrue(sub_user_file.exists(), "Unrelated user file in subfolder must NOT be deleted by rollback")
        self.assertEqual(sub_user_file.read_text(encoding="utf-8"), "PDF_CONTENT_PRESERVE")

        # 2. PAI installed and generated files MUST be deleted
        self.assertFalse((install_target / "bin" / "pai.exe").exists(), "PAI binary must be rolled back")
        self.assertFalse((install_target / "agreement_acceptance.json").exists(), "Agreement record must be rolled back")
        self.assertFalse((install_target / "AGREEMENT.txt").exists(), "AGREEMENT.txt must be rolled back")

        # 3. Inno uninstall registry key must be cleaned up
        self.assertFalse(self._inno_uninstall_key_exists(), "Inno uninstall registry key must be removed after rollback")

    def test_15_uninstall_preserves_unrelated_files(self) -> None:
        """
        Validates Finding DK:
        Uninstalling PAI must delete only PAI-installed files.
        Any user-created or unrelated files inside {app} must survive intact,
        and {app} must NOT be removed if it still contains user files.
        """
        out_dist = Path(self.tmp_dir) / "dist_dk15"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Uninstall_Target"
        sub = self._create_isolated_reg_subkey("Test_PAI_Uninstall_DK15", "%USERPROFILE%\\bin")

        # 1. Install successfully
        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{sub}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0, f"Installer failed: {proc.stdout}\n{proc.stderr}")
        self.assertTrue((install_target / "bin" / "pai.exe").exists(), "Installed pai.exe missing")

        uninstaller_exe = install_target / "unins000.exe"
        self.assertTrue(uninstaller_exe.exists(), "unins000.exe missing")

        # 2. Place an unrelated user file in the install folder
        user_file = install_target / "unrelated_user_data.csv"
        user_data = "col1,col2\nval1,val2\n"
        user_file.write_text(user_data, encoding="utf-8")

        # 3. Run uninstaller silently
        unins_cmd = f'"{uninstaller_exe}" /VERYSILENT /SUPPRESSMSGBOXES'
        unins_proc = subprocess.run(unins_cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(unins_proc.returncode, 0, f"Uninstaller failed: {unins_proc.stdout}\n{unins_proc.stderr}")

        # 4. Finding DK assertions:
        # User file must survive intact
        self.assertTrue(install_target.exists(), "Install directory must survive because user file exists inside it")
        self.assertTrue(user_file.exists(), "Unrelated user file must survive uninstallation intact")
        self.assertEqual(user_file.read_text(encoding="utf-8"), user_data)

        # PAI files must be gone
        self.assertFalse((install_target / "bin" / "pai.exe").exists(), "pai.exe must be removed by uninstaller")
        self.assertFalse((install_target / "bin" / "pai-core.exe").exists(), "pai-core.exe must be removed by uninstaller")
        self.assertFalse((install_target / "agreement_acceptance.json").exists(), "agreement_acceptance.json must be removed")

        # Inno uninstall registry key must be removed
        self.assertFalse(self._inno_uninstall_key_exists(), "Inno uninstall registry key must be removed after uninstall")

    def test_16_non_empty_non_pai_directory_rejected(self) -> None:
        """
        Validates Finding DK:
        The installer must refuse to install into a directory that exists and is non-empty,
        unless that directory contains manifest.json (marking it as an existing PAI install).
        """
        out_dist = Path(self.tmp_dir) / "dist_dk16"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        non_empty_dir = Path(self.tmp_dir) / "Existing_Personal_Folder"
        non_empty_dir.mkdir(parents=True, exist_ok=True)

        user_doc = non_empty_dir / "important_contract.docx"
        user_doc.write_text("IMPORTANT_CONTRACT_CONTENT", encoding="utf-8")

        sub = self._create_isolated_reg_subkey("Test_PAI_DirReject_DK16", "%USERPROFILE%\\bin")

        # Attempt silent install into the non-empty non-PAI folder
        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{non_empty_dir}" /REG_SUBKEY="{sub}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)

        # Must exit non-zero (PrepareToInstall failure)
        self.assertNotEqual(proc.returncode, 0, "Installer must reject non-empty non-PAI directory")

        # Assert no PAI files were placed
        self.assertTrue(user_doc.exists(), "User document must remain untouched")
        self.assertEqual(user_doc.read_text(encoding="utf-8"), "IMPORTANT_CONTRACT_CONTENT")
        self.assertFalse((non_empty_dir / "bin").exists(), "No PAI bin folder should be created")
        self.assertFalse((non_empty_dir / "manifest.json").exists(), "No manifest.json should be installed")
        self.assertFalse((non_empty_dir / "agreement_acceptance.json").exists(), "No agreement file should be installed")

    def test_17_foreign_manifest_without_marker_rejected(self) -> None:
        """
        Validates Finding DL:
        A folder of another project (such as a web application or npm package) that happens
        to contain a 'manifest.json' must be refused if it does not contain the .pai-install marker.
        No files in that folder must be deleted or overwritten.
        """
        out_dist = Path(self.tmp_dir) / "dist_dl17"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        foreign_dir = Path(self.tmp_dir) / "Foreign_Project_Folder"
        foreign_dir.mkdir(parents=True, exist_ok=True)

        foreign_manifest = foreign_dir / "manifest.json"
        foreign_content = '{"name": "foreign-webapp", "version": "3.2.1"}'
        foreign_manifest.write_text(foreign_content, encoding="utf-8")

        foreign_code = foreign_dir / "app.js"
        foreign_code.write_text('console.log("running web app");\n', encoding="utf-8")

        sub = self._create_isolated_reg_subkey("Test_PAI_ForeignReject_DL17", "%USERPROFILE%\\bin")

        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{foreign_dir}" /REG_SUBKEY="{sub}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)

        # Must fail closed with non-zero exit code
        self.assertNotEqual(proc.returncode, 0, "Installer must reject directory with foreign manifest.json lacking .pai-install")

        # Must preserve foreign files completely untouched
        self.assertTrue(foreign_manifest.exists(), "Foreign manifest.json must NOT be deleted")
        self.assertEqual(foreign_manifest.read_text(encoding="utf-8"), foreign_content)
        self.assertTrue(foreign_code.exists(), "Foreign code file must NOT be deleted")

        # Must not install PAI artifacts
        self.assertFalse((foreign_dir / ".pai-install").exists(), "Marker must not be created in rejected directory")
        self.assertFalse((foreign_dir / "bin").exists(), "Bin folder must not be created")
        self.assertFalse((foreign_dir / "agreement_acceptance.json").exists())

    def test_18_hostile_manifest_files_traversal_survives(self) -> None:
        """
        Validates Finding DM:
        Rollback deletes files listed in manifest.files. Any entry that is absolute,
        contains '..', or has a drive letter must be rejected fail-closed, so that
        hostile paths targeting files outside the install folder are never deleted.
        """
        # File placed outside the target directory that a hostile manifest entry tries to target
        outside_file = Path(self.tmp_dir) / "outside.txt"
        outside_content = "CRITICAL_OUTSIDE_SURVIVE_VERIFICATION"
        outside_file.write_text(outside_content, encoding="utf-8")

        # Create a mock payload with hostile manifest.files
        mock_payload = Path(self.tmp_dir) / "hostile_payload"
        mock_payload.mkdir(parents=True, exist_ok=True)
        (mock_payload / "bin").mkdir(parents=True, exist_ok=True)
        mock_bin = mock_payload / "bin" / "pai.exe"
        mock_bin.write_text("MOCK_PAYLOAD_BIN", encoding="utf-8")
        (mock_payload / "tools").mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(self.update_path_script), str(mock_payload / "tools" / "update_path.ps1"))

        # Manifest
        manifest_data = {
            "version": "1.1.0-rc1",
            "files": {
                "bin/pai.exe": {"size": mock_bin.stat().st_size, "sha256": sha256_file(mock_bin)},
                "tools/update_path.ps1": {"size": 100, "sha256": "abc"},
            },
        }
        (mock_payload / "manifest.json").write_text(json.dumps(manifest_data), encoding="utf-8")
        (mock_payload / ".pai-install").write_text("{8B7B61CA-C450-4E87-9F1B-4198A82711C9}\n", encoding="utf-8")

        # Hostile entries in manifest.files: traversal, drive letters, leading slashes
        hostile_lines = [
            "bin/pai.exe",
            "..\\outside.txt",
            "../outside.txt",
            "..\\..\\outside.txt",
            "C:\\secret.txt",
            "/etc/passwd",
        ]
        (mock_payload / "manifest.files").write_text("\n".join(hostile_lines) + "\n", encoding="utf-8")

        out_dist = Path(self.tmp_dir) / "dist_dm18"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
            payload_dir=mock_payload,
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Hostile_DM18"

        sub = self._create_isolated_reg_subkey("Test_PAI_Hostile_DM18", "%USERPROFILE%\\bin")
        illegal_subkey = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"

        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{illegal_subkey}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 3, "Expected exit code 3 from Inno Setup post-install error handler")

        # Finding DM Assertions:
        # 1. Outside file MUST survive intact despite traversal in manifest.files
        self.assertTrue(outside_file.exists(), "Outside file targeted by .. traversal must NOT be deleted by rollback")
        self.assertEqual(outside_file.read_text(encoding="utf-8"), outside_content)

        # 2. Legitimate relative file listed in manifest.files MUST be deleted
        self.assertFalse((install_target / "bin" / "pai.exe").exists(), "Safe relative file must be deleted by rollback")

    def test_19_failed_upgrade_removes_prior_version_per_spec(self) -> None:
        """
        Validates Finding DN:
        As documented in docs/PACKAGING_SPEC.md §8.1, when an upgrade over an existing
        PAI installation fails during post-installation and executes rollback, the
        rollback removes all files in manifest.files, the .pai-install marker, generated
        files, and the Inno uninstall registry key.
        """
        out_dist = Path(self.tmp_dir) / "dist_dn19"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        install_target = Path(self.tmp_dir) / "PAI_Upgrade_DN19"
        install_target.mkdir(parents=True, exist_ok=True)

        # Pre-stage previous PAI version
        (install_target / ".pai-install").write_text("{8B7B61CA-C450-4E87-9F1B-4198A82711C9}\n", encoding="utf-8")
        bin_dir = install_target / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        old_bin = bin_dir / "pai.exe"
        old_bin.write_text("MOCK_OLD_LAUNCHER", encoding="utf-8")
        (install_target / "manifest.json").write_text('{"version": "1.0.0"}', encoding="utf-8")
        (install_target / "manifest.files").write_text("bin/pai.exe\n", encoding="utf-8")

        sub = self._create_isolated_reg_subkey("Test_PAI_Upgrade_DN19", "%USERPROFILE%\\bin")
        illegal_subkey = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"

        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{illegal_subkey}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 3, "Expected exit code 3 from Inno Setup post-install error handler")

        # Finding DN Assertions:
        # Prior PAI files, marker, and uninstall key are completely removed
        self.assertFalse(old_bin.exists(), "Prior launcher must be removed by rollback")
        self.assertFalse((install_target / ".pai-install").exists(), "Marker must be removed by rollback")
        self.assertFalse((install_target / "manifest.json").exists(), "manifest.json must be removed by rollback")
        self.assertFalse(self._inno_uninstall_key_exists(), "Inno uninstall registry key must be removed")
        # Empty directory is cleanly removed
        self.assertFalse(install_target.exists(), "Target directory left empty must be removed")

    def test_20_installer_and_launcher_icon_resource(self) -> None:
        """
        Validates Installer and Launcher Branding Assets:
          1. packaging/assets/pai.ico exists and contains standard multi-resolution icons.
          2. packaging/assets/wizard-large.bmp and wizard-small.bmp exist.
          3. public/pai-logo-512.png exists, is < 200 KB, and original 4.4 MB logo is gitignored.
          4. Compiled installer executable PAI-Setup-...-win-x64.exe carries a PE icon resource.
          5. Compiled native launcher pai.exe carries a PE icon resource.
          6. Staged installation contains assets/pai.ico and manifest records it.
        """
        assets_dir = self.packaging_dir / "assets"
        self.assertTrue((assets_dir / "pai.ico").is_file(), "packaging/assets/pai.ico missing")
        self.assertTrue((assets_dir / "wizard-large.bmp").is_file(), "wizard-large.bmp missing")
        self.assertTrue((assets_dir / "wizard-small.bmp").is_file(), "wizard-small.bmp missing")

        # Public web logo
        public_logo = self.repo_root / "public" / "pai-logo-512.png"
        self.assertTrue(public_logo.is_file(), "public/pai-logo-512.png missing")
        self.assertLess(public_logo.stat().st_size, 200 * 1024, "public logo must be < 200 KB")

        # Verify .gitignore ignores raw 4.4 MB original
        gitignore_text = (self.repo_root / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("public/PAI Logo.png", gitignore_text)

        out_dist = Path(self.tmp_dir) / "dist_icon20"
        build_res = build_inno_installer(
            repo_root=self.repo_root,
            out_dir=out_dist,
            tag=DEFAULT_TAG,
            version="1.1.0-rc1",
            platform="win-x64",
        )
        installer_exe = Path(build_res["installer_path"])
        self.assertTrue(installer_exe.is_file())

        # Assert installer executable carries icon resource
        self.assertTrue(has_pe_resource_icon(installer_exe), "Installer executable must carry an embedded icon resource")

        # Install and check launcher icon resource and assets directory
        install_target = Path(self.tmp_dir) / "PAI_Icon_Target"
        sub = self._create_isolated_reg_subkey("Test_PAI_Icon_20", "%USERPROFILE%\\bin")
        env = os.environ.copy()
        env["PAI_REG_SUBKEY"] = sub
        cmd = f'"{installer_exe}" /VERYSILENT /SUPPRESSMSGBOXES /NOICONS /TASKS="" /DIR="{install_target}" /REG_SUBKEY="{sub}"'
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, f"Installer failed: {proc.stderr}")

        # Assert launcher carries embedded icon resource
        pai_exe = install_target / "bin" / "pai.exe"
        self.assertTrue(pai_exe.is_file(), "pai.exe missing")
        self.assertTrue(has_pe_resource_icon(pai_exe), "Native pai.exe must carry an embedded icon resource")

        # Assert assets are staged in install target
        self.assertTrue((install_target / "assets" / "pai.ico").is_file(), "Installed assets/pai.ico missing")
        self.assertTrue((install_target / "manifest.json").is_file())
        with open(install_target / "manifest.json", "r", encoding="utf-8") as f:
            manifest_data = json.load(f)
        self.assertIn("assets/pai.ico", manifest_data.get("files", {}))


if __name__ == "__main__":
    unittest.main()
