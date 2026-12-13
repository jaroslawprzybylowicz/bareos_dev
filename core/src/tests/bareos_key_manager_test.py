#!/usr/bin/env python3
# BAREOS® - Backup Archiving REcovery Open Sourced
# Copyright (C) 2026-2026 Bareos GmbH & Co. KG
"""Unit tests for core/scripts/bareos-key-manager.py (GPG / DR / RO keydir)."""

import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__), "..", "..", "scripts", "bareos-key-manager.py"
    )
)


def parse_kv(output: str) -> dict[str, str]:
    res: dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k.strip()] = v.strip()
    return res


class BareosKeyManagerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="bareos_km_test_")
        self.gnupghome = os.path.join(self.tmp, "gnupg")
        os.makedirs(self.gnupghome, mode=0o700)
        self.keydir = os.path.join(self.tmp, "keys")
        os.makedirs(self.keydir, mode=0o700)

        batch = """\
%echo Generating test GPG key
Key-Type: RSA
Key-Length: 2048
Subkey-Type: RSA
Subkey-Length: 2048
Name-Real: Bareos DR Test
Name-Email: dr-test@bareos.local
Expire-Date: 0
%no-protection
%commit
"""
        subprocess.run(
            ["gpg", "--homedir", self.gnupghome, "--batch", "--gen-key"],
            input=batch.encode("ascii"),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        out = subprocess.check_output(
            [
                "gpg",
                "--homedir",
                self.gnupghome,
                "--list-keys",
                "--with-colons",
                "dr-test@bareos.local",
            ],
            text=True,
        )
        self.fpr = ""
        for line in out.splitlines():
            if line.startswith("fpr:"):
                self.fpr = line.split(":")[9]
                break
        self.assertTrue(self.fpr)

    def tearDown(self) -> None:
        for root, dirs, _ in os.walk(self.tmp):
            for d in dirs:
                try:
                    os.chmod(os.path.join(root, d), 0o700)
                except OSError:
                    pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_km(
        self, args: list[str], stdin_text: str = "", check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, SCRIPT] + args,
            input=stdin_text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=check,
        )

    def test_label_read_cache_and_stale_cache_override(self) -> None:
        # 1. LABEL generates 32B key + GPG ciphertext + 0600 cache files
        p1 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-recipient",
                self.fpr,
                "--gpg-home",
                self.gnupghome,
                "LABEL",
                "VOL001",
                "OffsitePool",
            ]
        )
        kv1 = parse_kv(p1.stdout)
        self.assertEqual(len(bytes.fromhex(kv1["KEY"])), 32)
        self.assertTrue(kv1["ENC_KEY"])
        self.assertEqual(kv1["MASTER_KEY_ID"], self.fpr)

        key_file = os.path.join(self.keydir, "VOL001.key")
        self.assertEqual(stat.S_IMODE(os.stat(key_file).st_mode), 0o600)

        # 2. Normal READ hits local cache without needing GPG decrypt
        p2 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-home",
                "/nonexistent/gnupg",
                "--no-scd-learn",
                "READ",
                "VOL001",
            ],
            stdin_text=f"ENC_KEY={kv1['ENC_KEY']}\nMASTER_KEY_ID={self.fpr}\n",
        )
        kv2 = parse_kv(p2.stdout)
        self.assertEqual(kv2["KEY"], kv1["KEY"])

        # 3. Stale non-GPG cache (missing .cipher or wrong .key) MUST NOT
        # shadow Block 0 ENC_KEY!
        with open(key_file, "w", encoding="ascii") as fh:
            fh.write("00" * 32 + "\n")
        os.unlink(os.path.join(self.keydir, "VOL001.cipher"))

        p3 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-home",
                self.gnupghome,
                "--no-scd-learn",
                "READ",
                "VOL001",
            ],
            stdin_text=f"ENC_KEY={kv1['ENC_KEY']}\nMASTER_KEY_ID={self.fpr}\n",
        )
        kv3 = parse_kv(p3.stdout)
        self.assertEqual(kv3["KEY"], kv1["KEY"])

    def test_bare_metal_dr_read_only_0500_and_missing_keydir(self) -> None:
        p1 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-recipient",
                self.fpr,
                "--gpg-home",
                self.gnupghome,
                "LABEL",
                "DRVOL01",
            ]
        )
        kv1 = parse_kv(p1.stdout)

        # Empty 0500 read-only keydir (simulates live DR ISO)
        ro_dir = os.path.join(self.tmp, "ro_keys")
        os.makedirs(ro_dir, mode=0o500)
        os.chmod(ro_dir, 0o500)

        p2 = self.run_km(
            [
                "--keydir",
                ro_dir,
                "--gpg-home",
                self.gnupghome,
                "--no-scd-learn",
                "READ",
                "DRVOL01",
            ],
            stdin_text=f"ENC_KEY={kv1['ENC_KEY']}\nMASTER_KEY_ID={self.fpr}\n",
        )
        self.assertEqual(parse_kv(p2.stdout)["KEY"], kv1["KEY"])

        # Uncreatable keydir path under read-only parent
        p3 = self.run_km(
            [
                "--keydir",
                os.path.join(ro_dir, "nested", "keys"),
                "--gpg-home",
                self.gnupghome,
                "--no-scd-learn",
                "READ",
                "DRVOL01",
            ],
            stdin_text=f"ENC_KEY={kv1['ENC_KEY']}\nMASTER_KEY_ID={self.fpr}\n",
        )
        self.assertEqual(parse_kv(p3.stdout)["KEY"], kv1["KEY"])

    def test_three_rsa4096_recipients_multi_yubikey_dr(self) -> None:
        # Simulate 3 independent RSA-4096 YubiKeys: generate each in its own
        # GNUPGHOME, import all 3 public keys into the labeling keyring, LABEL
        # encrypting to all 3 recipients simultaneously, and verify EVERY key
        # independently unwraps the exact same 32B volume key in DR mode.
        label_gnupg = os.path.join(self.tmp, "gnupg_label_multi")
        os.makedirs(label_gnupg, mode=0o700)
        key_homes: list[str] = []
        fprs: list[str] = []

        for idx in (1, 2, 3):
            gh = os.path.join(self.tmp, f"gnupg_yk{idx}")
            os.makedirs(gh, mode=0o700)
            batch = f"""\
Key-Type: RSA
Key-Length: 4096
Subkey-Type: RSA
Subkey-Length: 4096
Name-Real: Bareos YubiKey {idx}
Name-Email: yk{idx}@bareos.local
Expire-Date: 0
%no-protection
%commit
"""
            subprocess.run(
                ["gpg", "--homedir", gh, "--batch", "--gen-key"],
                input=batch.encode("ascii"),
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            out = subprocess.check_output(
                [
                    "gpg",
                    "--homedir",
                    gh,
                    "--list-keys",
                    "--with-colons",
                    f"yk{idx}@bareos.local",
                ],
                text=True,
            )
            fpr = next(
                line.split(":")[9]
                for line in out.splitlines()
                if line.startswith("fpr:")
            )
            pub = subprocess.check_output(
                ["gpg", "--homedir", gh, "--export", fpr]
            )
            subprocess.run(
                ["gpg", "--homedir", label_gnupg, "--batch", "--import"],
                input=pub,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            key_homes.append(gh)
            fprs.append(fpr)

        p_label = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-recipient",
                fprs[0],
                "--gpg-recipient",
                f"{fprs[1]},{fprs[2]}",
                "--gpg-home",
                label_gnupg,
                "LABEL",
                "MULTI4096",
                "OffsitePool",
            ]
        )
        kv = parse_kv(p_label.stdout)
        self.assertEqual(len(bytes.fromhex(kv["KEY"])), 32)
        # 3 x RSA-4096 base64 ciphertext exceeds 2048B and fits well in 16384B
        self.assertGreater(len(kv["ENC_KEY"]), 2048)
        self.assertLess(len(kv["ENC_KEY"]), 16384)
        self.assertEqual(kv["MASTER_KEY_ID"], ",".join(fprs))

        ro_dir = os.path.join(self.tmp, "ro_keys_multi")
        os.makedirs(ro_dir, mode=0o500)
        os.chmod(ro_dir, 0o500)
        stdin_b0 = (
            f"ENC_KEY={kv['ENC_KEY']}\nMASTER_KEY_ID={kv['MASTER_KEY_ID']}\n"
        )
        for gh in key_homes:
            p_read = self.run_km(
                [
                    "--keydir",
                    ro_dir,
                    "--gpg-home",
                    gh,
                    "--no-scd-learn",
                    "READ",
                    "MULTI4096",
                ],
                stdin_text=stdin_b0,
            )
            self.assertEqual(parse_kv(p_read.stdout)["KEY"], kv["KEY"])

    def test_rejects_path_traversal_and_missing_recipients(self) -> None:
        # Missing --gpg-recipient on LABEL must exit with code 2.
        p_no_rec = self.run_km(
            ["--keydir", self.keydir, "LABEL", "VOL001", "Pool1"], check=False
        )
        self.assertEqual(p_no_rec.returncode, 2)

        # Path traversal / directory prefixes in volume name must be rejected.
        for bad_vol in ("../VOL001", "poolA/VOL001", "poolA\\VOL001", "."):
            p_bad = self.run_km(
                [
                    "--keydir",
                    self.keydir,
                    "--gpg-recipient",
                    self.fpr,
                    "--gpg-home",
                    self.gnupghome,
                    "LABEL",
                    bad_vol,
                    "Pool1",
                ],
                check=False,
            )
            self.assertNotEqual(p_bad.returncode, 0, f"Accepted {bad_vol!r}")

    def test_scd_learn_timeout_is_caught_cleanly(self) -> None:
        p1 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-recipient",
                self.fpr,
                "--gpg-home",
                self.gnupghome,
                "LABEL",
                "VOL_TIMEOUT",
                "Pool1",
            ]
        )
        kv = parse_kv(p1.stdout)

        spec = importlib.util.spec_from_file_location("bareos_km", SCRIPT)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        real_run = subprocess.run
        scd_calls = 0

        def fake_run(cmd, *args, **kwargs):
            nonlocal scd_calls
            if cmd and cmd[0] == "gpg-connect-agent":
                scd_calls += 1
                self.assertEqual(kwargs.get("timeout"), 15)
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=15)
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(mod.subprocess, "run", side_effect=fake_run):
            raw = mod.gpg_decrypt_key(
                kv["ENC_KEY"], self.gnupghome, try_scd_learn=True
            )
        self.assertEqual(scd_calls, 1)
        self.assertEqual(raw.hex(), kv["KEY"])

    def test_leading_dash_volume_and_pool_names(self) -> None:
        p1 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-recipient",
                self.fpr,
                "--gpg-home",
                self.gnupghome,
                "LABEL",
                "-VOL-DASH-01",
                "-Pool-Dash",
            ]
        )
        kv1 = parse_kv(p1.stdout)
        self.assertEqual(len(bytes.fromhex(kv1["KEY"])), 32)
        p2 = self.run_km(
            [
                "--keydir",
                self.keydir,
                "--gpg-home",
                self.gnupghome,
                "--no-scd-learn",
                "READ",
                "-VOL-DASH-01",
            ],
            stdin_text=f"ENC_KEY={kv1['ENC_KEY']}\nMASTER_KEY_ID={self.fpr}\n",
        )
        self.assertEqual(parse_kv(p2.stdout)["KEY"], kv1["KEY"])


if __name__ == "__main__":
    unittest.main()
