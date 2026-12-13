#!/usr/bin/env python3
# BAREOS® - Backup Archiving REcovery Open Sourced
#
# Copyright (C) 2026-2026 Bareos GmbH & Co. KG
#
# This program is Free Software; you can redistribute it and/or
# modify it under the terms of version three of the GNU Affero General Public
# License as published by the Free Software Foundation and included
# in the file LICENSE.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
# 02110-1301, USA.
"""Bareos LTO Hardware Encryption Key Manager (Block 0 + GPG/YubiKey DR)."""

import argparse
import base64
import binascii
import os
import subprocess
import sys
import tempfile


def atomic_write_0600(path: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".km_", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def gpg_base_cmd(gpg_home: str | None) -> list[str]:
    cmd = ["gpg", "--batch", "--yes"]
    if gpg_home:
        cmd.extend(["--homedir", gpg_home])
    return cmd


def normalize_recipients(raw_recipients: list[str] | None) -> list[str]:
    recipients: list[str] = []
    for item in raw_recipients or []:
        for part in item.split(","):
            r = part.strip()
            if r and r not in recipients:
                recipients.append(r)
    return recipients


def gpg_encrypt_key(
    raw_key: bytes, recipients: list[str], gpg_home: str | None
) -> str:
    cmd = gpg_base_cmd(gpg_home) + [
        "--trust-model",
        "always",
        "--encrypt",
    ]
    for recipient in recipients:
        cmd.extend(["-r", recipient])
    proc = subprocess.run(
        cmd, input=raw_key, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"gpg encrypt failed ({proc.returncode}): "
            f"{proc.stderr.decode(errors='replace').strip()}"
        )
    return base64.b64encode(proc.stdout).decode("ascii")


def gpg_decrypt_key(
    enc_b64: str,
    gpg_home: str | None,
    passphrase: str | None = None,
    try_scd_learn: bool = True,
) -> bytes:
    if try_scd_learn:
        scd_cmd = ["gpg-connect-agent"]
        if gpg_home:
            scd_cmd.extend(["--homedir", gpg_home])
        scd_cmd.extend(["scd learn --force", "/bye"])
        try:
            subprocess.run(
                scd_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    try:
        ciphertext = base64.b64decode(enc_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid base64 ENC_KEY: {exc}") from exc

    cmd = gpg_base_cmd(gpg_home) + ["--decrypt"]
    pass_fds: tuple[int, ...] = ()
    pw_rfd: int | None = None
    if passphrase is not None:
        pw_rfd, pw_wfd = os.pipe()
        try:
            os.write(pw_wfd, passphrase.encode("utf-8") + b"\n")
        finally:
            os.close(pw_wfd)
        cmd.extend(["--pinentry-mode", "loopback", "--passphrase-fd", str(pw_rfd)])
        pass_fds = (pw_rfd,)
    try:
        proc = subprocess.run(
            cmd,
            input=ciphertext,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
        )
    finally:
        if pw_rfd is not None:
            os.close(pw_rfd)
    if proc.returncode != 0:
        raise RuntimeError(
            f"gpg decrypt failed ({proc.returncode}): "
            f"{proc.stderr.decode(errors='replace').strip()}"
        )
    if len(proc.stdout) != 32:
        raise RuntimeError(
            f"Unwrapped key has invalid length {len(proc.stdout)} (expected 32)"
        )
    return proc.stdout


def parse_stdin_kv() -> dict[str, str]:
    kv: dict[str, str] = {}
    if sys.stdin is None or sys.stdin.isatty():
        return kv
    for line in sys.stdin:
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def safe_vol_basename(volume: str) -> str:
    raw = volume.strip()
    if (
        not raw
        or raw in (".", "..")
        or "/" in raw
        or "\\" in raw
        or os.path.basename(raw) != raw
    ):
        raise ValueError(f"Invalid volume name: {volume!r}")
    return raw


def cmd_label(args: argparse.Namespace) -> int:
    recipients = normalize_recipients(args.gpg_recipient)
    if not recipients:
        print("ERROR: --gpg-recipient is required for LABEL", file=sys.stderr)
        return 2
    vol = safe_vol_basename(args.volume)
    raw_key = os.urandom(32)
    enc_b64 = gpg_encrypt_key(raw_key, recipients, args.gpg_home)

    if args.keydir:
        try:
            key_path = os.path.join(args.keydir, f"{vol}.key")
            cipher_path = os.path.join(args.keydir, f"{vol}.cipher")
            atomic_write_0600(cipher_path, enc_b64.encode("ascii") + b"\n")
            atomic_write_0600(key_path, raw_key.hex().encode("ascii") + b"\n")
        except OSError as exc:
            print(
                f"WARNING: could not cache key in {args.keydir}: {exc}",
                file=sys.stderr,
            )

    print(f"KEY={raw_key.hex()}")
    print(f"ENC_KEY={enc_b64}")
    print(f"MASTER_KEY_ID={','.join(recipients)}")
    return 0


def cmd_read(args: argparse.Namespace) -> int:
    vol = safe_vol_basename(args.volume)
    kv = parse_stdin_kv()
    block0_enc = kv.get("ENC_KEY", "")
    recipients = normalize_recipients(args.gpg_recipient)
    master_id = kv.get("MASTER_KEY_ID", ",".join(recipients))

    key_path = os.path.join(args.keydir, f"{vol}.key") if args.keydir else ""
    cipher_path = (
        os.path.join(args.keydir, f"{vol}.cipher") if args.keydir else ""
    )

    # Check local cache ONLY if it is consistent with Block 0 ENC_KEY.
    # A stale non-GPG cache file (missing or mismatched .cipher) MUST NOT
    # shadow Block 0's authoritative EncCipherKey!
    if key_path and os.path.isfile(key_path):
        cached_enc = ""
        if os.path.isfile(cipher_path):
            try:
                with open(cipher_path, "r", encoding="ascii") as fh:
                    cached_enc = fh.read().strip()
            except OSError:
                cached_enc = ""

        if not block0_enc or (cached_enc and cached_enc == block0_enc):
            try:
                with open(key_path, "r", encoding="ascii") as fh:
                    cached_hex = fh.read().strip()
                raw_key = bytes.fromhex(cached_hex)
                if len(raw_key) == 32:
                    print(f"KEY={raw_key.hex()}")
                    if block0_enc or cached_enc:
                        print(f"ENC_KEY={block0_enc or cached_enc}")
                    if master_id:
                        print(f"MASTER_KEY_ID={master_id}")
                    return 0
            except (OSError, ValueError):
                pass

    # Bare-metal Disaster Recovery path: unwrap directly from Block 0 ENC_KEY
    # via GPG / YubiKey (works even if keydir is missing or 0500 read-only!).
    if not block0_enc:
        print(
            f"ERROR: No cached key and no Block 0 ENC_KEY for volume {vol}",
            file=sys.stderr,
        )
        return 1

    raw_key = gpg_decrypt_key(
        block0_enc,
        args.gpg_home,
        passphrase=(
            args.passphrase
            if args.passphrase is not None
            else os.environ.get("BAREOS_KM_PASSPHRASE")
        ),
        try_scd_learn=not args.no_scd_learn,
    )

    # Best-effort cache update (silently ignored on 0500 / EROFS DR media)
    if args.keydir:
        try:
            atomic_write_0600(cipher_path, block0_enc.encode("ascii") + b"\n")
            atomic_write_0600(key_path, raw_key.hex().encode("ascii") + b"\n")
        except OSError:
            pass

    print(f"KEY={raw_key.hex()}")
    print(f"ENC_KEY={block0_enc}")
    if master_id:
        print(f"MASTER_KEY_ID={master_id}")
    return 0


def normalize_cli_argv(raw_argv: list[str]) -> list[str]:
    """Insert '--' before the action token so volume/pool names starting with
    '-' are parsed strictly as positional arguments rather than flags."""
    opts_with_arg = ("--keydir", "--gpg-recipient", "--gpg-home", "--passphrase")
    opts_with_eq = tuple(f"{o}=" for o in opts_with_arg)
    out = list(raw_argv)
    idx = 0
    while idx < len(out):
        tok = out[idx]
        if tok == "--":
            break
        if tok in opts_with_arg:
            idx += 2
            continue
        if tok.startswith(opts_with_eq) or tok in ("--no-scd-learn", "-h", "--help"):
            idx += 1
            continue
        if tok in ("LABEL", "READ"):
            out.insert(idx, "--")
            break
        idx += 1
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bareos LTO Hardware Encryption Key Manager"
    )
    parser.add_argument("--keydir", default="", help="Local key cache dir")
    parser.add_argument(
        "--gpg-recipient",
        action="append",
        default=[],
        help="Master GPG key ID / fingerprint (repeatable or comma-separated)",
    )
    parser.add_argument("--gpg-home", default=None, help="Optional GNUPGHOME")
    parser.add_argument(
        "--passphrase",
        default=None,
        help="Loopback passphrase (automated tests only)",
    )
    parser.add_argument(
        "--no-scd-learn",
        action="store_true",
        help="Skip gpg-connect-agent scd learn --force",
    )
    parser.add_argument("action", choices=["LABEL", "READ"])
    parser.add_argument("volume")
    parser.add_argument("pool", nargs="?", default="")

    eff_argv = normalize_cli_argv(
        list(sys.argv[1:] if argv is None else argv)
    )
    args = parser.parse_args(eff_argv)
    try:
        if args.action == "LABEL":
            return cmd_label(args)
        return cmd_read(args)
    except (ValueError, RuntimeError, OSError, binascii.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
