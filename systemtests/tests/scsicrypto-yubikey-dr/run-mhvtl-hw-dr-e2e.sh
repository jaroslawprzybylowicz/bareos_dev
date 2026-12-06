#!/usr/bin/env bash
# BAREOS® - Backup Archiving REcovery Open Sourced
# Copyright (C) 2026-2026 Bareos GmbH & Co. KG
# Real-SCSI mhvtl E2E verification for LTO Hardware Encryption +
# Self-Contained Tape Block 0 + GPG/YubiKey Bare-Metal Disaster Recovery:
#   E2E 1: Label + HW-encrypted ring-buffered backup + AlwaysOpen append
#   E2E 2: Out-of-band KIC drift injection + AlwaysOpen self-healing recovery
#   E2E 3: Physical SCSI SPIN(0x0021) NBES (Block 0 cleartext, File 1+ encrypted)
#   E2E 4: bcopy (encrypted LTO-8 tape -> cleartext file volume) + SHA-256
#   E2E 5: Standalone bscan catalog recovery into fresh empty PostgreSQL DB
#   E2E 6: Bare-metal DR bextract (no DB, no cache, 0500 RO keydir) + key clear
#   E2E 7: Stock-Bareos compatibility (VerNum==20 + raw dd/GPG key unwrap)
set -euo pipefail

BAREOS_ROOT="${BAREOS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
BUILD_DIR="${BUILD_DIR:-$BAREOS_ROOT/cmake-build}"
if [ -z "${TAPE_DEV:-}" ] || [ -z "${SG_DEV:-}" ] || [ -z "${CHANGER_DEV:-}" ]; then
  # Auto-discover mhvtl STK L700 changer and its first IBM ULT3580-TD8 drive
  read -r _auto_st _auto_sg < <(lsscsi -g | awk '/tape[[:space:]]+IBM[[:space:]]+ULT3580-TD8/ { print $(NF-1), $NF; exit }')
  _auto_chg="$(lsscsi -g | awk '/mediumx[[:space:]]+STK[[:space:]]+L700/ { print $NF; exit }')"
  TAPE_DEV="${TAPE_DEV:-/dev/n$(basename "${_auto_st:?No mhvtl IBM ULT3580-TD8 found}")}"
  SG_DEV="${SG_DEV:-${_auto_sg:?No mhvtl IBM ULT3580-TD8 sg device found}}"
  CHANGER_DEV="${CHANGER_DEV:-${_auto_chg:?No mhvtl STK L700 changer found}}"
fi
DRIVE_IDX="${DRIVE_IDX:-0}"
WORK_DIR="${WORK_DIR:-$(mktemp -d /tmp/bareos-mhvtl-hwdr-e2e.XXXXXX)}"

PG_BIN="$(dirname "$(ls /usr/lib/postgresql/*/bin/pg_ctl | tail -n 1)")"
export PATH="$PG_BIN:$PATH"

# --- CRITICAL PHYSICAL HARDWARE SAFETY GUARD ---
verify_mhvtl_target() {
  for dev in "$TAPE_DEV" "$SG_DEV" "$CHANGER_DEV"; do
    case "$dev" in
      /dev/st0|/dev/nst0|/dev/sg0)
        echo "FATAL: Refusing to touch physical LTO-9 drive ($dev)!" >&2
        exit 99
        ;;
    esac
  done
  local dev_base st_name vendor model
  dev_base="$(basename "$TAPE_DEV")"
  st_name="${dev_base#n}"
  vendor="$(tr -d ' \n\r' < "/sys/class/scsi_tape/${st_name}/device/vendor")"
  model="$(tr -d ' \n\r' < "/sys/class/scsi_tape/${st_name}/device/model")"
  echo "Verified target LTO tape: $TAPE_DEV ($SG_DEV) vendor=$vendor model=$model"
  if [ "$vendor" = "HPE" ] || [[ "$model" == *"Ultrium9"* ]]; then
    echo "FATAL: Target $TAPE_DEV looks like physical HPE LTO-9! Aborting." >&2
    exit 99
  fi
}

cleanup() {
  set +e
  for pidfile in "$WORK_DIR"/run/*.pid; do
    if [ -f "$pidfile" ]; then
      kill "$(cat "$pidfile")" 2>/dev/null || true
    fi
  done
  sleep 1
  if [ -d "$WORK_DIR/pgdata" ]; then
    pg_ctl -D "$WORK_DIR/pgdata" -m immediate stop >/dev/null 2>&1 || true
  fi
  mtx -f "$CHANGER_DEV" unload >/dev/null 2>&1 || true
  chmod -R u+rwx "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

spin_des_em() {
  sg_raw -r 32 "$SG_DEV" a2 20 00 20 00 00 00 00 00 20 00 00 2>&1 \
    | awk '/^ 00 /{print $7; exit}'
}

spin_des_kic() {
  sg_raw -r 32 "$SG_DEV" a2 20 00 20 00 00 00 00 00 20 00 00 2>&1 \
    | awk '/^ 00 /{print $10 $11 $12 $13; exit}'
}

spin_nbes_enc() {
  local byte12
  byte12="$(sg_raw -r 32 "$SG_DEV" a2 20 00 21 00 00 00 00 00 20 00 00 2>&1 \
    | awk '/^ 00 /{print $14; exit}')"
  echo "$(( 0x${byte12} & 0x0f ))"
}

verify_mhvtl_target

mkdir -p "$WORK_DIR"/{pgdata,pgsock,conf,work,run,gnupg,gnupg_yk1,gnupg_yk2,gnupg_yk3,keys,ro_keys,data1,data2,data3,file_store,bcopy_restore,dr_restore,scripts}
chmod 700 "$WORK_DIR/gnupg" "$WORK_DIR/gnupg_yk1" "$WORK_DIR/gnupg_yk2" "$WORK_DIR/gnupg_yk3" "$WORK_DIR/keys"

# 1. Generate 3 independent ephemeral RSA-4096 GPG keypairs (simulates 3 RSA-4096 YubiKeys)
FPRS=()
for idx in 1 2 3; do
  gh="$WORK_DIR/gnupg_yk${idx}"
  gpg --homedir "$gh" --batch --gen-key >/dev/null 2>&1 <<EOF
Key-Type: RSA
Key-Length: 4096
Subkey-Type: RSA
Subkey-Length: 4096
Name-Real: Bareos MHVTL YubiKey $idx
Name-Email: mhvtl-yk${idx}@bareos.local
Expire-Date: 0
%no-protection
%commit
EOF
  fpr="$(gpg --homedir "$gh" --list-keys --with-colons "mhvtl-yk${idx}@bareos.local" | awk -F: '/^fpr:/ { print $10; exit }')"
  gpg --homedir "$gh" --export "$fpr" | gpg --homedir "$WORK_DIR/gnupg" --batch --import >/dev/null 2>&1
  FPRS+=("$fpr")
done
FPR_LIST="${FPRS[0]},${FPRS[1]},${FPRS[2]}"
echo "Ephemeral 3x RSA-4096 GPG Fingerprints: $FPR_LIST"

# 2. Start ephemeral PostgreSQL cluster
PGPORT=55433
PGHOST="$WORK_DIR/pgsock"
initdb -D "$WORK_DIR/pgdata" --encoding=SQL_ASCII --locale=C -U bareos --auth=trust >/dev/null
pg_ctl -D "$WORK_DIR/pgdata" -l "$WORK_DIR/pg.log" -o "-k $PGHOST -p $PGPORT -h ''" start >/dev/null
createdb -h "$PGHOST" -p "$PGPORT" -U bareos -E SQL_ASCII -T template0 bareos
psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos \
  -f "$BAREOS_ROOT/core/src/cats/ddl/creates/postgresql.sql" >/dev/null

# 3. Generate 3 datasets with SHA-256 manifests
for i in 1 2 3 4; do
  dd if=/dev/urandom of="$WORK_DIR/data1/secret_${i}.bin" bs=1M count=2 status=none
done
(cd "$WORK_DIR/data1" && sha256sum secret_*.bin > "$WORK_DIR/data1/manifest.sha256")

for i in 1 2; do
  dd if=/dev/urandom of="$WORK_DIR/data2/append_${i}.bin" bs=1M count=2 status=none
done
(cd "$WORK_DIR/data2" && sha256sum append_*.bin > "$WORK_DIR/data2/manifest.sha256")

dd if=/dev/urandom of="$WORK_DIR/data3/post_drift.bin" bs=1M count=2 status=none
(cd "$WORK_DIR/data3" && sha256sum post_drift.bin > "$WORK_DIR/data3/manifest.sha256")

# 4. Discover Slot 1 volume tag on L700 changer (/dev/sg13) & erase BOT
mtx -f "$CHANGER_DEV" unload >/dev/null 2>&1 || true
VOL1="$(mtx -f "$CHANGER_DEV" status | awk '/Storage Element 1:Full/ { sub(/.*VolumeTag=/, "", $4); print $4; exit }')"
VOL1="${VOL1:-E01001L8}"
echo "Using mhvtl LTO-8 cartridge slot 1: $VOL1"
mtx -f "$CHANGER_DEV" load 1 "$DRIVE_IDX" >/dev/null
mt -f "$TAPE_DEV" rewind
mt -f "$TAPE_DEV" weof 2
mt -f "$TAPE_DEV" offline
mtx -f "$CHANGER_DEV" unload 1 "$DRIVE_IDX" >/dev/null

cat > "$WORK_DIR/scripts/mtx-changer" <<EOF
#!/usr/bin/env bash
set -euo pipefail
ctl="\$1"; cmd="\$2"; slot="\${3:-0}"; device="\${4:-$TAPE_DEV}"; drive="\${5:-$DRIVE_IDX}"
case "\$cmd" in
  unload) mt -f "\$device" offline 2>/dev/null || true; mtx -f "\$ctl" unload "\$slot" "\$drive" ;;
  load)   mtx -f "\$ctl" load "\$slot" "\$drive"; sleep 1 ;;
  list)   mtx -f "\$ctl" status | awk '/Storage Element [0-9]+:Full/ { sub(/:.*/, "", \$3); sub(/.*VolumeTag=/, "", \$4); print \$3 ":" \$4 }' ;;
  loaded) mtx -f "\$ctl" status | awk -v d="\$drive" '\$0 ~ "Data Transfer Element " d ":" { if (\$0 ~ /Empty/) print 0; else { match(\$0, /Storage Element ([0-9]+)/, m); print m[1]; } }' ;;
  slots)  mtx -f "\$ctl" status | awk '/Storage Changer/ { print \$5 }' ;;
esac
EOF
chmod +x "$WORK_DIR/scripts/mtx-changer"

# 5. Bareos configs with Hardware Encryption + Block 0 Key Manager + Ring Buffer
DIR_PORT=41201
FD_PORT=41202
SD_PORT=41203
PASS="mhvtl-hwdr-secret"
KM_CMD="$BAREOS_ROOT/core/scripts/bareos-key-manager.py --keydir $WORK_DIR/keys --gpg-recipient $FPR_LIST --gpg-home $WORK_DIR/gnupg --no-scd-learn"

cat > "$WORK_DIR/conf/bareos-sd.conf" <<EOF
Storage {
  Name = hwdr-sd
  SDPort = $SD_PORT
  WorkingDirectory = "$WORK_DIR/work"
  BackendDirectory = "$BUILD_DIR/core/src/stored/backends"
  TLS Enable = no
}
Director {
  Name = hwdr-dir
  Password = "$PASS"
  TLS Enable = no
}
Autochanger {
  Name = mhvtl-l700
  Device = mhvtl-lto8-0
  Changer Command = "$WORK_DIR/scripts/mtx-changer %c %o %S %a %d"
  Changer Device = "$CHANGER_DEV"
}
Device {
  Name = mhvtl-lto8-0
  Drive Index = $DRIVE_IDX
  Media Type = LTO-8
  Device Type = Tape
  Archive Device = "$TAPE_DEV"
  Control Device = "$SG_DEV"
  Autochanger = yes
  AutomaticMount = yes
  AlwaysOpen = yes
  RemovableMedia = yes
  RandomAccess = no
  LabelMedia = no
  Maximum Block Size = 262144
  Maximum File Size = 2m
  Ring Buffer Size = 8m
  Volume Encryption = Hardware
  Encryption Key Manager Command = "$KM_CMD"
}
Device {
  Name = FileStorage
  Media Type = File
  Device Type = File
  Archive Device = "$WORK_DIR/file_store"
  LabelMedia = yes
  RandomAccess = yes
  AutomaticMount = yes
  RemovableMedia = no
  AlwaysOpen = no
}
Messages { Name = Standard; director = hwdr-dir = all }
EOF

cat > "$WORK_DIR/conf/bareos-fd.conf" <<EOF
Client {
  Name = hwdr-fd
  FDPort = $FD_PORT
  WorkingDirectory = "$WORK_DIR/work"
  TLS Enable = no
}
Director { Name = hwdr-dir; Password = "$PASS"; TLS Enable = no }
Messages { Name = Standard; director = hwdr-dir = all }
EOF

cat > "$WORK_DIR/conf/bareos-dir.conf" <<EOF
Director {
  Name = hwdr-dir
  DIRport = $DIR_PORT
  QueryFile = "$BAREOS_ROOT/core/src/cats/query.sql"
  WorkingDirectory = "$WORK_DIR/work"
  Password = "$PASS"
  Messages = Daemon
  TLS Enable = no
}
Catalog {
  Name = MyCatalog
  dbname = "bareos"
  dbuser = "bareos"
  dbpassword = ""
  dbaddress = "$PGHOST"
  dbport = $PGPORT
}
Storage {
  Name = mhvtl-storage
  Address = 127.0.0.1
  SDPort = $SD_PORT
  Password = "$PASS"
  Device = mhvtl-l700
  Media Type = LTO-8
  Autochanger = yes
  TLS Enable = no
}
Storage {
  Name = file-storage
  Address = 127.0.0.1
  SDPort = $SD_PORT
  Password = "$PASS"
  Device = FileStorage
  Media Type = File
  TLS Enable = no
}
Client {
  Name = hwdr-fd
  Address = 127.0.0.1
  FDPort = $FD_PORT
  Catalog = MyCatalog
  Password = "$PASS"
  TLS Enable = no
}
Pool {
  Name = OffsiteHwPool
  Pool Type = Backup
  Recycle = yes
  AutoPrune = yes
}
Pool {
  Name = ClearPool
  Pool Type = Backup
  Recycle = yes
  AutoPrune = yes
}
FileSet { Name = FS1; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data1" } }
FileSet { Name = FS2; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data2" } }
FileSet { Name = FS3; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data3" } }
Job {
  Name = HwBackup1
  Type = Backup
  Level = Full
  Client = hwdr-fd
  FileSet = FS1
  Storage = mhvtl-storage
  Pool = OffsiteHwPool
  Messages = Standard
}
Job {
  Name = HwBackup2
  Type = Backup
  Level = Full
  Client = hwdr-fd
  FileSet = FS2
  Storage = mhvtl-storage
  Pool = OffsiteHwPool
  Messages = Standard
}
Job {
  Name = HwBackup3
  Type = Backup
  Level = Full
  Client = hwdr-fd
  FileSet = FS3
  Storage = mhvtl-storage
  Pool = OffsiteHwPool
  Messages = Standard
}
Messages { Name = Standard; append = "$WORK_DIR/bareos.log" = all, !skipped }
Messages { Name = Daemon; append = "$WORK_DIR/bareos.log" = all, !skipped }
EOF

cat > "$WORK_DIR/conf/bconsole.conf" <<EOF
Director {
  Name = hwdr-dir
  DIRport = $DIR_PORT
  address = 127.0.0.1
  Password = "$PASS"
  TLS Enable = no
}
EOF

export LD_LIBRARY_PATH="$BUILD_DIR/core/src/lib:$BUILD_DIR/core/src/stored:$BUILD_DIR/core/src/cats:$BUILD_DIR/core/src/findlib:$BUILD_DIR/core/src/lmdb:${LD_LIBRARY_PATH:-}"

"$BUILD_DIR/core/src/stored/bareos-sd" -f -c "$WORK_DIR/conf/bareos-sd.conf" >"$WORK_DIR/sd.log" 2>&1 &
echo $! > "$WORK_DIR/run/sd.pid"
"$BUILD_DIR/core/src/filed/bareos-fd"  -f -c "$WORK_DIR/conf/bareos-fd.conf" >"$WORK_DIR/fd.log" 2>&1 &
echo $! > "$WORK_DIR/run/fd.pid"
"$BUILD_DIR/core/src/dird/bareos-dir"  -f -c "$WORK_DIR/conf/bareos-dir.conf" >"$WORK_DIR/dir.log" 2>&1 &
echo $! > "$WORK_DIR/run/dir.pid"
sleep 2

bcon() { "$BUILD_DIR/core/src/console/bconsole" -c "$WORK_DIR/conf/bconsole.conf" <<< "$1"; }

echo "=== E2E 1: Label, HW-Encrypted Backup & AlwaysOpen Sequential Append ($VOL1) ==="
bcon "label storage=file-storage volume=ClearCopyVol pool=ClearPool
label storage=mhvtl-storage volume=$VOL1 pool=OffsiteHwPool slot=1 drive=$DRIVE_IDX
run job=HwBackup1 yes
wait
run job=HwBackup2 yes
wait"

JOB1_ST="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT jobstatus FROM job WHERE jobid=1;")"
JOB2_ST="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT jobstatus FROM job WHERE jobid=2;")"
echo "HwBackup1=$JOB1_ST HwBackup2=$JOB2_ST"
if [ "$JOB1_ST" != "T" ] || [ "$JOB2_ST" != "T" ]; then
  tail -n 60 "$WORK_DIR/bareos.log" "$WORK_DIR/sd.log" >&2 || true
  exit 1
fi

echo "=== E2E 2: Out-of-Band KIC Drift Injection & AlwaysOpen Self-Healing Recovery ==="
EM_BEFORE="$(spin_des_em)"
KIC_BEFORE="$(spin_des_kic)"
echo "Before drift: SPIN(0x0020) EM=0x$EM_BEFORE KIC=0x$KIC_BEFORE"
[ "$EM_BEFORE" = "02" ]

# Inject out-of-band T10 SSC-4 SPOUT Clear Data Encryption (page 0x0010, EM=0, DM=0)
printf '\x00\x10\x00\x10\x40\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' \
  | sg_raw -s 20 "$SG_DEV" b5 20 00 10 00 00 00 00 00 14 00 00 >/dev/null 2>&1

EM_DRIFT="$(spin_des_em)"
KIC_DRIFT="$(spin_des_kic)"
echo "After out-of-band SPOUT clear: SPIN(0x0020) EM=0x$EM_DRIFT KIC=0x$KIC_DRIFT"
[ "$EM_DRIFT" = "00" ]
[ "$KIC_DRIFT" != "$KIC_BEFORE" ]

# Run HwBackup3: VerifyHwEncryptionForReuse() detects KIC drift / EM=00,
# refuses blind AlwaysOpen reuse, re-reads Block 0, re-activates AES-256-GCM key, and writes encrypted!
bcon "run job=HwBackup3 yes
wait"
JOB3_ST="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT jobstatus FROM job WHERE jobid=3;")"
EM_AFTER="$(spin_des_em)"
KIC_AFTER="$(spin_des_kic)"
echo "After HwBackup3 ($JOB3_ST): SPIN(0x0020) EM=0x$EM_AFTER KIC=0x$KIC_AFTER"
if [ "$JOB3_ST" != "T" ] || [ "$EM_AFTER" != "02" ] || [ "$KIC_AFTER" = "$KIC_DRIFT" ]; then
  tail -n 60 "$WORK_DIR/bareos.log" "$WORK_DIR/sd.log" >&2 || true
  exit 1
fi

# Stop all daemons before physical NBES, bcopy, bscan, and bare-metal DR bextract
for pidfile in "$WORK_DIR"/run/*.pid; do
  kill "$(cat "$pidfile")" 2>/dev/null || true
  rm -f "$pidfile"
done
sleep 1

# Clear local key cache & lock RO keydir to 0500 for all DR tools (bcopy, bscan, bextract)
rm -rf "$WORK_DIR/keys" "$WORK_DIR/work"/*.cryptoc
chmod 0500 "$WORK_DIR/ro_keys"

echo "=== E2E 3: Physical SCSI SPIN(0x0021) NBES Verification (Block 0 vs File 1+) ==="
mt -f "$TAPE_DEV" rewind
ENC_B0="$(spin_nbes_enc)"
echo "Block 0 enc_status=$ENC_B0 (expect 3 = NOT_ENCRYPTED)"
[ "$ENC_B0" -eq 3 ]

mt -f "$TAPE_DEV" fsf 1
ENC_F1="$(spin_nbes_enc)"
echo "File 1 Block 0 enc_status=$ENC_F1 (expect 5 or 6 = ENCRYPTED)"
[ "$ENC_F1" -eq 5 ] || [ "$ENC_F1" -eq 6 ]

# Prepare DR SD config using ONLY YubiKey #3's isolated GNUPGHOME (proves any 1 of 3 RSA-4096 keys recovers!)
DR_KM_CMD="$BAREOS_ROOT/core/scripts/bareos-key-manager.py --keydir $WORK_DIR/ro_keys --gpg-home $WORK_DIR/gnupg_yk3 --no-scd-learn"
cat > "$WORK_DIR/conf/bareos-sd-dr.conf" <<EOF
Storage {
  Name = dr-sd
  SDPort = $SD_PORT
  WorkingDirectory = "$WORK_DIR/work"
  BackendDirectory = "$BUILD_DIR/core/src/stored/backends"
  TLS Enable = no
}
Device {
  Name = mhvtl-lto8-0
  Media Type = LTO-8
  Device Type = Tape
  Archive Device = "$TAPE_DEV"
  Control Device = "$SG_DEV"
  AlwaysOpen = yes
  RemovableMedia = yes
  RandomAccess = no
  Maximum Block Size = 262144
  Volume Encryption = Hardware
  Encryption Key Manager Command = "$DR_KM_CMD"
}
Device {
  Name = FileStorage
  Media Type = File
  Device Type = File
  Archive Device = "$WORK_DIR/file_store"
  LabelMedia = yes
  RandomAccess = yes
  AutomaticMount = yes
  RemovableMedia = no
  AlwaysOpen = no
}
EOF

echo "=== E2E 4: bcopy (Encrypted LTO-8 Tape -> Cleartext File Volume) + SHA-256 ==="
"$BUILD_DIR/core/src/stored/bcopy" -c "$WORK_DIR/conf/bareos-sd-dr.conf" \
  -i "$VOL1" -o ClearCopyVol mhvtl-lto8-0 FileStorage

"$BUILD_DIR/core/src/stored/bextract" -c "$WORK_DIR/conf/bareos-sd-dr.conf" \
  -V ClearCopyVol FileStorage "$WORK_DIR/bcopy_restore"

(cd "$WORK_DIR/bcopy_restore/$WORK_DIR/data1" && sha256sum -c "$WORK_DIR/data1/manifest.sha256")
(cd "$WORK_DIR/bcopy_restore/$WORK_DIR/data2" && sha256sum -c "$WORK_DIR/data2/manifest.sha256")
(cd "$WORK_DIR/bcopy_restore/$WORK_DIR/data3" && sha256sum -c "$WORK_DIR/data3/manifest.sha256")

echo "=== E2E 5: Standalone bscan Catalog Recovery into Fresh Empty PostgreSQL DB ==="
dropdb -h "$PGHOST" -p "$PGPORT" -U bareos bareos
createdb -h "$PGHOST" -p "$PGPORT" -U bareos -E SQL_ASCII -T template0 bareos
psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos \
  -f "$BAREOS_ROOT/core/src/cats/ddl/creates/postgresql.sql" >/dev/null

# bareos-dir.conf catalog is read by bscan via -c <conf-dir> or bareos-sd-dr.conf + DB args
"$BUILD_DIR/core/src/stored/bscan" -c "$WORK_DIR/conf/bareos-sd-dr.conf" \
  -V "$VOL1" -n bareos -u bareos -o "$PGHOST" -t "$PGPORT" \
  -s -m mhvtl-lto8-0

SCANNED_VOLS="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT count(*) FROM media WHERE volumename='$VOL1';")"
SCANNED_JOBS="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT count(*) FROM job;")"
echo "bscan recovered: volumes=$SCANNED_VOLS jobs=$SCANNED_JOBS (expect 1 volume, 3 jobs)"
[ "$SCANNED_VOLS" -eq 1 ]
[ "$SCANNED_JOBS" -eq 3 ]

echo "=== E2E 6: Bare-Metal DR bextract (Deleted DB, Deleted Cache, 0500 RO Keydir) ==="
pg_ctl -D "$WORK_DIR/pgdata" -m immediate stop >/dev/null
rm -rf "$WORK_DIR/pgdata"

"$BUILD_DIR/core/src/stored/bextract" -c "$WORK_DIR/conf/bareos-sd-dr.conf" \
  -V "$VOL1" mhvtl-lto8-0 "$WORK_DIR/dr_restore"

(cd "$WORK_DIR/dr_restore/$WORK_DIR/data1" && sha256sum -c "$WORK_DIR/data1/manifest.sha256")
(cd "$WORK_DIR/dr_restore/$WORK_DIR/data2" && sha256sum -c "$WORK_DIR/data2/manifest.sha256")
(cd "$WORK_DIR/dr_restore/$WORK_DIR/data3" && sha256sum -c "$WORK_DIR/data3/manifest.sha256")

DES_BYTE5="$(spin_des_em)"
echo "Post-bextract SPIN(0x0020) encryption_mode=0x$DES_BYTE5 (expect 00 = DISABLE)"
[ "$DES_BYTE5" = "00" ]

echo "=== E2E 7: Stock-Bareos Compatibility (VerNum==20 + Raw dd/GPG Key Unwrap) ==="
mt -f "$TAPE_DEV" rewind
dd if="$TAPE_DEV" of="$WORK_DIR/block0.raw" bs=64512 count=1 status=none
python3 - "$WORK_DIR/block0.raw" "$WORK_DIR/gnupg_yk2" <<'PY'
import base64, struct, subprocess, sys
raw = open(sys.argv[1], "rb").read()
gh = sys.argv[2]
idx = raw.find(b"Bareos 2.0 immortal\n\x00")
assert idx >= 0, "BareosId not found in raw Block 0"
ver = struct.unpack(">I", raw[idx + 21 : idx + 25])[0]
assert ver == 20, f"Expected stock-compatible VerNum=20, got {ver}"
m = raw.find(b"BAREOS_HWDR_V1\x00")
assert m >= 0, "BAREOS_HWDR_V1 trailer not found in raw Block 0"
p = m + len(b"BAREOS_HWDR_V1\x00")
mode = raw[p]
assert mode == 1, f"Expected VolEncryptedMode=1, got {mode}"
enc_end = raw.index(b"\x00", p + 1)
enc_b64 = raw[p + 1 : enc_end].decode("ascii")
key = subprocess.check_output(
    ["gpg", "--batch", "--yes", "--homedir", gh, "--decrypt"],
    input=base64.b64decode(enc_b64),
    stderr=subprocess.DEVNULL,
)
assert len(key) == 32, f"Expected 32B unwrapped key, got {len(key)}"
print(f"Verified raw Block 0: VerNum={ver}, enc_b64_len={len(enc_b64)}, unwrapped_key=32B (via YubiKey #2)")
PY

echo "=== ALL 7 MHVTL LTO-8 HARDWARE ENCRYPTION + BARE-METAL DR E2E TESTS PASSED 100% ==="
