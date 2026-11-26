#!/usr/bin/env bash
# BAREOS® - Backup Archiving REcovery Open Sourced
# Copyright (C) 2026-2026 Bareos GmbH & Co. KG
# Real-SCSI mhvtl E2E verification for TapeRingBuf (Phase 2).
set -euo pipefail

BAREOS_ROOT="${BAREOS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
BUILD_DIR="${BUILD_DIR:-$BAREOS_ROOT/cmake-build}"
if [ -z "${TAPE_DEV:-}" ] || [ -z "${CHANGER_DEV:-}" ]; then
  read -r _auto_st _auto_sg < <(lsscsi -g | awk '/tape[[:space:]]+IBM[[:space:]]+ULT3580-TD8/ { print $(NF-1), $NF; exit }')
  _auto_chg="$(lsscsi -g | awk '/mediumx[[:space:]]+STK[[:space:]]+L700/ { print $NF; exit }')"
  TAPE_DEV="${TAPE_DEV:-/dev/n$(basename "${_auto_st:?No mhvtl IBM ULT3580-TD8 found}")}"
  CHANGER_DEV="${CHANGER_DEV:-${_auto_chg:?No mhvtl STK L700 changer found}}"
fi
DRIVE_IDX="${DRIVE_IDX:-0}"
WORK_DIR="${WORK_DIR:-$(mktemp -d /tmp/bareos-mhvtl-rb-e2e.XXXXXX)}"

PG_BIN="$(dirname "$(ls /usr/lib/postgresql/*/bin/pg_ctl | tail -n 1)")"
export PATH="$PG_BIN:$PATH"

# --- CRITICAL PHYSICAL HARDWARE SAFETY GUARD ---
verify_mhvtl_target() {
  case "$TAPE_DEV" in
    /dev/st0|/dev/nst0|/dev/sg0)
      echo "FATAL: Refusing to touch physical LTO-9 drive ($TAPE_DEV)!" >&2
      exit 99
      ;;
  esac
  local dev_base
  dev_base="$(basename "$TAPE_DEV")"
  local st_name="${dev_base#n}"
  local vendor model
  vendor="$(tr -d ' \n\r' < "/sys/class/scsi_tape/${st_name}/device/vendor")"
  model="$(tr -d ' \n\r' < "/sys/class/scsi_tape/${st_name}/device/model")"
  echo "Verified target tape: $TAPE_DEV (vendor=$vendor model=$model)"
  if [ "$vendor" = "HPE" ] || [[ "$model" == *"Ultrium9"* ]]; then
    echo "FATAL: Target $TAPE_DEV looks like physical HPE LTO-9! Aborting." >&2
    exit 99
  fi
  if [ "$vendor" != "STK" ] && [ "$vendor" != "IBM" ]; then
    echo "FATAL: Unexpected tape vendor '$vendor' on $TAPE_DEV." >&2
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
}
trap cleanup EXIT

verify_mhvtl_target

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"/{pgdata,pgsock,conf,work,run,spool,data1,data2,data3,data4a,data4b,restore1,restore2,restore3,restore4a,restore4b,scripts}

# 1. Start ephemeral PostgreSQL cluster on private Unix socket + port 55432
PGPORT=55432
PGHOST="$WORK_DIR/pgsock"
initdb -D "$WORK_DIR/pgdata" --encoding=SQL_ASCII --locale=C -U bareos --auth=trust >/dev/null
pg_ctl -D "$WORK_DIR/pgdata" -l "$WORK_DIR/pg.log" \
  -o "-k $PGHOST -p $PGPORT -h ''" start >/dev/null

createdb -h "$PGHOST" -p "$PGPORT" -U bareos -E SQL_ASCII -T template0 bareos
psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos \
  -f "$BAREOS_ROOT/core/src/cats/ddl/creates/postgresql.sql" >/dev/null
echo "Ephemeral PostgreSQL ready on $PGHOST:$PGPORT"

# 2. Create deterministic test datasets with SHA-256 manifests
gen_dataset() {
  local dir="$1" count="$2" mb_each="$3"
  for i in $(seq 1 "$count"); do
    dd if=/dev/urandom of="$dir/file_${i}.bin" bs=1M count="$mb_each" status=none
  done
  (cd "$dir" && sha256sum file_*.bin > "$dir/manifest.sha256")
}

gen_dataset "$WORK_DIR/data1" 4 3   # 12 MB -> crosses >= 6 x 2MB WEOF boundaries
gen_dataset "$WORK_DIR/data2" 2 3   #  6 MB -> AlwaysOpen append
gen_dataset "$WORK_DIR/data3" 5 3   # 15 MB -> forces Vol2 -> Vol3 switch
gen_dataset "$WORK_DIR/data4a" 2 2  #  4 MB -> concurrent job A
gen_dataset "$WORK_DIR/data4b" 2 2  #  4 MB -> concurrent job B

# 3. Prepare clean mhvtl changer wrapper script
cat > "$WORK_DIR/scripts/mtx-changer" <<EOF
#!/usr/bin/env bash
set -euo pipefail
ctl="\$1"; cmd="\$2"; slot="\${3:-0}"; device="\${4:-$TAPE_DEV}"; drive="\${5:-$DRIVE_IDX}"
case "\$cmd" in
  unload)
    mt -f "\$device" offline 2>/dev/null || true
    mtx -f "\$ctl" unload "\$slot" "\$drive"
    ;;
  load)
    mtx -f "\$ctl" load "\$slot" "\$drive"
    sleep 1
    ;;
  list)
    mtx -f "\$ctl" status | awk '/Storage Element [0-9]+:Full/ { sub(/:.*/, "", \$3); sub(/.*VolumeTag=/, "", \$4); print \$3 ":" \$4 }'
    ;;
  loaded)
    mtx -f "\$ctl" status | awk -v d="\$drive" '\$0 ~ "Data Transfer Element " d ":" { if (\$0 ~ /Empty/) print 0; else { match(\$0, /Storage Element ([0-9]+)/, m); print m[1]; } }'
    ;;
  slots)
    mtx -f "\$ctl" status | awk '/Storage Changer/ { print \$5 }'
    ;;
esac
EOF
chmod +x "$WORK_DIR/scripts/mtx-changer"

# Erase first 4 mhvtl slots so labels are fresh
mtx -f "$CHANGER_DEV" unload >/dev/null 2>&1 || true
for slot in 1 2 3 4; do
  mtx -f "$CHANGER_DEV" load "$slot" "$DRIVE_IDX" >/dev/null
  mt -f "$TAPE_DEV" rewind
  mt -f "$TAPE_DEV" weof 2
  mt -f "$TAPE_DEV" offline
  mtx -f "$CHANGER_DEV" unload "$slot" "$DRIVE_IDX" >/dev/null
done
echo "Prepared fresh mhvtl slots 1, 2, 3, 4 (G03001TA, G03002TA, G03003TA, G03004TA)"

# 4. Write Bareos SD, FD, DIR, bconsole configs
DIR_PORT=41101
FD_PORT=41102
SD_PORT=41103
PASS="mhvtl-rb-e2e-secret"

cat > "$WORK_DIR/conf/bareos-sd.conf" <<EOF
Storage {
  Name = e2e-sd
  SDPort = $SD_PORT
  WorkingDirectory = "$WORK_DIR/work"
  BackendDirectory = "$BUILD_DIR/core/src/stored/backends"
  Maximum Concurrent Jobs = 10
  Checkpoint Interval = 1
  TLS Enable = no
}
Director {
  Name = e2e-dir
  Password = "$PASS"
  TLS Enable = no
}
Autochanger {
  Name = mhvtl-changer
  Device = mhvtl-drive-0
  Changer Command = "$WORK_DIR/scripts/mtx-changer %c %o %S %a %d"
  Changer Device = "$CHANGER_DEV"
}
Device {
  Name = mhvtl-drive-0
  Drive Index = $DRIVE_IDX
  Media Type = T10000B
  Device Type = Tape
  Archive Device = "$TAPE_DEV"
  Autochanger = yes
  AutomaticMount = yes
  AlwaysOpen = yes
  RemovableMedia = yes
  RandomAccess = no
  LabelMedia = no
  Maximum Concurrent Jobs = 4
  Minimum Block Size = 65536
  Maximum Block Size = 262144
  Maximum File Size = 2m
  Spool Directory = "$WORK_DIR/spool"
  Maximum Spool Size = 64m
  Ring Buffer Size = 8m
  Ring Buffer Low Watermark = 20
}
Messages {
  Name = Standard
  director = e2e-dir = all
}
EOF

cat > "$WORK_DIR/conf/bareos-fd.conf" <<EOF
FileDaemon {
  Name = e2e-fd
  FDPort = $FD_PORT
  WorkingDirectory = "$WORK_DIR/work"
  Maximum Concurrent Jobs = 10
  TLS Enable = no
}
Director {
  Name = e2e-dir
  Password = "$PASS"
  TLS Enable = no
}
Messages {
  Name = Standard
  director = e2e-dir = all
}
EOF

cat > "$WORK_DIR/conf/bareos-dir.conf" <<EOF
Director {
  Name = e2e-dir
  DIRport = $DIR_PORT
  QueryFile = "$BAREOS_ROOT/core/src/cats/query.sql"
  WorkingDirectory = "$WORK_DIR/work"
  Maximum Concurrent Jobs = 10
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
  Device = mhvtl-changer
  Media Type = T10000B
  Autochanger = yes
  Maximum Concurrent Jobs = 4
  TLS Enable = no
}
Client {
  Name = e2e-fd
  Address = 127.0.0.1
  FDPort = $FD_PORT
  Catalog = MyCatalog
  Password = "$PASS"
  Maximum Concurrent Jobs = 10
  TLS Enable = no
}
Pool {
  Name = RingPool
  Pool Type = Backup
  Recycle = yes
  AutoPrune = yes
  Maximum Volume Bytes = 0
}
Pool {
  Name = EotPool
  Pool Type = Backup
  Recycle = yes
  AutoPrune = yes
  Maximum Volume Bytes = 10m
}
FileSet { Name = FS1; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data1" } }
FileSet { Name = FS2; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data2" } }
FileSet { Name = FS3; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data3" } }
FileSet { Name = FS4a; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data4a" } }
FileSet { Name = FS4b; Include { Options { signature = SHA1 }; File = "$WORK_DIR/data4b" } }

JobDefs {
  Name = BaseJob
  Type = Backup
  Level = Full
  Client = e2e-fd
  Storage = mhvtl-storage
  Pool = RingPool
  Messages = Standard
  Spool Data = no
  Spool Attributes = no
}
Job { Name = Job1; JobDefs = BaseJob; FileSet = FS1 }
Job { Name = Job2; JobDefs = BaseJob; FileSet = FS2 }
Job { Name = Job3; JobDefs = BaseJob; FileSet = FS3; Pool = EotPool }
Job { Name = Job4a; JobDefs = BaseJob; FileSet = FS4a }
Job { Name = Job4b; JobDefs = BaseJob; FileSet = FS4b }
Job { Name = Job4aEot; JobDefs = BaseJob; FileSet = FS4a; Pool = EotPool }
Job { Name = Job4bEot; JobDefs = BaseJob; FileSet = FS4b; Pool = EotPool }
Job { Name = Job5Spool; JobDefs = BaseJob; FileSet = FS1; Pool = EotPool; Spool Data = yes; Spool Attributes = yes }
Job {
  Name = RestoreFiles
  Type = Restore
  Client = e2e-fd
  FileSet = FS1
  Storage = mhvtl-storage
  Pool = RingPool
  Messages = Standard
  Where = "$WORK_DIR/restore1"
}
Messages {
  Name = Standard
  append = "$WORK_DIR/bareos.log" = all, !skipped
}
Messages {
  Name = Daemon
  append = "$WORK_DIR/bareos.log" = all, !skipped
}
EOF

cat > "$WORK_DIR/conf/bconsole.conf" <<EOF
Director {
  Name = e2e-dir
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

bcon() {
  "$BUILD_DIR/core/src/console/bconsole" -c "$WORK_DIR/conf/bconsole.conf" <<< "$1"
}

check_job_ok() {
  local jid="$1"
  local st
  st="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT jobstatus FROM job WHERE jobid=$jid;")"
  echo "Job $jid status=$st"
  if [ "$st" != "T" ]; then
    echo "FATAL: Job $jid did not terminate OK (status=$st)!" >&2
    tail -n 60 "$WORK_DIR/bareos.log" >&2 || true
    exit 1
  fi
}

verify_restore() {
  local src_dir="$1" dst_dir="$2"
  local restored_dir="$dst_dir/$src_dir"
  (cd "$restored_dir" && sha256sum -c "$src_dir/manifest.sha256")
}

# Label slots 1 (RingPool) and 2,3,4 (EotPool)
echo "=== Labeling mhvtl cartridges ==="
bcon "label storage=mhvtl-storage volume=G03001TA pool=RingPool slot=1 drive=$DRIVE_IDX
label storage=mhvtl-storage volume=G03002TA pool=EotPool slot=2 drive=$DRIVE_IDX
label storage=mhvtl-storage volume=G03003TA pool=EotPool slot=3 drive=$DRIVE_IDX
label storage=mhvtl-storage volume=G03004TA pool=EotPool slot=4 drive=$DRIVE_IDX"

# --- TEST 1: Ring-buffered backup crossing >=6 async WEOF filemarks + Restore ---
echo "=== TEST 1: Streaming + In-Band Async WEOF (12MB, MaxFileSize=2m, RingBuf=8m) ==="
bcon "run job=Job1 yes
wait"
check_job_ok 1

SD_STATUS="$(bcon "status storage=mhvtl-storage")"
echo "$SD_STATUS" | grep -A3 "Ring Buffer:"
echo "$SD_STATUS" | grep -q "Ring Buffer:"
VOL1_FILES="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT volfiles FROM media WHERE volumename='G03001TA';")"
echo "G03001TA VolFiles=$VOL1_FILES"
[ "$VOL1_FILES" -ge 6 ]

# --- TEST 2: AlwaysOpen Sequential Append (TryReuseMountedVolume) ---
echo "=== TEST 2: AlwaysOpen Sequential Append (Job2 on mounted G03001TA) ==="
bcon "run job=Job2 yes
wait"
check_job_ok 2
VOL1_JOBS="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT voljobs FROM media WHERE volumename='G03001TA';")"
echo "G03001TA VolJobs=$VOL1_JOBS"
[ "$VOL1_JOBS" -ge 2 ]

# --- TEST 3: Concurrent Writers Interleaving into TapeRingBuf ---
echo "=== TEST 3: Concurrent Writers (Job4a + Job4b simultaneously on G03001TA) ==="
bcon "run job=Job4a yes
run job=Job4b yes
wait"
check_job_ok 3
check_job_ok 4

# --- TEST 4: Multi-Volume EOT Switch (G03002TA -> G03003TA) ---
echo "=== TEST 4: Multi-Volume EOT Switch (15MB across 10MB MaxVolBytes EotPool) ==="
bcon "run job=Job3 yes
wait"
check_job_ok 5
EOT_VOLS="$(psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -tAc "SELECT volumename, volstatus, volbytes, volfiles FROM media WHERE volumename IN ('G03002TA','G03003TA') ORDER BY volumename;")"
echo "$EOT_VOLS"
echo "$EOT_VOLS" | grep -q "G03002TA|Full|"
echo "$EOT_VOLS" | grep -q "G03003TA|Append|"

# --- TEST 5: Full SHA-256 Restore Verification of ALL 5 Backup Jobs ---
echo "=== TEST 5: Restoring and SHA-256 Verifying Jobs 1, 2, 3 (Job4a), 4 (Job4b), 5 (Multi-Vol Job3) ==="
bcon "restore jobid=1 select all done where=$WORK_DIR/restore1 yes
wait"
check_job_ok 6
verify_restore "$WORK_DIR/data1" "$WORK_DIR/restore1"

bcon "restore jobid=2 select all done where=$WORK_DIR/restore2 yes
wait"
check_job_ok 7
verify_restore "$WORK_DIR/data2" "$WORK_DIR/restore2"

bcon "restore jobid=3 select all done where=$WORK_DIR/restore4a yes
wait"
check_job_ok 8
verify_restore "$WORK_DIR/data4a" "$WORK_DIR/restore4a"

bcon "restore jobid=4 select all done where=$WORK_DIR/restore4b yes
wait"
check_job_ok 9
verify_restore "$WORK_DIR/data4b" "$WORK_DIR/restore4b"

bcon "restore jobid=5 select all done where=$WORK_DIR/restore3 yes
wait"
check_job_ok 10
verify_restore "$WORK_DIR/data3" "$WORK_DIR/restore3"

# --- TEST 6: Spool Data = yes + TapeRingBuf DespoolData() + Restore ---
echo "=== TEST 6: Spool Data = yes + TapeRingBuf (Job5Spool) + SHA-256 Restore ==="
mkdir -p "$WORK_DIR/restore5"
bcon "run job=Job5Spool yes
wait"
check_job_ok 11
bcon "restore jobid=11 select all done where=$WORK_DIR/restore5 yes
wait"
check_job_ok 12
verify_restore "$WORK_DIR/data1" "$WORK_DIR/restore5"

# --- TEST 7: Concurrent Co-Writers Crossing EOT Together + SHA-256 Restore ---
echo "=== TEST 7: Concurrent Co-Writers Crossing EOT (Job4aEot + Job4bEot) ==="
psql -h "$PGHOST" -p "$PGPORT" -U bareos -d bareos -c \
  "UPDATE media SET volstatus='Recycle' WHERE volumename IN ('G03002TA','G03003TA','G03004TA');" >/dev/null
mkdir -p "$WORK_DIR/restore7a" "$WORK_DIR/restore7b"
bcon "run job=Job4aEot yes
run job=Job4bEot yes
wait"
check_job_ok 13
check_job_ok 14
bcon "restore jobid=13 select all done where=$WORK_DIR/restore7a yes
wait"
check_job_ok 15
verify_restore "$WORK_DIR/data4a" "$WORK_DIR/restore7a"
bcon "restore jobid=14 select all done where=$WORK_DIR/restore7b yes
wait"
check_job_ok 16
verify_restore "$WORK_DIR/data4b" "$WORK_DIR/restore7b"

echo "=== ALL MHVTL RING-BUFFER E2E TESTS PASSED 100% ==="
