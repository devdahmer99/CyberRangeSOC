#!/usr/bin/env bash
# Backup automatizado do CorpSIEM XDR (SQLite, estado XDR, API keys e regras YAML).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BACKUP_ROOT="${1:-$REPO_ROOT/backups}"
STAMP="$(date +%Y%m%d-%H%M%S)"
DEST="$BACKUP_ROOT/corpsiem-backup-$STAMP"

mkdir -p "$DEST"

# SQLite (usa .backup online se sqlite3 existir; senao copia arquivos DB/WAL)
DB_FILE="$REPO_ROOT/src/CorpSOC.Web/corpsoc.db"
if [[ -f "$DB_FILE" ]]; then
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DB_FILE" ".backup '$DEST/corpsoc.db'"
  else
    cp -f "$DB_FILE" "$DEST/"
    [[ -f "$DB_FILE-wal" ]] && cp -f "$DB_FILE-wal" "$DEST/"
    [[ -f "$DB_FILE-shm" ]] && cp -f "$DB_FILE-shm" "$DEST/"
  fi
fi

# Estado XDR e hashes de API keys do motor Rust
[[ -f "$REPO_ROOT/engine/data/xdr-state.json" ]] && cp -f "$REPO_ROOT/engine/data/xdr-state.json" "$DEST/"
[[ -f "$REPO_ROOT/engine/data/api-keys.json" ]] && cp -f "$REPO_ROOT/engine/data/api-keys.json" "$DEST/"

# Regras YAML, catalogo CVE e IOCs
cp -r "$REPO_ROOT/engine/rules" "$DEST/rules"

ARCHIVE="$BACKUP_ROOT/corpsiem-backup-$STAMP.tar.gz"
tar -czf "$ARCHIVE" -C "$BACKUP_ROOT" "corpsiem-backup-$STAMP"
rm -rf "$DEST"

echo "[OK] Backup criado: $ARCHIVE"
