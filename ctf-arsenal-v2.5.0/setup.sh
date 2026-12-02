#!/usr/bin/env bash
# CTF Arsenal installer for Kali / Debian-based Linux.
# Installs system tools, creates the local venv, installs Python dependencies,
# and performs post-install health checks. Challenge files are never executed.
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
VENV_DIR="$ROOT_DIR/.venv"
SKIP_SYSTEM=0
SKIP_SYMBOLIC=0
SKIP_PYTHON_EXTRAS=0
SKIP_ZSTEG=0

usage() {
  cat <<'HELP'
Uso: ./setup.sh [opzioni]

Installa le dipendenze di CTF Arsenal su Kali Linux, crea .venv e configura
l'applicazione. Per impostazione predefinita tenta anche tutti i componenti
opzionali (angr, Z3, oletools, Volatility 3 e zsteg).

Opzioni:
  --skip-system-tools     Non installare pacchetti APT
  --skip-symbolic         Salta angr e Z3
  --skip-python-extras    Salta oletools, Volatility 3, hashid e PyCryptodome
  --skip-zsteg            Salta l'installazione Ruby di zsteg
  -h, --help              Mostra questo messaggio

Variabili:
  PYTHON_BIN              Interprete Python (default: python3)

Dopo l'installazione:
  ./start.sh              Avvia la dashboard Web su http://127.0.0.1:8000
  ./start.sh tui          Avvia il menu interattivo
  source ./activate.sh    Attiva .venv nella shell corrente
HELP
}

while (($#)); do
  case "$1" in
    --skip-system-tools) SKIP_SYSTEM=1 ;;
    --skip-symbolic) SKIP_SYMBOLIC=1 ;;
    --skip-python-extras) SKIP_PYTHON_EXTRAS=1 ;;
    --skip-zsteg) SKIP_ZSTEG=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opzione sconosciuta: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

info() { printf '\n\033[1;34m[CTF Arsenal]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ OK ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ERR ]\033[0m %s\n' "$*" >&2; exit 1; }

cd "$ROOT_DIR"

command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "Interprete $PYTHON_BIN non trovato. Installa python3."
"$PYTHON_BIN" - <<'PY' || exit 1
import sys
if sys.version_info < (3, 10):
    raise SystemExit("CTF Arsenal richiede Python >= 3.10; versione trovata: " + sys.version.split()[0])
print("Python compatibile:", sys.version.split()[0])
PY

if (( SKIP_SYSTEM == 0 )); then
  command -v apt-get >/dev/null 2>&1 || die "apt-get non trovato. Usa Kali Linux o Debian/Ubuntu compatibile."
  if [[ $EUID -eq 0 ]]; then
    SUDO=()
  else
    command -v sudo >/dev/null 2>&1 || die "Servono privilegi root o sudo per installare i pacchetti APT."
    SUDO=(sudo)
  fi

  info "Aggiornamento indice pacchetti APT"
  "${SUDO[@]}" apt-get update

  # Pacchetti per il nucleo dell'applicazione e gli strumenti usati dal Playbook.
  APT_PACKAGES=(
    python3 python3-venv python3-pip python3-dev build-essential git curl ca-certificates
    file binutils xxd binwalk libimage-exiftool-perl foremost p7zip-full unzip zip
    sleuthkit ewf-tools
    ffmpeg mediainfo tesseract-ocr imagemagick pngcheck steghide
    tshark wireshark-common tcpdump
    poppler-utils qpdf mupdf-tools
    sqlite3 ruby ruby-dev
    john hashcat hashid checksec gdb radare2 yara z3
    libssl-dev libffi-dev
  )
  AVAILABLE_PACKAGES=()
  MISSING_PACKAGES=()
  info "Controllo disponibilità pacchetti Kali"
  for package in "${APT_PACKAGES[@]}"; do
    if apt-cache show "$package" >/dev/null 2>&1; then
      AVAILABLE_PACKAGES+=("$package")
    else
      MISSING_PACKAGES+=("$package")
    fi
  done
  if ((${#AVAILABLE_PACKAGES[@]})); then
    info "Installazione di ${#AVAILABLE_PACKAGES[@]} pacchetti di sistema"
    "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${AVAILABLE_PACKAGES[@]}"
    ok "Pacchetti APT installati"
  fi
  if ((${#MISSING_PACKAGES[@]})); then
    warn "Pacchetti non presenti nei repository configurati: ${MISSING_PACKAGES[*]}"
    warn "Puoi installarli manualmente o abilitarne i repository; il setup continua."
  fi
else
  warn "Installazione APT saltata su richiesta. Gli strumenti di sistema mancanti non saranno disponibili."
fi

info "Creazione/aggiornamento dell'ambiente virtuale: $VENV_DIR"
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  "$PYTHON_BIN" -m venv "$VENV_DIR" || die "Creazione venv non riuscita. Verifica python3-venv."
fi
source "$VENV_DIR/bin/activate"
VENV_PYTHON="$VENV_DIR/bin/python"
"$VENV_PYTHON" -m pip install --upgrade pip setuptools wheel
"$VENV_PYTHON" -m pip install -e .
ok "Dipendenze Python principali e pacchetto installati"

install_optional_python() {
  local package="$1"
  info "Installazione componente Python opzionale: $package"
  if "$VENV_PYTHON" -m pip install "$package"; then
    ok "$package installato"
  else
    warn "Installazione di $package non riuscita. CTF Arsenal resta utilizzabile; consulta il messaggio pip sopra."
  fi
}

if (( SKIP_SYMBOLIC == 0 )); then
  install_optional_python 'z3-solver>=4.12.2'
  install_optional_python 'angr>=9.2.0'
else
  warn "angr e Z3 saltati su richiesta. Per installarli successivamente: .venv/bin/python -m pip install -r requirements-symbolic.txt"
fi

if (( SKIP_PYTHON_EXTRAS == 0 )); then
  install_optional_python 'oletools>=0.60'
  install_optional_python 'volatility3>=2.7'
  install_optional_python 'hashid>=3.1'
  install_optional_python 'pycryptodome>=3.19'
else
  warn "Extra Python forensics saltati su richiesta."
fi

if (( SKIP_ZSTEG == 0 )); then
  if command -v gem >/dev/null 2>&1; then
    info "Installazione zsteg nella directory gem dell'utente"
    if gem install --user-install --no-document zsteg; then
      ok "zsteg installato"
    else
      warn "zsteg non installato. Verifica Ruby, ruby-dev e accesso ai repository gem."
    fi
  else
    warn "RubyGems non disponibile: zsteg saltato."
  fi
else
  warn "Installazione zsteg saltata su richiesta."
fi

info "Controllo finale CLI e inventario strumenti"
"$VENV_DIR/bin/python" -m ctf_arsenal --version
"$VENV_DIR/bin/python" -m ctf_arsenal doctor
if ! "$VENV_DIR/bin/python" -m ctf_arsenal symbolic-doctor; then
  warn "Uno o più motori symbolic non risultano disponibili; controlla i risultati e i messaggi pip precedenti."
fi

cat <<'DONE'

============================================================
 CTF Arsenal installato.

 Dashboard Web:
   ./start.sh
   http://127.0.0.1:8000

 Menu interattivo:
   ./start.sh tui

 Attivazione manuale del virtualenv nella shell corrente:
   source ./activate.sh

 Comandi diretti:
   ctf-arsenal doctor
   ctf-arsenal strategies search rsa
============================================================
DONE
