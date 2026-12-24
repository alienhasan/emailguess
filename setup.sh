#!/usr/bin/env bash
#
# emailguess setup:
#   1. create .venv (picks a python3 that actually ships venv + ensurepip)
#   2. pip install -r requirements.txt
#   3. install the SMTP-verification skill into the Hermes skills directory
#
# Environment overrides:
#   PYTHON_BIN             interpreter used to build the venv
#   VENV_DIR               venv location (default: <repo>/.venv)
#   HERMES_SKILLS_DIR      skills root (default: ~/.hermes/skills)
#   HERMES_SKILL_CATEGORY  category folder under the skills root (default: email)
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_DIR="${VENV_DIR:-$SCRIPT_DIR/.venv}"
SKILL_NAME="SMTP-verification"
SKILL_SOURCE="$SCRIPT_DIR/skill/$SKILL_NAME"
SKILLS_ROOT="${HERMES_SKILLS_DIR:-$HOME/.hermes/skills}"
SKILL_CATEGORY="${HERMES_SKILL_CATEGORY:-email}"
SKILL_TARGET="$SKILLS_ROOT/$SKILL_CATEGORY/$SKILL_NAME"

log()  { printf '[setup] %s\n' "$*"; }
fail() { printf '[setup] ERROR: %s\n' "$*" >&2; exit 1; }

# ---- 1. find a python that can build a venv with pip ------------------------
find_python() {
    local candidates=()
    [[ -n "${PYTHON_BIN:-}" ]] && candidates+=("$PYTHON_BIN")
    candidates+=(python3 python3.14 python3.13 python3.12 python3.11)
    for extra in "$HOME"/.hermes/tools/python-*/bin/python3; do
        [[ -x "$extra" ]] && candidates+=("$extra")
    done
    for candidate in "${candidates[@]}"; do
        if command -v "$candidate" >/dev/null 2>&1 && \
           "$candidate" -c 'import venv, ensurepip' >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
    done
    return 1
}

PYTHON="$(find_python)" || fail "no python3 with venv+ensurepip found (install python3-venv or set PYTHON_BIN)"
log "interpreter: $PYTHON ($("$PYTHON" -V 2>&1))"

# ---- 2. virtualenv + dependencies -------------------------------------------
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    log "creating virtualenv at $VENV_DIR"
    "$PYTHON" -m venv "$VENV_DIR"
fi
log "installing dependencies from requirements.txt"
"$VENV_DIR/bin/python" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || true
"$VENV_DIR/bin/python" -m pip install --quiet -r requirements.txt
"$VENV_DIR/bin/python" -c 'import dns.resolver' || fail "dnspython is not importable in $VENV_DIR"

# ---- 3. install the SMTP-verification skill ---------------------------------
[[ -f "$SKILL_SOURCE/SKILL.md" ]] || fail "skill source missing: $SKILL_SOURCE/SKILL.md"
log "installing skill '$SKILL_NAME' -> $SKILL_TARGET"
mkdir -p "$SKILLS_ROOT/$SKILL_CATEGORY"
rm -rf "$SKILL_TARGET"
cp -R "$SKILL_SOURCE" "$SKILL_TARGET"
[[ -f "$SKILL_TARGET/SKILL.md" ]] || fail "skill install failed: $SKILL_TARGET/SKILL.md missing"
grep -q "^name: $SKILL_NAME\$" "$SKILL_TARGET/SKILL.md" || fail "installed SKILL.md has an unexpected name field"
log "skill installed: $SKILL_TARGET"

log "done"
log "activate:  source $VENV_DIR/bin/activate"
log "usage:     python emailguess.py \"Your Name/yourdomain.com\""
