#!/bin/sh
# PeerPact public installer for Linux and macOS.
#   curl -fsSL https://raw.githubusercontent.com/SUGirlBae/PeerPact/main/get.sh | bash
# Options: --clean, --source, --version <tag>, --bin-dir <path>.
# Environment: PEERPACT_VERSION, PEERPACT_BIN_DIR, PEERPACT_CLEAN=1,
# PEERPACT_SOURCE=1. Downloaded release assets always require SHA-256 verification.
set -eu

REPO="SUGirlBae/PeerPact"
VERSION="${PEERPACT_VERSION:-}"
BIN_DIR="${PEERPACT_BIN_DIR:-${HOME}/.local/bin}"
CLEAN="${PEERPACT_CLEAN:-0}"
SOURCE="${PEERPACT_SOURCE:-0}"

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' "Usage: get.sh [--clean] [--source] [--version TAG] [--bin-dir PATH]"
}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --clean) CLEAN=1 ;;
        --source) SOURCE=1 ;;
        --version)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "--version requires a tag."
            VERSION="$2"
            shift
            ;;
        --bin-dir)
            [ "$#" -ge 2 ] || die "--bin-dir requires a path."
            BIN_DIR="$2"
            shift
            ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
    shift
done
case "$BIN_DIR" in
    /*) ;;
    *) die "Use an absolute installation directory." ;;
esac
command -v node >/dev/null 2>&1 || die "Node.js 22+ is required for the Antigravity plugin."
node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 22 ? 1 : 0)' \
    || die "Node.js 22+ is required for the Antigravity plugin."

case "$(uname -s)" in
    Linux) OS=linux ;;
    Darwin) OS=darwin ;;
    *) die "Unsupported operating system. Use get.ps1 on Windows." ;;
esac
case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64)
        if [ "$OS" = darwin ]; then ARCH=arm64; else ARCH=aarch64; fi
        ;;
    *) die "Unsupported architecture: $(uname -m)" ;;
esac
PLATFORM="${OS}-${ARCH}"
ASSET="peerpact-${PLATFORM}.tar.gz"
PLUGIN=peerpact-plugin.tar.gz
UPDATE_MODE=incremental
[ "$CLEAN" = 1 ] && UPDATE_MODE=clean

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/peerpact-install.XXXXXX")"
cleanup() {
    rm -rf "$WORK_DIR"
    if [ -n "${STAGING:-}" ]; then rm -rf "$STAGING"; fi
}
STAGING=
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Resolve latest once, so publishing another release cannot mix tags mid-install.
if [ "$SOURCE" != 1 ] && [ -z "$VERSION" ]; then
    STATUS=$(curl -q -sS --max-time 30 -o "$WORK_DIR/latest.json" -w '%{http_code}' \
        "https://api.github.com/repos/${REPO}/releases/latest") || die "GitHub release lookup failed."
    case "$STATUS" in
        200) VERSION=$(node -e '
            const {tag_name: tag} = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
            if (typeof tag !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(tag)) process.exit(1);
            process.stdout.write(tag)' "$WORK_DIR/latest.json") || die "Invalid release metadata." ;;
        404) say "No latest public release (404); building from source."; SOURCE=1 ;;
        *) die "GitHub release lookup returned HTTP $STATUS." ;;
    esac
fi
case "$VERSION" in
    [!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) die "Invalid release tag." ;;
esac

fetch() {
    curl -q -fsSL --proto '=https' --max-time 600 -o "$WORK_DIR/$1" "$BASE_URL/$1" \
        || die "Could not download $1 for $VERSION."
}

verify_asset() {
    EXPECTED=$(awk -v asset="$1" '
        $2 == asset || $2 == "*" asset { if (NF != 2 || ++n != 1) exit 1; print tolower($1) }
    ' "$WORK_DIR/SHA256SUMS") || die "Invalid SHA-256 entry for $1."
    printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$' || die "Missing or invalid SHA-256 entry for $1."
    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL=$(sha256sum < "$WORK_DIR/$1")
    else
        ACTUAL=$(shasum -a 256 < "$WORK_DIR/$1")
    fi
    [ "${ACTUAL%% *}" = "$EXPECTED" ] || die "Checksum mismatch for $1; nothing was installed."
    say "SHA-256 verified: $1"
}

validate_archive() {
    ARCHIVE_LIST="${WORK_DIR}/archive.list"
    tar -tzf "$WORK_DIR/$1" > "$ARCHIVE_LIST" || die "Cannot read $1."
    while IFS= read -r ENTRY; do
        case "$ENTRY" in
            *\\*|*/../*|*/..|*[?:]*) die "Unsafe release archive entry: $ENTRY" ;;
            "$2"|"$2"/*) ;;
            *) die "Unexpected path in $1: $ENTRY" ;;
        esac
    done < "$ARCHIVE_LIST"
    tar -tvzf "$WORK_DIR/$1" > "$ARCHIVE_LIST" || die "Cannot inspect $1."
    awk '/^[-d]/ { next } { exit 1 }' "$ARCHIVE_LIST" || die "Links or special files in $1."
}

build_source() {
    command -v git >/dev/null 2>&1 || die "git is required for the source fallback."
    command -v cargo >/dev/null 2>&1 || die "Rust/Cargo is required for the source fallback. Install Rust 1.88+ and retry."
    if [ -n "$VERSION" ]; then
        git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "${WORK_DIR}/source"
    else
        git clone --depth 1 "https://github.com/${REPO}.git" "${WORK_DIR}/source"
    fi
    (cd "$WORK_DIR/source" && cargo build --target-dir target --release --locked -p peerpact-node -p peerpact-relay)
    mkdir -p "${WORK_DIR}/package/bin"
    cp "${WORK_DIR}/source/target/release/peerpact-node" "${WORK_DIR}/package/bin/peerpact-node"
    cp "${WORK_DIR}/source/target/release/peerpact-relay" "${WORK_DIR}/package/bin/peerpact-relay"
    cp -R "${WORK_DIR}/source/plugin" "${WORK_DIR}/package/plugin"
}

say "==> Installing PeerPact (${VERSION:-source}, ${PLATFORM}; plugin update: ${UPDATE_MODE})"
PACKAGE="$WORK_DIR/package"
if [ "$SOURCE" = 1 ]; then
    build_source
else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    fetch SHA256SUMS
    for FILE in "$ASSET" "$PLUGIN"; do
        fetch "$FILE"
        verify_asset "$FILE"
    done
    validate_archive "$ASSET" bin
    validate_archive "$PLUGIN" plugin
    mkdir "$PACKAGE"
    tar -xzf "$WORK_DIR/$ASSET" -C "$PACKAGE"
    tar -xzf "$WORK_DIR/$PLUGIN" -C "$PACKAGE"
fi

for REQUIRED in bin/peerpact-node bin/peerpact-relay plugin/scripts/install-antigravity.mjs plugin/plugin.json; do
    [ -f "$PACKAGE/$REQUIRED" ] && [ ! -L "$PACKAGE/$REQUIRED" ] || die "Missing or invalid $REQUIRED."
done
INSTALLER="$PACKAGE/plugin/scripts/install-antigravity.mjs"
node "$INSTALLER" --dry-run --update-mode "$UPDATE_MODE" > /dev/null
mkdir -p "$BIN_DIR"
STAGING=$(mktemp -d "$BIN_DIR/.peerpact.XXXXXX")
for NAME in peerpact-node peerpact-relay; do
    [ ! -d "$BIN_DIR/$NAME" ] || die "Directory conflicts with $BIN_DIR/$NAME."
    install -m 755 "$PACKAGE/bin/$NAME" "$STAGING/$NAME"
done
for NAME in peerpact-node peerpact-relay; do
    # Same-filesystem rename keeps running processes on the old inode.
    mv -f "$STAGING/$NAME" "$BIN_DIR/$NAME"
    say "Installed $BIN_DIR/$NAME"
done
node "$INSTALLER" --apply --update-mode "$UPDATE_MODE"

say "PeerPact installed. Drain and restart running processes to use the new binaries."
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) say "Add ${BIN_DIR} to PATH, for example: export PATH=\"${BIN_DIR}:\$PATH\"" ;;
esac
