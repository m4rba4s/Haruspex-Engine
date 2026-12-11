#!/usr/bin/env bash
set -euo pipefail

TOOLS_DIR="${TOOLS_DIR:-$HOME/tools}"
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
PERL_DIR="${PERL_DIR:-$HOME/perl5}"
export PATH="$BIN_DIR:$PATH"
export GOBIN="$BIN_DIR"

for command in cargo go git curl perl python3; do
    command -v "$command" >/dev/null || {
        printf 'Missing prerequisite: %s\n' "$command" >&2
        exit 1
    }
done
mkdir -p "$TOOLS_DIR" "$BIN_DIR"

clone_or_update() {
    local repository="$1"
    local destination="$2"
    if [[ -d "$destination/.git" ]]; then
        git -C "$destination" pull --ff-only
    elif [[ -e "$destination" ]]; then
        printf 'Destination exists but is not a Git repository: %s\n' "$destination" >&2
        exit 1
    else
        git clone --depth 1 "$repository" "$destination"
    fi
}

ONIUX_VERSION="${ONIUX_VERSION:-v0.15.0}"
if [[ -d "$TOOLS_DIR/oniux/.git" ]]; then
    git -C "$TOOLS_DIR/oniux" remote set-url origin https://gitlab.torproject.org/tpo/core/oniux.git
    git -C "$TOOLS_DIR/oniux" fetch --depth 1 origin tag "$ONIUX_VERSION"
elif [[ -e "$TOOLS_DIR/oniux" ]]; then
    printf 'Destination exists but is not a Git repository: %s\n' "$TOOLS_DIR/oniux" >&2
    exit 1
else
    git clone --branch "$ONIUX_VERSION" --depth 1 https://gitlab.torproject.org/tpo/core/oniux.git "$TOOLS_DIR/oniux"
fi
git -C "$TOOLS_DIR/oniux" checkout "$ONIUX_VERSION"
cargo build --release --manifest-path "$TOOLS_DIR/oniux/Cargo.toml"
install -m 755 "$TOOLS_DIR/oniux/target/release/oniux" "$BIN_DIR/oniux"

go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

clone_or_update https://github.com/testssl/testssl.sh.git "$TOOLS_DIR/testssl.sh"
clone_or_update https://github.com/sullo/nikto.git "$TOOLS_DIR/nikto"
ln -sfn "$TOOLS_DIR/testssl.sh/testssl.sh" "$BIN_DIR/testssl.sh"

if ! PERL5LIB="$PERL_DIR/lib/perl5${PERL5LIB:+:$PERL5LIB}" perl -MXML::Writer -e 1 >/dev/null 2>&1; then
    if [[ ! -x "$BIN_DIR/cpanm" ]]; then
        curl -fsSL https://cpanmin.us -o "$BIN_DIR/cpanm"
        chmod 755 "$BIN_DIR/cpanm"
    fi
    "$BIN_DIR/cpanm" --notest --local-lib-contained "$PERL_DIR" XML::Writer
fi

nikto_wrapper="$BIN_DIR/nikto"
if [[ -L "$nikto_wrapper" || ! -e "$nikto_wrapper" ]]; then
    rm -f "$nikto_wrapper"
    cat > "$nikto_wrapper" <<WRAPPER
#!/bin/sh
export PERL5LIB="$PERL_DIR/lib/perl5\${PERL5LIB:+:\$PERL5LIB}"
exec /usr/bin/perl "$TOOLS_DIR/nikto/program/nikto.pl" "\$@"
WRAPPER
    chmod 755 "$nikto_wrapper"
fi

nuclei -update-templates
python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/scanner.py" --check-tools
