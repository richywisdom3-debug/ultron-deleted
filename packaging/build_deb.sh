#!/usr/bin/env bash
# Build a .deb for ULTRON (run from the repo root).
set -euo pipefail
VERSION=$(python -c "import re,pathlib; print(re.search(r'version\s*=\s*\"([^\"]+)\"', pathlib.Path('pyproject.toml').read_text()).group(1))")
STAGE=build/deb/ultron_${VERSION}_all
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/ultron" "$STAGE/usr/bin"
cp packaging/control "$STAGE/DEBIAN/control"
sed -i "s/^Version:.*/Version: ${VERSION}/" "$STAGE/DEBIAN/control"
cp -r engine sim scanners drainer api cli state attacks data "$STAGE/opt/ultron/"
ln -sf /opt/ultron/cli_main.sh "$STAGE/usr/bin/ultronctl"
cat > "$STAGE/opt/ultron/cli_main.sh" <<'SH'
#!/usr/bin/env bash
cd /opt/ultron && exec python3 -m cli.main "$@"
SH
chmod +x "$STAGE/opt/ultron/cli_main.sh"
dpkg-deb --build "$STAGE"
echo "built $STAGE.deb"
