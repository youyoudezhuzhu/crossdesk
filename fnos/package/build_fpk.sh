#!/bin/bash
set -euo pipefail

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FNOS_DIR="$(cd "${PKG_DIR}/.." && pwd)"
BACKEND_DIR="${FNOS_DIR}/backend"
DIST_DIR="${FNOS_DIR}/dist"
STAGE_ROOT="${FNOS_DIR}/.staging"
FNPACK_BIN="${FNPACK_BIN:-/tmp/tools/fnpack-1.3.3}"
INSPECTOR_PY="/tmp/research/fn-fpk-builder-skill/scripts/fpk.py"
VERSION="0.2.3"

if [ ! -x "${FNPACK_BIN}" ]; then
  echo "ERROR: fnpack not found at ${FNPACK_BIN}" >&2
  exit 1
fi

rm -rf "${DIST_DIR}" "${STAGE_ROOT}"
mkdir -p "${DIST_DIR}" "${STAGE_ROOT}"

# Keep embedded frontend synced with fnos/frontend/index.html
cp "${FNOS_DIR}/frontend/index.html" "${BACKEND_DIR}/web/index.html"

echo "=== [1/4] Generating CrossDesk for fnOS icons (64x64 and 256x256) ==="
python3 - <<'PY' "${PKG_DIR}"
import os, struct, zlib, sys
pkg = sys.argv[1]
ui_img = os.path.join(pkg, "app", "ui", "images")
os.makedirs(ui_img, exist_ok=True)

def make_icon(size, out):
    rc = size * 0.22
    rows = []
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            cx = min(max(x + 0.5, rc), size - rc)
            cy = min(max(y + 0.5, rc), size - rc)
            if ((x + 0.5 - cx)**2 + (y + 0.5 - cy)**2)**0.5 > rc:
                row.extend((0, 0, 0, 0)); continue
            t = y / max(1, size - 1)
            R = int(16 * (1 - t) + 12 * t)
            G = int(82 * (1 - t) + 52 * t)
            B = int(214 * (1 - t) + 168 * t)
            nx, ny = (x + 0.5) / size, (y + 0.5) / size
            fg = False
            # Outer monitor frame
            if (0.20 <= nx <= 0.80 and 0.22 <= ny <= 0.66) and not (0.26 <= nx <= 0.74 and 0.28 <= ny <= 0.60):
                fg = True
            # Monitor stand
            if 0.45 <= nx <= 0.55 and 0.66 <= ny <= 0.75:
                fg = True
            if 0.34 <= nx <= 0.66 and 0.74 <= ny <= 0.80:
                fg = True
            # Inner relay link dot + bars
            if ((nx - 0.50)**2 + (ny - 0.44)**2)**0.5 < 0.065:
                fg = True
            if 0.33 <= nx <= 0.67 and abs(ny - 0.44) < 0.02:
                fg = True
            row.extend((255, 255, 255, 255) if fg else (R, G, B, 255))
        rows.append(bytes(row))
    raw = b"".join(rows)
    def chunk(tag, d):
        return struct.pack(">I", len(d)) + tag + d + struct.pack(">I", zlib.crc32(tag + d) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    with open(out, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

make_icon(64, os.path.join(pkg, "ICON.PNG"))
make_icon(256, os.path.join(pkg, "ICON_256.PNG"))
make_icon(64, os.path.join(ui_img, "icon_64.png"))
make_icon(256, os.path.join(ui_img, "icon_256.png"))
PY

echo "=== [2/4] Cross-compiling crossdesk-fnos-server (linux/amd64 + linux/arm64) ==="
cd "${BACKEND_DIR}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/crossdesk-fnos-server-linux-amd64" .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/crossdesk-fnos-server-linux-arm64" .

build_arch() {
  local platform="$1"
  local goarch="$2"
  local stage="${STAGE_ROOT}/crossdeskfnos-${platform}"
  rm -rf "${stage}"
  mkdir -p "${stage}/app/bin" "${stage}/app/ui/images" "${stage}/cmd" "${stage}/config" "${stage}/wizard"

  sed "s/__PLATFORM__/${platform}/g" "${PKG_DIR}/manifest.tmpl" > "${stage}/manifest"
  cp "${PKG_DIR}/ICON.PNG" "${PKG_DIR}/ICON_256.PNG" "${stage}/"
  cp "${PKG_DIR}/config/privilege" "${PKG_DIR}/config/resource" "${stage}/config/"
  cp "${PKG_DIR}/app/ui/config" "${stage}/app/ui/config"
  cp "${PKG_DIR}/app/ui/images/"*.png "${stage}/app/ui/images/"
  cp "${PKG_DIR}/wizard/"* "${stage}/wizard/"
  cp "${PKG_DIR}/cmd/"* "${stage}/cmd/"
  chmod 0755 "${stage}/cmd/"*
  cp "${DIST_DIR}/crossdesk-fnos-server-linux-${goarch}" "${stage}/app/bin/crossdesk-fnos-server"
  chmod 0755 "${stage}/app/bin/crossdesk-fnos-server"

  echo "=== [3/4] Packing crossdeskfnos FPK (${platform}/${goarch}) ==="
  "${FNPACK_BIN}" build --nosign -d "${stage}"
  local built="${stage}/crossdeskfnos.fpk"
  [ -f "${built}" ] || built="${BACKEND_DIR}/crossdeskfnos.fpk"
  local out="${DIST_DIR}/crossdeskfnos-${VERSION}-fnos-${goarch}.fpk"
  mv "${built}" "${out}"
  if [ -f "${INSPECTOR_PY}" ]; then
    python3 "${INSPECTOR_PY}" inspect "${out}" --target-arch "${goarch}"
  fi
}

build_arch "x86" "amd64"
build_arch "arm" "arm64"

echo "=== [4/4] SHA256SUMS ==="
cd "${DIST_DIR}"
sha256sum crossdeskfnos-*.fpk > SHA256SUMS.txt
cat SHA256SUMS.txt
rm -rf "${STAGE_ROOT}"
