#!/bin/bash
set -euo pipefail

# Build reproducible fnOS FPK packages (x86 + arm) + cross-platform test clients
# using official fnpack 1.3.3 (--nosign for local testing) and audit every .fpk.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
STAGE_ROOT="${ROOT_DIR}/.staging"
FNPACK_BIN="${FNPACK_BIN:-/tmp/tools/fnpack-1.3.3}"
INSPECTOR_PY="/tmp/research/fn-fpk-builder-skill/scripts/fpk.py"
VERSION="0.1.0"

if [ ! -x "${FNPACK_BIN}" ]; then
  echo "ERROR: fnpack binary not found at ${FNPACK_BIN}. Set FNPACK_BIN=/path/to/fnpack." >&2
  exit 1
fi

rm -rf "${DIST_DIR}" "${STAGE_ROOT}"
mkdir -p "${DIST_DIR}" "${STAGE_ROOT}"

echo "=== [1/4] Generating crisp rounded-rectangle PNG icons (64x64 and 256x256) ==="
python3 - <<'PY' "${ROOT_DIR}/fpk"
import os, struct, zlib, sys

fpk_dir = sys.argv[1]
ui_img = os.path.join(fpk_dir, "app", "ui", "images")
os.makedirs(ui_img, exist_ok=True)

def make_png(size, path):
    # Clean rounded-rectangle blue icon with white "FN" / network pulse motif (RGBA PNG)
    r_corner = size * 0.22
    rows = []
    for y in range(size):
        row = bytearray([0]) # filter type 0
        for x in range(size):
            # Rounded rectangle SDF
            cx = min(max(x + 0.5, r_corner), size - r_corner)
            cy = min(max(y + 0.5, r_corner), size - r_corner)
            dist = ((x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2) ** 0.5
            if dist > r_corner:
                row.extend((0, 0, 0, 0))
                continue
            # Clean solid/subtle vertical gradient blue (#1a66ff -> #0f48c4)
            t = y / max(1, size - 1)
            R = int(26 * (1 - t) + 15 * t)
            G = int(102 * (1 - t) + 72 * t)
            B = int(255 * (1 - t) + 196 * t)
            A = 255

            # Normalized coordinates [0, 1]
            nx = (x + 0.5) / size
            ny = (y + 0.5) / size

            # Draw crisp white geometric tunnel/bridge nodes + wave bar
            on_fg = False
            # Left node & right node
            if ((nx - 0.27) ** 2 + (ny - 0.50) ** 2) ** 0.5 < 0.085:
                on_fg = True
            if ((nx - 0.73) ** 2 + (ny - 0.50) ** 2) ** 0.5 < 0.085:
                on_fg = True
            # Center NAS diamond/ring
            d_mid = ((nx - 0.50) ** 2 + (ny - 0.50) ** 2) ** 0.5
            if 0.08 < d_mid < 0.145:
                on_fg = True
            # Connecting horizontal bridge bar
            if 0.27 <= nx <= 0.73 and abs(ny - 0.50) < 0.028 and d_mid >= 0.08:
                on_fg = True
            # Upper & lower telemetry arcs
            if 0.34 <= nx <= 0.66 and (abs(ny - 0.28) < 0.022 or abs(ny - 0.72) < 0.022):
                on_fg = True

            if on_fg:
                row.extend((255, 255, 255, 255))
            else:
                row.extend((R, G, B, A))
        rows.append(bytes(row))

    raw = b"".join(rows)
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)

make_png(64, os.path.join(fpk_dir, "ICON.PNG"))
make_png(256, os.path.join(fpk_dir, "ICON_256.PNG"))
make_png(64, os.path.join(ui_img, "icon_64.png"))
make_png(256, os.path.join(ui_img, "icon_256.png"))
print("Icons generated successfully.")
PY

echo "=== [2/4] Cross-compiling native Go server (linux/amd64 + linux/arm64) and test clients ==="
cd "${ROOT_DIR}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/fn-connect-lab-server-linux-amd64" ./cmd/lab-server
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/fn-connect-lab-server-linux-arm64" ./cmd/lab-server

CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/fn-connect-lab-client-windows-amd64.exe" ./cmd/lab-client
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/fn-connect-lab-client-linux-amd64" ./cmd/lab-client
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/fn-connect-lab-client-linux-arm64" ./cmd/lab-client

build_one_fpk() {
  local platform="$1"   # x86 | arm
  local goarch="$2"     # amd64 | arm64
  local stage="${STAGE_ROOT}/fnconnectlab-${platform}"

  rm -rf "${stage}"
  mkdir -p "${stage}/app/bin" "${stage}/app/ui/images" "${stage}/cmd" "${stage}/config" "${stage}/wizard"

  sed "s/__PLATFORM__/${platform}/g" "${ROOT_DIR}/fpk/manifest.tmpl" > "${stage}/manifest"
  cp "${ROOT_DIR}/fpk/ICON.PNG" "${stage}/ICON.PNG"
  cp "${ROOT_DIR}/fpk/ICON_256.PNG" "${stage}/ICON_256.PNG"
  cp "${ROOT_DIR}/fpk/config/privilege" "${stage}/config/privilege"
  cp "${ROOT_DIR}/fpk/config/resource" "${stage}/config/resource"
  cp "${ROOT_DIR}/fpk/app/ui/config" "${stage}/app/ui/config"
  cp "${ROOT_DIR}/fpk/app/ui/images/"*.png "${stage}/app/ui/images/"
  cp "${ROOT_DIR}/fpk/wizard/"* "${stage}/wizard/"
  cp "${ROOT_DIR}/fpk/cmd/"* "${stage}/cmd/"
  chmod 0755 "${stage}/cmd/"*

  cp "${DIST_DIR}/fn-connect-lab-server-linux-${goarch}" "${stage}/app/bin/fn-connect-lab-server"
  chmod 0755 "${stage}/app/bin/fn-connect-lab-server"

  echo "=== [3/4] Building FPK for platform=${platform} (${goarch}) via fnpack --nosign ==="
  "${FNPACK_BIN}" build --nosign -d "${stage}"
  local built_fpk
  built_fpk="$(find "${stage}" -maxdepth 1 -name '*.fpk' | head -n 1)"
  if [ -z "${built_fpk}" ]; then
    # fnpack may output into current working directory
    built_fpk="${ROOT_DIR}/fnconnectlab.fpk"
  fi
  local out_fpk="${DIST_DIR}/fnconnectlab-${VERSION}-fnos-${goarch}.fpk"
  mv "${built_fpk}" "${out_fpk}"
  echo "Built: ${out_fpk}"

  if [ -f "${INSPECTOR_PY}" ]; then
    echo "Auditing ${out_fpk} against fnOS FPK official contract..."
    python3 "${INSPECTOR_PY}" inspect "${out_fpk}" --target-arch "${goarch}"
  fi
}

build_one_fpk "x86" "amd64"
build_one_fpk "arm" "arm64"

echo "=== [4/4] Generating SHA256SUMS ==="
cd "${DIST_DIR}"
sha256sum fnconnectlab-*.fpk fn-connect-lab-client-* > SHA256SUMS.txt
cat SHA256SUMS.txt
rm -rf "${STAGE_ROOT}"
