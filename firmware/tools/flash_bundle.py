"""Collect an ESP-IDF build for the browser flash page: the images, and a build.json saying where each goes.

    python tools/flash_bundle.py c6-radio/build c6 ../zigbee_sniffer/web/flash/public/firmware

writes <out>/c6/{build.json,bootloader.bin,partition-table.bin,...}. The page (zigbee_sniffer/web/flash) reads
<out>/<board>/build.json for each board it knows. CI runs this for every release; run it by hand to try the page
with your own build. Standard library only.

A bridge built with a Wi-Fi name, password or update token in it is refused: these files get published.
"""

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PRIVATE = ("BRIDGE_WIFI_SSID", "BRIDGE_WIFI_PASSWORD", "BRIDGE_UPDATE_TOKEN")
PARTITION_MAGIC = 0x50AA
DATA, NVS = 0x01, 0x02


def private_settings(sdkconfig: dict) -> list[str]:
    """The private settings this build has a value for."""
    return [k for k in PRIVATE if sdkconfig.get(k)]


def nvs_partition(table: bytes) -> dict | None:
    """Offset and size of the NVS partition in a binary partition table."""
    for pos in range(0, len(table) - 31, 32):
        magic, kind, subtype, offset, size = struct.unpack_from("<HBBII", table, pos)
        if magic != PARTITION_MAGIC:
            return None
        if (kind, subtype) == (DATA, NVS):
            return {"offset": offset, "size": size}
    return None


def bundle(build: Path, board: str, out: Path) -> dict:
    args = json.loads((build / "flasher_args.json").read_text(encoding="utf-8"))
    project = json.loads((build / "project_description.json").read_text(encoding="utf-8"))
    sdkconfig = json.loads((build / "config" / "sdkconfig.json").read_text(encoding="utf-8"))
    found = private_settings(sdkconfig)
    if found:
        raise SystemExit(f"flash_bundle: {build} has {', '.join(found)} built in; build without sdkconfig.secrets")

    folder = out / board
    folder.mkdir(parents=True, exist_ok=True)
    parts, nvs = [], None
    for where, name in sorted(args["flash_files"].items(), key=lambda kv: int(kv[0], 0)):
        data = (build / name).read_bytes()
        file = Path(name).name
        (folder / file).write_bytes(data)
        parts.append({"file": file, "offset": int(where, 0), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        if file == "partition-table.bin":
            nvs = nvs_partition(data)
    info = {
        "board": board,
        "project": project["project_name"],
        "version": project["project_version"],
        "chip": args["extra_esptool_args"]["chip"],
        "flash_size": args["flash_settings"]["flash_size"],
        "nvs": nvs,
        "parts": parts,
    }
    (folder / "build.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8", newline="\n")
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("build", type=Path, help="the ESP-IDF build folder")
    ap.add_argument("board", help="the page's id for the board: c6, c5usb, supermini or devkitc")
    ap.add_argument("out", type=Path, help="the folder to write <board>/ into")
    a = ap.parse_args()
    info = bundle(a.build, a.board, a.out)
    print(f"{a.board}: {info['project']} {info['version']} for {info['chip']}, {len(info['parts'])} images")
    return 0


if __name__ == "__main__":
    sys.exit(main())
