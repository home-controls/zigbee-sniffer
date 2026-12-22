"""firmware/tools/flash_bundle.py: what the browser flash page gets from an ESP-IDF build."""

import hashlib
import importlib.util
import json
import struct
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[2] / "firmware" / "tools" / "flash_bundle.py"
if not TOOL.is_file():  # inside the add-on image only zigbee_sniffer/ is there
    pytest.skip("the firmware folder isn't here", allow_module_level=True)
spec = importlib.util.spec_from_file_location("flash_bundle", TOOL)
flash_bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flash_bundle)


def entry(kind: int, subtype: int, offset: int, size: int, label: str) -> bytes:
    return struct.pack("<HBBII16sI", 0x50AA, kind, subtype, offset, size, label.encode(), 0)


TABLE = entry(1, 0, 0xF000, 0x2000, "otadata") + entry(1, 2, 0x9000, 0x6000, "nvs") + b"\xeb\xeb" + b"\xff" * 30


def make_build(folder: Path, **sdkconfig: str) -> Path:
    for name, data in {
        "bootloader/bootloader.bin": b"\xe9boot",
        "partition_table/partition-table.bin": TABLE,
        "ota_data_initial.bin": b"\xff" * 16,
        "app.bin": b"\xe9app",
        "flasher_args.json": json.dumps(
            {
                "flash_settings": {"flash_size": "4MB"},
                "flash_files": {
                    "0x20000": "app.bin",
                    "0x0": "bootloader/bootloader.bin",
                    "0x8000": "partition_table/partition-table.bin",
                    "0xf000": "ota_data_initial.bin",
                },
                "extra_esptool_args": {"chip": "esp32s3"},
            }
        ).encode(),
        "project_description.json": b'{"project_name": "zigbee_sniffer_bridge", "project_version": "0.4.0"}',
        "config/sdkconfig.json": json.dumps(sdkconfig).encode(),
    }.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return folder


def test_every_image_with_its_place_and_hash(tmp_path):
    build = make_build(tmp_path / "build", BRIDGE_WIFI_SSID="", BRIDGE_UPDATE_TOKEN="")
    info = flash_bundle.bundle(build, "supermini", tmp_path / "out")
    folder = tmp_path / "out" / "supermini"
    assert json.loads((folder / "build.json").read_text()) == info
    assert [(p["file"], p["offset"]) for p in info["parts"]] == [
        ("bootloader.bin", 0),
        ("partition-table.bin", 0x8000),
        ("ota_data_initial.bin", 0xF000),
        ("app.bin", 0x20000),
    ]
    for p in info["parts"]:
        data = (folder / p["file"]).read_bytes()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (p["size"], p["sha256"])
    assert info["nvs"] == {"offset": 0x9000, "size": 0x6000}
    assert (info["version"], info["chip"], info["flash_size"]) == ("0.4.0", "esp32s3", "4MB")


@pytest.mark.parametrize("key", ["BRIDGE_WIFI_SSID", "BRIDGE_WIFI_PASSWORD", "BRIDGE_UPDATE_TOKEN"])
def test_a_build_with_private_settings_is_refused(tmp_path, key):
    build = make_build(tmp_path / "build", **{key: "something"})
    with pytest.raises(SystemExit, match=key):
        flash_bundle.bundle(build, "supermini", tmp_path / "out")
    assert not (tmp_path / "out").exists()
