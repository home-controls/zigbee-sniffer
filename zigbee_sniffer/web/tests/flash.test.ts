import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {test} from "node:test";
import {BOARDS, type Build, boardProblem, settingsProblem} from "../flash/boards.ts";
import {bootDone, readBoot} from "../flash/boot.ts";
import {md5} from "../flash/md5.ts";
import {nvsImage} from "../flash/nvs.ts";

const board = (id: string) => BOARDS.find((b) => b.id === id)!;
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

// The hashes are of ESP-IDF v5.5.6's own output for the same values:
//   nvs_partition_gen.py generate values.csv out.bin 0x6000
// with the rows "key,type,encoding,value" / "bridge,namespace,," / "ssid,data,string,<ssid>" / ... in this order.
test("the settings partition is byte for byte what ESP-IDF's nvs_partition_gen.py makes", () => {
    const usual = nvsImage("bridge", {ssid: "Test Net", password: "correct horse", token: "0123456789abcdef0123456789abcdef"}, 0x6000);
    assert.equal(usual.length, 0x6000);
    assert.equal(sha(usual), "da096c163f4bd1f9e83936bb475ccf88761f36ceba95db4f832de528be4084e0");
    // a full 32-byte name (its zero spills into a second entry), a 64-digit key, UTF-8, an empty token
    const edge = nvsImage("bridge", {ssid: "Caf\u00e9 abcdefghijklmnopqrstuvwxyz", password: "ab".repeat(32), token: ""}, 0x6000);
    assert.equal(sha(edge), "db3c10050236332c06356e3463936fff6d5eb90c98e7184cca49b28f3af02f50");
});

test("settings that can't be stored are refused", () => {
    assert.throws(() => nvsImage("bridge", {a: "x".repeat(5000)}, 0x6000), /don't fit/);
    assert.throws(() => nvsImage("bridge", {"a-key-that-is-too-long": "x"}, 0x6000), /key/);
    assert.throws(() => nvsImage("bridge", {a: "x"}, 0x1000), /partition/);
});

test("md5 matches Node's, around the block boundaries too", () => {
    for (const n of [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 4096, 100_003]) {
        const data = Uint8Array.from({length: n}, (_, i) => (i * 31 + n) & 0xff);
        assert.equal(md5(data), createHash("md5").update(data).digest("hex"), `${n} bytes`);
    }
});

test("nothing is written to the wrong board", () => {
    const build = (chip: string, flash_size: string) => ({chip, flash_size}) as Build;
    assert.equal(boardProblem(board("c6"), build("esp32c6", "4MB"), "ESP32-C6", "4MB"), "");
    assert.equal(boardProblem(board("c5usb"), build("esp32c5", "8MB"), "ESP32-C5", "16MB"), "");
    assert.match(boardProblem(board("c6"), build("esp32c6", "4MB"), "ESP32-S3", "4MB"), /has an ESP32-S3/);
    assert.match(boardProblem(board("c5usb"), build("esp32c5", "8MB"), "ESP32-C5", "4MB"), /4MB of flash/);
    // same chip, but a DevKitC's PSRAM and flash differ from a Super Mini's
    assert.match(boardProblem(board("supermini"), build("esp32s3", "4MB"), "ESP32-S3", "16MB"), /another board/);
    assert.match(boardProblem(board("devkitc"), build("esp32s3", "16MB"), "ESP32-S3", "4MB"), /another board/);
    assert.match(boardProblem(board("c6"), build("esp32c6", "4MB"), "ESP32-C6", undefined), /didn't say/);
});

test("Wi-Fi settings are checked before flashing", () => {
    const s = (ssid: string, password = "long enough", token = "abc") => settingsProblem({ssid, password, token});
    assert.equal(s("Net"), "");
    assert.equal(s("Open net", ""), "");
    assert.equal(s("Net", "a".repeat(63)), "");
    assert.equal(s("Net", "0f".repeat(32)), "");
    assert.equal(s("x".repeat(32)), "");
    assert.match(s(""), /name/);
    assert.match(s("\u00e9".repeat(17)), /32 bytes/);
    assert.match(s("Net", "short"), /at least 8/);
    assert.match(s("Net", "z".repeat(64)), /at most 63/);
    assert.match(s("Net", "long enough", "with space"), /token/);
    assert.match(s("Net", "long enough", "x".repeat(80)), /token/);
});

test("what a bridge logs: running, why it can't join, then its address", () => {
    const b = board("supermini");
    const banner = "I (312) bridge: Zigbee sniffer bridge 0.4.0 (ota_0)\r\n";
    assert.deepEqual(readBoot(b, "garbage"), {running: false, ip: undefined, host: undefined, wifi: undefined});
    assert.equal(readBoot(b, banner).running, true);
    const wrong = readBoot(b, `${banner}W (4000) bridge: Wi-Fi not joined: reason 201\r\nW (9000) bridge: Wi-Fi not joined: reason 15\r\n`);
    assert.match(wrong.wifi!, /password/);
    assert.equal(bootDone(b, wrong), false);
    const up = readBoot(
        b,
        `${banner}W (4000) bridge: Wi-Fi not joined: reason 201\r\nI (5000) bridge: Wi-Fi up: 192.0.2.61 (zigbee-sniffer-c2e4.local), HA connects`,
    );
    assert.deepEqual(up, {running: true, ip: "192.0.2.61", host: "zigbee-sniffer-c2e4.local", wifi: undefined});
    assert.equal(bootDone(b, up), true);
});

test("what the radios say", () => {
    assert.equal(readBoot(board("c6"), "I (300) sniffer: Zigbee sniffer radio 0.3.0 (ota_0)").running, true);
    assert.equal(readBoot(board("c6"), "ESP-ROM:esp32c6-20220919").running, false);
    assert.equal(readBoot(board("c5usb"), "\xa5\x5a\x02\x10\x00").running, true);
    assert.equal(readBoot(board("c5usb"), "ESP-ROM:esp32c5").running, false);
});
