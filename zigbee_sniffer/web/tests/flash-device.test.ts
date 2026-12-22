// The page's flashing code and Espressif's esptool-js together, against a pretend board.

import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {test} from "node:test";
import {BOARDS, type Build} from "../flash/boards.ts";
import {type Image, restartAndListen, settingsImage, writeBoard} from "../flash/device.ts";
import {FakeBoard, type FakeOptions} from "./fake-board.ts";

const board = (id: string) => BOARDS.find((b) => b.id === id)!;
const S3 = 9;
const C6 = 13;
const C5 = 23;
const build = (chip: string, flash_size: string): Build => ({
    board: "test",
    project: "test",
    version: "1.0.0",
    chip,
    flash_size,
    nvs: {offset: 0x9000, size: 0x6000},
    parts: [],
});
const images = (bootloader: number): Image[] => [
    {address: bootloader, data: new Uint8Array(randomBytes(21_000))},
    {address: 0x8000, data: new Uint8Array(randomBytes(3072))},
    {address: 0x20000, data: new Uint8Array(randomBytes(150_000))},
];
async function write(o: FakeOptions, id: string, b: Build, what: Image[]) {
    const fake = new FakeBoard(o);
    const steps: string[] = [];
    let last = 0;
    await writeBoard(fake.port, board(id), b, what, {
        log: () => {},
        step: (s) => steps.push(s),
        progress: (p) => {
            assert.ok(p >= last && p <= 1, `progress went from ${last} to ${p}`);
            last = p;
        },
    }).catch((e) => {
        throw Object.assign(e, {fake});
    });
    assert.equal(last, 1);
    return fake;
}
const has = (fake: FakeBoard, i: Image) => Buffer.from(fake.flash.subarray(i.address, i.address + i.data.length)).equals(Buffer.from(i.data));

test("a bridge gets every image and its settings, and nothing else in its flash changes", async () => {
    const b = build("esp32s3", "16MB");
    const all = [...images(0), settingsImage(b, {ssid: "Net", password: "correct horse", token: "abc"})];
    const fake = await write({chipId: S3, sizeId: 0x18}, "devkitc", b, all);
    for (const i of all) assert.ok(has(fake, i), `at 0x${i.address.toString(16)}`);
    for (const i of all) fake.flash.fill(0xff, i.address, i.address + i.data.length);
    assert.ok(fake.flash.every((x) => x === 0xff));
    assert.equal(fake.readable, null, "the port is closed again");
    assert.deepEqual(new Set(fake.bauds), new Set([115200]), "the chip's own USB port keeps its baud rate");
});

test("both radios", async () => {
    const c6 = images(0);
    const fake6 = await write({chipId: C6, sizeId: 0x16}, "c6", build("esp32c6", "4MB"), c6);
    assert.ok(c6.every((i) => has(fake6, i)));
    const c5 = images(0x2000);
    const fake5 = await write({chipId: C5, sizeId: 0x17}, "c5usb", build("esp32c5", "8MB"), c5);
    assert.ok(c5.every((i) => has(fake5, i)));
});

test("a UART adapter gets the faster baud rate", async () => {
    const fake = await write({chipId: S3, sizeId: 0x18, vid: 0x1a86}, "devkitc", build("esp32s3", "16MB"), images(0));
    assert.ok(fake.bauds.includes(460800));
});

test("the wrong chip or flash size: nothing is written, and the port is closed", async () => {
    for (const [o, id, b, why] of [
        [{chipId: C6, sizeId: 0x16}, "devkitc", build("esp32s3", "16MB"), /has an ESP32-C6/],
        [{chipId: S3, sizeId: 0x16}, "devkitc", build("esp32s3", "16MB"), /another board/],
    ] as const) {
        await assert.rejects(write(o, id, b, images(0)), (e: any) => {
            assert.match(e.message, why);
            assert.equal(e.fake.writes.length, 0);
            assert.equal(e.fake.readable, null);
            return true;
        });
    }
});

test("flash that doesn't hold what was written is an error", async () => {
    await assert.rejects(write({chipId: C6, sizeId: 0x16, badByteAt: 0x20000}, "c6", build("esp32c6", "4MB"), images(0)), /MD5/);
});

test("after the restart: the bridge's address, a radio's first words, or silence", async () => {
    const listen = async (id: string, boot?: string, ms = 1500) => {
        const fake = new FakeBoard({chipId: S3, sizeId: 0x16, boot});
        fake.writes.push({offset: 0, size: 0}); // flashed
        const r = await restartAndListen(fake.port, board(id), ms, {log: () => {}, boot: () => {}});
        assert.equal(fake.resets, 1);
        assert.equal(fake.readable, null);
        return r;
    };
    const up = await listen(
        "devkitc",
        "I (300) bridge: Zigbee sniffer bridge 0.4.0+devkitc (ota_0)\r\nI (4000) bridge: Wi-Fi up: 192.0.2.7 (zigbee-sniffer-c2e4.local), HA\r\n",
    );
    assert.equal(up.ip, "192.0.2.7");
    assert.equal((await listen("c5usb", "\xa5\x5a\x02\x10\x00")).running, true);
    assert.equal((await listen("c6", undefined, 400)).running, false);
});
