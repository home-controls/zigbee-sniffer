// Talking to the board: connect and check it, write the images, then restart it and read what it says.
// The flashing itself is Espressif's esptool-js.

import {ESPLoader, Transport} from "esptool-js";
import {type Board, type Build, boardProblem, type Settings} from "./boards";
import {type Boot, bootDone, readBoot} from "./boot";
import {md5} from "./md5";
import {nvsImage} from "./nvs";

const ESPRESSIF_USB = 0x303a;
const ROM_BAUD = 115200;
const UART_BAUD = 460800;

export interface Image {
    data: Uint8Array;
    address: number;
}

const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The release's images for a board, each checked against its SHA-256 in build.json. */
export async function loadImages(build: Build): Promise<Image[]> {
    return Promise.all(
        build.parts.map(async (p) => {
            const r = await fetch(`firmware/${build.board}/${p.file}`, {cache: "no-cache"});
            if (!r.ok) throw new Error(`Couldn't download ${p.file} (HTTP ${r.status})`);
            const data = new Uint8Array(await r.arrayBuffer());
            if (hex(await crypto.subtle.digest("SHA-256", data)) !== p.sha256) throw new Error(`${p.file} arrived damaged: reload the page and try again`);
            return {data, address: p.offset};
        }),
    );
}

/** The bridge's settings as the image of its NVS partition. */
export function settingsImage(build: Build, s: Settings): Image {
    if (!build.nvs) throw new Error("This firmware has no place for settings");
    return {data: nvsImage("bridge", {ssid: s.ssid, password: s.password, token: s.token}, build.nvs.size), address: build.nvs.offset};
}

/** Checks the board, then writes the images; nothing is written to the wrong board. The port is closed again after. */
export async function writeBoard(
    port: SerialPort,
    board: Board,
    build: Build,
    images: Image[],
    on: {log: (line: string) => void; step: (text: string) => void; progress: (part: number) => void},
): Promise<void> {
    const transport = new Transport(port);
    const terminal = {clean: () => {}, write: (s: string) => on.log(s), writeLine: (s: string) => on.log(`${s}\n`)};
    try {
        // A chip's own USB port has no baud rate, and changing it anyway reopens the port, which can reset the board.
        const baudrate = transport.getVid() === ESPRESSIF_USB ? ROM_BAUD : UART_BAUD;
        const loader = new ESPLoader({transport, baudrate, terminal});
        on.step("Connecting to the board…");
        await loader.main();
        const problem = boardProblem(board, build, loader.chip.CHIP_NAME, await loader.detectFlashSize());
        if (problem) throw new Error(problem);
        on.step("Writing…");
        const total = images.reduce((n, i) => n + i.data.length, 0);
        const before = images.map((_, k) => images.slice(0, k).reduce((n, i) => n + i.data.length, 0));
        await loader.writeFlash({
            fileArray: images,
            flashMode: "keep",
            flashFreq: "keep",
            flashSize: "keep",
            eraseAll: false,
            compress: true,
            calculateMD5Hash: md5, // the board's own MD5 of its flash has to match
            reportProgress: (k, sent, size) => on.progress((before[k] + (size ? sent / size : 1) * images[k].data.length) / total),
        });
    } finally {
        await transport.disconnect().catch(() => {});
    }
}

/** Restarts the board and reads its USB output until it says what the page waits for, or `ms` pass. */
export async function restartAndListen(port: SerialPort, board: Board, ms: number, on: {log: (text: string) => void; boot: (b: Boot) => void}): Promise<Boot> {
    const transport = new Transport(port);
    let text = "";
    let boot: Boot = {running: false};
    let over = false;
    const latin1 = new TextDecoder("latin1");
    await transport.connect(ROM_BAUD);
    try {
        const reading = transport.rawRead(
            (data) => {
                const s = latin1.decode(data);
                text = (text + s).slice(-20000);
                if (board.id !== "c5usb") on.log(s); // the USB radio sends frames, not text
                boot = readBoot(board, text);
                on.boot(boot);
            },
            () => over,
        );
        await transport.setDTR(false);
        await transport.setRTS(true); // holds the chip in reset
        await sleep(200);
        await transport.setRTS(false);
        const until = Date.now() + ms;
        let lost = false;
        reading.then(() => {
            lost = true;
        });
        while (!lost && !bootDone(board, boot) && Date.now() < until) await sleep(100);
    } finally {
        over = true;
        await transport.disconnect().catch(() => {});
    }
    return boot;
}
