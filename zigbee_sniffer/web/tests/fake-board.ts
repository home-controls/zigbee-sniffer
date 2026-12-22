// A board on a pretend Web Serial port: enough of the ESP bootloader's and the flasher stub's protocol
// for esptool-js to connect, identify it, write compressed images and check them, with a flash in memory.
// Esptool's serial protocol: https://docs.espressif.com/projects/esptool/en/latest/esp32s3/advanced-topics/serial-protocol.html

import {createHash} from "node:crypto";
import {inflateSync} from "node:zlib";

const [END, ESC, ESC_END, ESC_ESC] = [0xc0, 0xdb, 0xdc, 0xdd];
const OP = {memEnd: 0x06, sync: 0x08, readReg: 0x0a, deflBegin: 0x10, deflData: 0x11, md5: 0x13, security: 0x14};
const SPI_W0 = new Set([0x60002058, 0x60003058]); // ESP32-S3; ESP32-C5 and -C6

export interface FakeOptions {
    chipId: number;
    /** The flash chip's size byte: 0x16 = 4 MB, 0x17 = 8 MB, 0x18 = 16 MB */
    sizeId: number;
    /** What it says over USB after a normal restart */
    boot?: string;
    vid?: number;
    /** Flips a bit of the first byte written here */
    badByteAt?: number;
}

export class FakeBoard {
    flash: Uint8Array;
    writes: {offset: number; size: number}[] = [];
    bauds: number[] = [];
    resets = 0;
    readable: ReadableStream<Uint8Array> | null = null;
    writable: WritableStream<Uint8Array> | null = null;
    private out: ReadableStreamDefaultController<Uint8Array> | null = null;
    private packet: number[] | null = null;
    private escaping = false;
    private rts = false;
    private image: {offset: number; size: number; chunks: Uint8Array[]} | null = null;

    private o: FakeOptions;

    constructor(o: FakeOptions) {
        this.o = o;
        this.flash = new Uint8Array(1 << o.sizeId).fill(0xff);
    }
    get port(): SerialPort {
        return this as unknown as SerialPort;
    }
    getInfo() {
        return {usbVendorId: this.o.vid ?? 0x303a, usbProductId: 0x1001};
    }
    async open({baudRate}: {baudRate: number}) {
        if (this.readable) throw new Error("The port is already open.");
        this.bauds.push(baudRate);
        this.readable = new ReadableStream({
            start: (c) => {
                this.out = c;
            },
            cancel: () => {
                this.out = null;
            },
        });
        this.writable = new WritableStream({write: (d) => this.receive(d)});
    }
    async close() {
        if (this.readable?.locked || this.writable?.locked) throw new Error("The port is locked.");
        this.readable = null;
        this.writable = null;
        this.out = null;
    }
    async setSignals(s: {requestToSend?: boolean}) {
        if (s.requestToSend === undefined) return;
        if (this.rts && !s.requestToSend) {
            this.resets++;
            if (this.writes.length && this.o.boot) this.out?.enqueue(Uint8Array.from(this.o.boot, (c) => c.charCodeAt(0)));
        }
        this.rts = s.requestToSend;
    }

    private receive(bytes: Uint8Array) {
        for (const b of bytes) {
            if (b === END) {
                if (this.packet?.length) this.command(Uint8Array.from(this.packet));
                this.packet = this.packet?.length ? null : [];
            } else if (this.packet) {
                if (b === ESC) this.escaping = true;
                else {
                    this.packet.push(this.escaping ? (b === ESC_END ? END : ESC) : b);
                    this.escaping = false;
                }
            }
        }
    }
    private send(data: Uint8Array | number[]) {
        const slip = [END];
        for (const b of data) {
            if (b === END) slip.push(ESC, ESC_END);
            else if (b === ESC) slip.push(ESC, ESC_ESC);
            else slip.push(b);
        }
        this.out?.enqueue(Uint8Array.from([...slip, END]));
    }
    private reply(op: number, value = 0, data: Uint8Array | number[] = []) {
        const head = new DataView(new ArrayBuffer(8));
        head.setUint8(0, 1);
        head.setUint8(1, op);
        head.setUint16(2, data.length + 2, true);
        head.setUint32(4, value, true);
        this.send([...new Uint8Array(head.buffer), ...data, 0, 0]);
    }
    private command(p: Uint8Array) {
        const op = p[1];
        const body = p.slice(8);
        const u32 = (at: number) => new DataView(body.buffer).getUint32(at, true);
        switch (op) {
            case OP.sync:
                for (let i = 0; i < 8; i++) this.reply(op, 0x20120707);
                break;
            case OP.readReg:
                this.reply(op, SPI_W0.has(u32(0)) ? (this.o.sizeId << 16) | 0x4020 : 0);
                break;
            case OP.security: {
                const info = new Uint8Array(20);
                info[12] = this.o.chipId;
                this.reply(op, 0, info);
                break;
            }
            case OP.memEnd:
                this.reply(op);
                this.send([...Buffer.from("OHAI")]); // the stub runs
                break;
            case OP.deflBegin:
                this.image = {size: u32(0), offset: u32(12), chunks: []};
                this.writes.push({offset: u32(12), size: u32(0)});
                this.reply(op);
                break;
            case OP.deflData:
                this.image?.chunks.push(body.slice(16, 16 + u32(0)));
                this.reply(op);
                break;
            case OP.md5: {
                if (this.image) {
                    const data = inflateSync(Buffer.concat(this.image.chunks));
                    if (data.length !== this.image.size) throw new Error("The compressed image isn't the size it said");
                    this.flash.set(data, this.image.offset);
                    if (this.image.offset === this.o.badByteAt) this.flash[this.image.offset] ^= 1;
                    this.image = null;
                }
                this.reply(
                    op,
                    0,
                    createHash("md5")
                        .update(this.flash.subarray(u32(0), u32(0) + u32(4)))
                        .digest(),
                );
                break;
            }
            default:
                this.reply(op);
        }
    }
}
