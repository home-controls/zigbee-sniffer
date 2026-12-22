// The bridge's settings as an ESP-IDF NVS partition image (format version 2), made in the browser and
// written to the board with the firmware, so the Wi-Fi password never leaves this computer. The same
// bytes ESP-IDF's nvs_partition_gen.py makes; tests/nvs.test.ts compares the two.
//
// A partition is 4096-byte pages: a 32-byte header, a bitmap of 2 bits per entry, then 126 entries of
// 32 bytes. An entry is: namespace index, type, span (entries it takes), chunk index, CRC-32, a 16-byte
// key, 8 bytes of data. A string's data is its length and CRC-32, and its bytes fill the next entries.

const PAGE = 4096;
const ENTRY = 32;
const ENTRIES = 126;
const FIRST_ENTRY = 64;
const PAGE_ACTIVE = 0xfffffffe;
const VERSION_2 = 0xfe;
const TYPE_U8 = 0x01;
const TYPE_STR = 0x21;
const NO_CHUNK = 0xff;

const CRC_TABLE = Uint32Array.from({length: 256}, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
    return c >>> 0;
});

/** CRC-32 the way NVS starts it (esp_rom_crc32_le from 0xFFFFFFFF). */
export function nvsCrc(...chunks: Uint8Array[]): number {
    let c = 0;
    for (const chunk of chunks) for (const b of chunk) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
}

/** One namespace of strings as a whole NVS partition of `size` bytes. */
export function nvsImage(namespace: string, values: Record<string, string>, size: number): Uint8Array {
    if (size % PAGE || size < 3 * PAGE) throw new Error(`An NVS partition can't be ${size} bytes`);
    const image = new Uint8Array(size).fill(0xff);
    const view = new DataView(image.buffer);
    const text = new TextEncoder();
    let used = 0;

    const take = (span: number): number => {
        if (used + span > ENTRIES) throw new Error("The settings don't fit in one NVS page");
        const at = FIRST_ENTRY + used * ENTRY;
        for (let n = used; n < used + span; n++) image[ENTRY + (n >> 2)] &= ~(1 << ((n & 3) * 2)); // 0b11 empty, 0b10 written
        used += span;
        return at;
    };
    const entry = (ns: number, type: number, span: number, key: string, fill: (data: number) => void): number => {
        const name = text.encode(key);
        if (!name.length || name.length > 15) throw new Error(`An NVS key can't be "${key}"`);
        const at = take(span);
        image.set([ns, type, span, NO_CHUNK], at);
        image.fill(0, at + 8, at + 24);
        image.set(name, at + 8);
        fill(at + 24);
        view.setUint32(at + 4, nvsCrc(image.subarray(at, at + 4), image.subarray(at + 8, at + ENTRY)), true);
        return at;
    };

    view.setUint32(0, PAGE_ACTIVE, true);
    view.setUint32(4, 0, true); // the first page
    image[8] = VERSION_2;
    view.setUint32(28, nvsCrc(image.subarray(4, 28)), true);

    entry(0, TYPE_U8, 1, namespace, (d) => {
        image[d] = 1; // the index its entries carry
    });
    for (const [key, value] of Object.entries(values)) {
        const bytes = text.encode(`${value}\0`);
        const at = entry(1, TYPE_STR, 1 + Math.ceil(bytes.length / ENTRY), key, (d) => {
            view.setUint16(d, bytes.length, true);
            view.setUint32(d + 4, nvsCrc(bytes), true);
        });
        image.set(bytes, at + ENTRY);
    }
    return image;
}
