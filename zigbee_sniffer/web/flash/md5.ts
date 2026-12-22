// MD5, only because the chip's flasher can report an MD5 of what is in its flash: after each write the
// page compares the two. (The browser's own crypto has no MD5. Files are checked with SHA-256 before.)

const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
const K = Uint32Array.from({length: 64}, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32));

export function md5(data: Uint8Array): string {
    const padded = new Uint8Array(((data.length + 8) >> 6) * 64 + 64);
    padded.set(data);
    padded[data.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, (data.length << 3) >>> 0, true);
    view.setUint32(padded.length - 4, Math.floor(data.length / 2 ** 29), true);

    const state = Uint32Array.of(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    const words = new Uint32Array(16);
    for (let at = 0; at < padded.length; at += 64) {
        for (let i = 0; i < 16; i++) words[i] = view.getUint32(at + i * 4, true);
        let [a, b, c, d] = state;
        for (let i = 0; i < 64; i++) {
            const round = i >> 4;
            const [f, g] =
                round === 0
                    ? [(b & c) | (~b & d), i]
                    : round === 1
                      ? [(d & b) | (~d & c), (5 * i + 1) & 15]
                      : round === 2
                        ? [b ^ c ^ d, (3 * i + 5) & 15]
                        : [c ^ (b | ~d), (7 * i) & 15];
            const sum = (a + f + K[i] + words[g]) >>> 0;
            const by = S[round * 4 + (i & 3)];
            a = d;
            d = c;
            c = b;
            b = (b + ((sum << by) | (sum >>> (32 - by)))) >>> 0;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
    }
    return [...new Uint8Array(state.buffer)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
