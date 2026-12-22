// The boards the page can flash, and the checks before anything is written. The images are built by the
// release and described by firmware/<id>/build.json (firmware/tools/flash_bundle.py writes it).

export type BoardId = "devkitc" | "supermini" | "c6" | "c5usb";

export interface Board {
    id: BoardId;
    name: string;
    role: string;
    /** esptool-js's name for the chip */
    chip: string;
    project: string;
    bridge: boolean;
    /** The two bridge boards share a chip: their flash sizes tell them apart. */
    exactFlash: boolean;
}

const RADIO = "zigbee_sniffer_radio";
const BRIDGE = "zigbee_sniffer_bridge";

export const BOARDS: Board[] = [
    {id: "c5usb", name: "XIAO ESP32C5", role: "Radio on USB, plugged into Home Assistant", chip: "ESP32-C5", project: RADIO, bridge: false, exactFlash: false},
    {id: "c6", name: "XIAO ESP32C6", role: "Radio, wired to a Wi-Fi bridge", chip: "ESP32-C6", project: RADIO, bridge: false, exactFlash: false},
    {id: "devkitc", name: "ESP32-S3-DevKitC-1 N16R8", role: "Wi-Fi bridge (recommended)", chip: "ESP32-S3", project: BRIDGE, bridge: true, exactFlash: true},
    {
        id: "supermini",
        name: "ESP32-S3 Super Mini",
        role: "Wi-Fi bridge, small, weak antenna",
        chip: "ESP32-S3",
        project: BRIDGE,
        bridge: true,
        exactFlash: true,
    },
];

export interface Part {
    file: string;
    offset: number;
    size: number;
    sha256: string;
}

export interface Build {
    board: string;
    project: string;
    version: string;
    chip: string;
    flash_size: string;
    nvs: {offset: number; size: number} | null;
    parts: Part[];
}

/** Why this board mustn't get this build ("" = fine). */
export function boardProblem(board: Board, build: Build, chip: string, flash: string | undefined): string {
    if (chip !== board.chip) return `This board has an ${chip}. The ${board.name} has an ${board.chip}: pick the right board above, or the right port.`;
    if (!flash) return "The board didn't say how big its flash is. Unplug it, plug it in again and retry.";
    const has = Number.parseInt(flash, 10);
    const needs = Number.parseInt(build.flash_size, 10);
    if (has < needs || (board.exactFlash && has !== needs)) {
        return `This board has ${flash} of flash and the ${board.name} has ${build.flash_size}: it is another board, so nothing was written.`;
    }
    return "";
}

export interface Settings {
    ssid: string;
    password: string;
    token: string;
}

const bytes = (s: string) => new TextEncoder().encode(s).length;

/** What is wrong with the bridge's settings ("" = fine). The limits are Wi-Fi's and the firmware's. */
export function settingsProblem(s: Settings): string {
    if (!s.ssid) return "Enter your Wi-Fi network's name.";
    if (bytes(s.ssid) > 32) return "A Wi-Fi name has at most 32 bytes.";
    const n = bytes(s.password);
    if (n > 0 && n < 8) return "A Wi-Fi password has at least 8 characters (leave it empty for an open network).";
    if (n > 64 || (n === 64 && !/^[0-9a-f]{64}$/i.test(s.password))) return "A Wi-Fi password has at most 63 characters.";
    if (!/^[\x21-\x7e]{0,79}$/.test(s.token)) return "The update token is up to 79 letters, digits or symbols, without spaces.";
    return "";
}

export function randomToken(): string {
    return [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
