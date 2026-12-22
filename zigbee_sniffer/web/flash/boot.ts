// What a board says over USB after it starts, so the page can tell the new firmware runs, and for a bridge
// whether it got on the Wi-Fi and at which address. The bridge and the wired radio print a log; the USB
// radio sends framed messages only (firmware/protocol/sniffer_proto.h).

import type {Board} from "./boards";

export interface Boot {
    running: boolean;
    ip?: string;
    host?: string;
    /** Why the bridge couldn't join (the latest reason), in words */
    wifi?: string;
}

/** The start of a frame, a status and a boot message, read as Latin-1 */
const USB_MESSAGES = ["\xa5Z\x01", "\xa5Z\x02", "\xa5Z\x05"];
const WRONG_PASSWORD = new Set([2, 14, 15, 202, 204]);
const NOT_FOUND = new Set([201, 212]);

export function wifiReason(reason: number): string {
    if (WRONG_PASSWORD.has(reason)) return "the password looks wrong";
    if (NOT_FOUND.has(reason)) return "it can't find that network (it only sees 2.4 GHz)";
    if (reason === 210 || reason === 211) return "that network's security isn't supported (it needs WPA2 or WPA3)";
    return `reason ${reason}`;
}

export function readBoot(board: Board, log: string): Boot {
    if (board.id === "c5usb") return {running: USB_MESSAGES.some((m) => log.includes(m))};
    if (!board.bridge) return {running: /Zigbee sniffer radio \d|channel \d+: \d+ frames/.test(log)};
    const up = [...log.matchAll(/Wi-Fi up: ([\d.]+) \(([\w.-]+)\)/g)].pop();
    const down = [...log.matchAll(/Wi-Fi not joined: reason (\d+)/g)].pop();
    return {
        running: /Zigbee sniffer bridge \d/.test(log) || !!up || !!down,
        ip: up?.[1],
        host: up?.[2],
        wifi: !up && down ? wifiReason(Number(down[1])) : undefined,
    };
}

/** Is there anything left to wait for? */
export const bootDone = (board: Board, b: Boot) => (board.bridge ? !!b.ip : b.running);
