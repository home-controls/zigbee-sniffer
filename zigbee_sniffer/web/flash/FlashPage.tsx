// The flash page: pick the board, for a bridge enter the Wi-Fi settings, flash it over USB from the browser,
// then see it start (and for a bridge, the address to put in the add-on).

import type {ComponentChildren} from "preact";
import {useEffect, useRef, useState} from "preact/hooks";
import {Icon} from "../src/kit/icons";
import {Brand, ThemeButton} from "../src/kit/shell";
import {Toasts, toast} from "../src/kit/toast";
import {Card, copyText, Ext, Field, Seg} from "../src/kit/ui";
import {BOARDS, type Board, type BoardId, type Build, randomToken, type Settings, settingsProblem} from "./boards";
import type {Boot} from "./boot";
import {loadImages, restartAndListen, settingsImage, writeBoard} from "./device";

const REPO = "https://github.com/home-controls/zigbee-sniffer";
const START_MS = 15_000;
const WIFI_MS = 45_000;

type Mode = "all" | "settings";
type Run =
    | {state: "idle"}
    | {state: "busy"; step: string; progress?: number}
    | {state: "done"; board: Board; boot: Boot; token: string}
    | {state: "failed"; error: string};

const Note = ({tone, children}: {tone?: "ok" | "warn"; children: ComponentChildren}) => (
    <p class={`note ${tone || ""}`}>
        <Icon name={tone === "ok" ? "check" : tone === "warn" ? "alert" : "info"} size={16} />
        <span>{children}</span>
    </p>
);

export function FlashPage() {
    const [boardId, setBoardId] = useState<BoardId>("c5usb");
    const [builds, setBuilds] = useState<Partial<Record<BoardId, Build | null>>>({});
    const [mode, setMode] = useState<Mode>("all");
    const [settings, setSettings] = useState<Settings>(() => ({ssid: "", password: "", token: randomToken()}));
    const [showPassword, setShowPassword] = useState(false);
    const [run, setRun] = useState<Run>({state: "idle"});
    const [log, setLog] = useState("");
    const logBox = useRef<HTMLPreElement>(null);

    useEffect(() => {
        for (const b of BOARDS) {
            fetch(`firmware/${b.id}/build.json`, {cache: "no-cache"})
                .then((r) => (r.ok ? r.json() : null))
                .catch(() => null)
                .then((build) => setBuilds((all) => ({...all, [b.id]: build})));
        }
    }, []);
    useEffect(() => {
        logBox.current?.scrollTo(0, logBox.current.scrollHeight);
    }, [log]);

    const board = BOARDS.find((b) => b.id === boardId) as Board;
    const build = builds[boardId];
    const busy = run.state === "busy";
    const supported = "serial" in navigator;
    const problem = board.bridge ? settingsProblem(settings) : "";
    const pick = (id: BoardId) => {
        if (busy) return;
        setBoardId(id);
        setRun({state: "idle"});
    };
    const set = (k: keyof Settings) => (e: Event) => setSettings({...settings, [k]: (e.target as HTMLInputElement).value});

    const flash = async () => {
        if (!build || problem || busy) return;
        const addLog = (s: string) => setLog((all) => (all + s).slice(-40_000));
        let port: SerialPort;
        try {
            port = await navigator.serial.requestPort(); // first: the browser wants it straight from the click
        } catch {
            return; // closed without picking one
        }
        setLog("");
        setRun({state: "busy", step: "Getting the firmware…"});
        try {
            const images = board.bridge && mode === "settings" ? [] : await loadImages(build);
            if (board.bridge) images.push(settingsImage(build, settings));
            await writeBoard(port, board, build, images, {
                log: addLog,
                step: (step) => setRun({state: "busy", step}),
                progress: (progress) => setRun({state: "busy", step: "Writing…", progress}),
            });
        } catch (e: any) {
            setRun({state: "failed", error: e?.message || String(e)});
            return;
        }
        setRun({state: "busy", step: board.bridge ? "Written and checked. Restarting, then joining your Wi-Fi…" : "Written and checked. Restarting…"});
        const boot = await restartAndListen(port, board, board.bridge ? WIFI_MS : START_MS, {
            log: addLog,
            boot: (b) => b.wifi && setRun({state: "busy", step: `The bridge can't join the Wi-Fi yet: ${b.wifi}. Still trying…`}),
        }).catch((): Boot => ({running: false}));
        setRun({state: "done", board, boot, token: settings.token});
    };

    return (
        <div class="shell app-sniffer">
            <header class="top">
                <Brand app="sniffer" />
                <div class="top-right">
                    <ThemeButton />
                </div>
            </header>
            <main>
                <div class="page flash-page">
                    <div class="page-head">
                        <div>
                            <h1>Flash a sniffer board</h1>
                            <p class="lede">Put the Zigbee Sniffer firmware on a board plugged into this computer. Nothing to install.</p>
                        </div>
                    </div>
                    {!supported && (
                        <Note tone="warn">
                            {window.isSecureContext
                                ? "This browser can't reach USB boards. Open this page in Chrome or Edge on a computer."
                                : "The browser only allows USB access on a secure (https) page. Open this page over https."}
                        </Note>
                    )}

                    <Card title="1. Your board">
                        <div class="board-list" role="radiogroup" aria-label="Board">
                            {BOARDS.map((b) => (
                                <label class={`board ${b.id === boardId ? "on" : ""}`}>
                                    <input type="radio" name="board" checked={b.id === boardId} disabled={busy} onChange={() => pick(b.id)} />
                                    <Icon name={b.bridge ? "router" : "antenna"} size={22} />
                                    <span>
                                        <b>{b.name}</b>
                                        <small>{b.role}</small>
                                    </span>
                                    <span class="mono t-small muted">
                                        {builds[b.id]?.version.split("+")[0] ?? (builds[b.id] === null ? "not available" : "")}
                                    </span>
                                </label>
                            ))}
                        </div>
                        <BoardHelp board={board} />
                    </Card>

                    {board.bridge && (
                        <Card title="2. Its settings">
                            <div class="form-grid two">
                                <Field label="Wi-Fi name (2.4 GHz)">
                                    <input type="text" value={settings.ssid} onInput={set("ssid")} disabled={busy} autocomplete="off" spellcheck={false} />
                                </Field>
                                <Field label="Wi-Fi password">
                                    <input
                                        {...(showPassword ? {type: "text" as const} : {type: "password" as const})}
                                        value={settings.password}
                                        onInput={set("password")}
                                        disabled={busy}
                                        autocomplete="off"
                                        spellcheck={false}
                                    />
                                </Field>
                                <div class="wide">
                                    <Field
                                        label="Update token"
                                        help="Lets the add-on update this bridge over Wi-Fi. Put the same one in the add-on's update_token. If you already have a bridge, use its token."
                                    >
                                        <input
                                            type="text"
                                            class="mono"
                                            value={settings.token}
                                            onInput={set("token")}
                                            disabled={busy}
                                            autocomplete="off"
                                            spellcheck={false}
                                        />
                                    </Field>
                                </div>
                            </div>
                            <label class="check-line">
                                <input type="checkbox" checked={showPassword} onChange={() => setShowPassword(!showPassword)} /> Show the password
                            </label>
                            <p class="muted small">These go from this page straight to the board over USB. They aren't sent anywhere else or saved.</p>
                        </Card>
                    )}

                    <Card title={`${board.bridge ? 3 : 2}. Flash it`}>
                        {board.bridge && (
                            <Seg<Mode>
                                label="What to write"
                                value={mode}
                                onChange={(m) => !busy && setMode(m)}
                                options={[
                                    {v: "all", label: "Firmware and settings"},
                                    {v: "settings", label: "Only new settings"},
                                ]}
                            />
                        )}
                        {board.bridge && mode === "settings" && (
                            <p class="muted small">For a bridge that already has firmware 0.4.0 or newer from this page.</p>
                        )}
                        {build === null && <Note tone="warn">This page has no firmware for this board.</Note>}
                        <div class="toolbar">
                            <button type="button" class="btn primary" disabled={!supported || !build || !!problem || busy} onClick={flash}>
                                <Icon name="usb" size={16} /> Choose the port and flash
                            </button>
                            {problem && <span class="muted small">{problem}</span>}
                        </div>
                        <div aria-live="polite">
                            {run.state === "busy" && (
                                <>
                                    <p class="flash-step">
                                        <span class="spin" /> {run.step}
                                    </p>
                                    {run.progress !== undefined && (
                                        <div class="progress-wrap">
                                            <div class="progress">
                                                <i style={{width: `${Math.round(run.progress * 100)}%`}} />
                                            </div>
                                            <span class="mono t-small">{Math.round(run.progress * 100)}%</span>
                                        </div>
                                    )}
                                    <p class="muted small">Leave the cable in and this tab open.</p>
                                </>
                            )}
                            {run.state === "failed" && <Failed error={run.error} />}
                            {run.state === "done" && <Done {...run} />}
                        </div>
                        {log && (
                            <details class="flash-log">
                                <summary>Details</summary>
                                <pre ref={logBox}>{log}</pre>
                            </details>
                        )}
                    </Card>
                    <p class="foot">
                        The firmware is built by GitHub from <Ext href={REPO}>this project's source</Ext>. Wiring and everything else:{" "}
                        <Ext href={`${REPO}/blob/main/firmware/README.md`}>the firmware guide</Ext>.
                    </p>
                </div>
            </main>
            <Toasts />
        </div>
    );
}

function BoardHelp({board}: {board: Board}) {
    if (board.id === "c5usb") {
        return <p class="muted small">Connect its antenna, then plug it into this computer. After flashing, it moves to your Home Assistant machine.</p>;
    }
    if (board.id === "c6") {
        return (
            <p class="muted small">
                Connect its antenna: this firmware uses the antenna socket, not the one on the board. If it is already wired to a bridge, unplug the bridge from
                USB first, then plug in only the radio.
            </p>
        );
    }
    return (
        <p class="muted small">
            {board.id === "devkitc" ? "Use the port labelled USB, not UART. " : ""}
            If a radio is wired to it, plug in only the bridge.
        </p>
    );
}

function Failed({error}: {error: string}) {
    return (
        <>
            <Note tone="warn">{error}</Note>
            <p class="small">
                If it couldn't connect: close anything else using the port, then hold <b>BOOT</b>, tap <b>RESET</b> (RST), let go of BOOT, and try again. The
                port may show up under a new name. It is safe to flash again after a failed try.
            </p>
        </>
    );
}

function CopyLine({label, value}: {label: string; value: string}) {
    return (
        <li>
            <span>{label}</span> <code>{value}</code>{" "}
            <button type="button" class="btn small" onClick={async () => toast((await copyText(value)) ? "Copied" : "Couldn't copy it", "info")}>
                <Icon name="copy" size={14} /> Copy
            </button>
        </li>
    );
}

function Done({board, boot, token}: {board: Board; boot: Boot; token: string}) {
    if (!boot.running) {
        return (
            <Note tone="warn">
                The firmware is written and checked, but the board hasn't said anything yet. Tap its <b>RESET</b> (RST) button or plug it in again; it should
                then start.
            </Note>
        );
    }
    if (!board.bridge) {
        return (
            <>
                <Note tone="ok">Done: the radio is running its new firmware.</Note>
                <p class="small">
                    {board.id === "c5usb"
                        ? "Plug it into your Home Assistant machine, add it under usb_sniffers in the add-on's Configuration, and restart the add-on."
                        : "Unplug it, wire it to the bridge, and power the pair from the bridge's USB."}
                </p>
            </>
        );
    }
    if (!boot.ip) {
        return (
            <Note tone="warn">
                The firmware runs, but the bridge isn't on your Wi-Fi: {boot.wifi || "it hasn't said why"}. Check the name and password, pick “Only new
                settings” and flash again.
            </Note>
        );
    }
    return (
        <>
            <Note tone="ok">Done: the bridge is on your Wi-Fi.</Note>
            <p class="small">In the add-on's Configuration, enter:</p>
            <ul class="copy-list">
                <CopyLine label="sniffer_host" value={boot.ip} />
                {token && <CopyLine label="update_token" value={token} />}
            </ul>
            <p class="muted small">
                Its name is {boot.host}. Give it a fixed address in your router so it keeps this one. No radio wired yet? Flash that next: pick its board above.
            </p>
        </>
    );
}
