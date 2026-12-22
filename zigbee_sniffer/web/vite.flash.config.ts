import preact from "@preact/preset-vite";
import {defineConfig} from "vite";

// The browser flash page: a page of its own for GitHub Pages, not part of the add-on (browsers allow USB
// access only on https pages, and Home Assistant is mostly opened over http). The release puts the
// firmware next to it as firmware/<board>/. To try it here, `npm run dev:flash` serves flash/public,
// where firmware/tools/flash_bundle.py can put your own builds.
export default defineConfig({
    root: "flash",
    base: "./",
    plugins: [preact()],
    build: {outDir: "../flash-dist", emptyOutDir: true, target: "es2022"},
    server: {port: 5177},
});
