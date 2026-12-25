# Zigbee Sniffer

[![Open your Home Assistant instance and show the add add-on repository dialog with this repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fhome-controls%2Fzigbee-sniffer)

**Find out what's really going on in your Zigbee network.**

Why did that light take three seconds to respond? Which device keeps dropping off? Is the
neighbour's network crowding yours? Zigbee Sniffer answers questions like these by *listening*. Put
one or more small ESP32 radios around your home and it hears every message your devices send, then
turns that into plain answers in Home Assistant.

It only listens. It never transmits, so it can't disturb your network.

![Zigbee Sniffer: what the sniffers heard, with findings and recent events](docs/screenshots/overview.png)

## What it tells you

- **Which devices need attention, and why**: messages that had to be resent, devices that keep
  rejoining, routes that break, weak links, devices that went quiet.
- **Signal history for every device**, at every sniffer, so you can see when something got worse.
- **How messages travel** through your mesh: who relays for whom, and which links are lopsided.
- **A live view** of what's on the air, fully decoded, and hourly captures you can open in
  Wireshark.
- **A map** of who hears whom, and floor plans with an estimate of your Zigbee coverage.
- **Home Assistant sensors** for sniffer status and each device's health, so you can automate on them.

| A device's story | Live, decoded |
| --- | --- |
| ![One device: signal, findings, neighbours](docs/screenshots/device.png) | ![Live frames](docs/screenshots/live.png) |

| Every device | The mesh |
| --- | --- |
| ![All devices with signal and findings](docs/screenshots/devices.png) | ![Who hears whom](docs/screenshots/mesh.png) |

## What you need

- Home Assistant OS or Supervised, with **Zigbee2MQTT** (it reads device names from it)
- At least one sniffer. Either:
  - **On Wi-Fi:** a Seeed **XIAO ESP32C6** (the radio) wired to an **ESP32-S3** board (the Wi-Fi
    bridge), powered from any USB charger, or
  - **On USB:** a Seeed **XIAO ESP32C5** plugged straight into your Home Assistant machine

More sniffers in different rooms hear more of your home. To put the firmware on them you need a computer
with Chrome or Edge and a USB cable that carries data (some only charge).

## Install

1. **Flash your sniffer from the browser:** plug the board into your computer, open the
   **[flash page](https://home-controls.github.io/zigbee-sniffer/)** in Chrome or Edge, and pick your board. A Wi-Fi
   sniffer is two boards: flash them one at a time, then
   [wire them together](firmware/README.md#wiring-3-wires--power). When the bridge is on your Wi-Fi, the
   page shows the two values you need in step 3.
2. **Add the add-on:** click the **Add repository** button at the top of this page (or add
   `https://github.com/home-controls/zigbee-sniffer` under *Settings → Add-ons → Add-on store → ⋮ →
   Repositories*), then install **Zigbee Sniffer**.
3. **Tell it where your sniffer is:** on the add-on's **Configuration** tab, enter your Wi-Fi sniffer's
   `sniffer_host` and `update_token` from the flash page (or add your USB sniffer under
   `usb_sniffers`), set your Zigbee channel, and start it.

![The flash page: pick the board, enter its Wi-Fi settings, flash it](docs/screenshots/flash.png)

Findings start right away. Give it about 12 hours to learn each device's normal signal, so it can
also tell you when one gets weaker than usual.

## Questions

**Can it break my network?** No. The radios only receive.

**Does it need my network key?** It reads the key from Zigbee2MQTT on your own machine so it can
decode messages. The key never leaves your Home Assistant.

**Is my Wi-Fi password safe on the flash page?** It goes from the page straight to the board over USB. It
isn't sent anywhere else or saved.

**How do I update a sniffer later?** From the add-on's Sniffer page, over Wi-Fi or the USB cable, without
unplugging anything. See [Firmware updates](zigbee_sniffer/DOCS.md#firmware-updates).

**How many sniffers do I need?** One is enough to start. Each one only hears its corner of the home,
so add more where devices give you trouble.

**Where's the full guide?** In [the add-on's documentation](zigbee_sniffer/DOCS.md), which Home
Assistant also shows on the add-on's page.

## The Home Controls family

Zigbee Sniffer is one of the Home Controls apps, which share one look. It works with:

| | |
| --- | --- |
| [Zigbee Studio](https://github.com/home-controls/zigbee-studio) | A fast page for Zigbee2MQTT; shows the Sniffer's findings next to each device |
| **Zigbee Sniffer** | This one: listen to your network |
| [Stick Bridge](https://github.com/home-controls/stick-bridge) | Put your Zigbee coordinator (or another radio stick) on Ethernet, wherever reception is best |

## For developers

How it works inside (the protocol, merging several sniffers, the coverage model, the API), and how
to run it against simulated sniffers: [`zigbee_sniffer/README.md`](zigbee_sniffer/README.md) and
[`zigbee_sniffer/dev/README.md`](zigbee_sniffer/dev/README.md). The shared look comes from
[Home Controls UI](https://github.com/home-controls/home-controls-ui). How the code is formatted and
checked, and what CI runs: [`docs/CODE_STYLE.md`](docs/CODE_STYLE.md).

## How releases are made

Changes go out as release candidates first (`1.1.0-rc1`), on any day, and then as a release. To try the candidates in
Home Assistant, add `https://github.com/home-controls/zigbee-sniffer#prerelease` as a repository: the add-on
shows as **Zigbee Sniffer (pre-releases)**. Home Assistant treats it as a different add-on with its own data, so stop the
normal one while you try it.

Every release is built by GitHub Actions from a tagged commit in this repository: the tests run, the
firmware for every board is built, then the add-on image (with the radio firmware inside) is built for
each architecture and published to GitHub's container registry. The image and the firmware files each
come with a signed record of how and from which commit they were built. The
[release page](https://github.com/home-controls/zigbee-sniffer/releases) has the firmware with a
`SHA256SUMS` file, and the flash page is published with the same build. To check a download yourself, with
the [GitHub CLI](https://cli.github.com/):

```
gh attestation verify zigbee_sniffer_radio-<version>-c6.bin --repo home-controls/zigbee-sniffer
gh attestation verify zigbee_sniffer_bridge-<version>-devkitc.bin --repo home-controls/zigbee-sniffer
gh attestation verify oci://ghcr.io/home-controls/amd64-zigbee-sniffer:<version> --repo home-controls/zigbee-sniffer
```

## License

MIT, see [LICENSE](LICENSE). Zigbee and the Zigbee logo are trademarks of the Connectivity Standards
Alliance; this project is not affiliated with or endorsed by it.
