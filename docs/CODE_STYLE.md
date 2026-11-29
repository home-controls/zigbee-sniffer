<!-- The sections down to "This repository" are the same in every Home Controls repository (control4-studio,
control4-z2m, home-controls-ui, stick-bridge, zigbee-sniffer, zigbee-studio): change them in all six together. -->

# Code style

How code is written and checked here. CI enforces everything a tool can check; the rest is for review.

## Formatting and lint

The configuration files are the source of truth, and they are the same in every Home Controls repository except for
the list of files each one covers:

| Files | Tool | Config | Check | Fix |
| --- | --- | --- | --- | --- |
| TypeScript, JavaScript, CSS, JSON | [Biome](https://biomejs.dev) | `biome.json` | `npm run lint` | `npm run format` |
| Python | [Ruff](https://docs.astral.sh/ruff/) | `ruff.toml` | `ruff check . && ruff format --check .` | `ruff check --fix . && ruff format .` |
| everything else | your editor | `.editorconfig` | review | |

- 4-space indent (2 for JSON, YAML and Markdown), lines up to 160 characters, LF line endings, a final newline.
- TypeScript and JavaScript: double quotes, semicolons, trailing commas, no spaces inside braces
  (`import {a, b} from "./x";`), arrow functions keep their parentheses (`(x) => x`), `import type` for types, `const`
  unless reassigned. Biome sorts imports: Node built-ins, then packages, then relative imports.
- Biome's recommended rules, with two deliberate exceptions everywhere: hex object keys stay hex (`0x0a: 3`, protocol
  tables read like the wire) and `String.raw` stays where it was written. Tests may export helpers other tests use, and
  may name a property `then` (a test language can have one).
- Python: Ruff's formatter (double quotes), and the rule sets `ruff.toml` lists: pycodestyle, Pyflakes, import order,
  pep8-naming, pyupgrade, bugbear, simplify, comprehensions, Ruff's own, Pylint's errors and async pitfalls. Target
  Python 3.12.
- A suppression names its rule and says why, and is used only where the rule is wrong for that line:
  `// biome-ignore lint/suspicious/noExplicitAny: compiled herdsman`, `# noqa: N802 - aiohttp's handler name`.
  `// biome-ignore format: <why>` keeps a table in rows.
- Generated and copied files are not linted: build output that is committed, and `web/src/kit/` (the Home Controls UI
  kit, copied in by its sync tool and checked by its own `check.mjs`). Change the source, then rebuild or resync.

Run the Python tools at the version CI pins (`.github/ci/requirements.txt`): `uvx ruff@<version> check .`, or install
them into a virtual environment as that file's header says.

## Names

- TypeScript and JavaScript: `camelCase` for functions and variables, `PascalCase` for classes, types and components,
  `UPPER_SNAKE_CASE` for module constants. File names are `kebab-case` (`outlet-dimmer.ts`); a file whose one main
  export is a component or class takes its name instead (`DevicePage.tsx`), and a file with several exports stays
  kebab-case. Biome checks that every name is one or the other.
- Python: `snake_case` for functions, variables and modules, `PascalCase` for classes, `UPPER_SNAKE_CASE` for module
  constants; Ruff checks this. Scripts in `tools/` are `snake_case.py`; Node scripts there are `kebab-case.mjs`.
- Protocol values are written as on the wire: hex for codes and ids (`0xc25c`), names as the protocol spells them
  (with a suppression where that breaks a naming rule).
- npm scripts have the same names everywhere: `lint`, `format`, `typecheck`, `test`, `build`, and `check`, which runs
  them all in CI's order.

## CI

Every repository has the same two workflows, `.github/workflows/ci.yml` (`CI`) and `.github/workflows/release.yml`
(`Release`), written the same way:

- CI runs on every pull request and every push to main; the release workflow calls it before it publishes anything.
- Every action is pinned to a commit with its version in a comment; checkouts don't keep credentials
  (`persist-credentials: false`); the workflow has no permissions and each job asks for only what it needs; a value
  from the event reaches a script through `env:`, never `${{ }}` inside `run:`. zizmor audits all of this.
- Installs use the lockfile and run no install scripts (`npm ci --ignore-scripts`, `pip install --require-hashes`).
- A newer push to a pull request cancels its running check; a push to main or a release's run is never cancelled.
- Jobs run on the organisation's self-hosted runners (label `self-hosted`), except those that need Docker or a
  container (add-on lint, images, firmware). Pull requests from forks and from Dependabot always run on GitHub's hosted
  runners, and so does every release.

The jobs, and the names they report as checks (the names the `main` ruleset requires). A repository has the jobs that
apply to it, in this order:

| Job | Check name | What it checks |
| --- | --- | --- |
| `node` | `Node: lint, types, tests, build` | a Node project at the root: Biome, `tsc`, the tests, the build |
| `web` | `Web page: lint, types, tests, build` | a web page in its own folder (`web/`): the same |
| `python` | `Python: tests` | pytest, with the locked libraries |
| `host-tests` | `C: host tests (ASan + UBSan)` | firmware logic compiled for the host, with sanitizers |
| `firmware` | `Firmware` or `Firmware (<variant>)` | the ESP-IDF build in its pinned container |
| `addon` | `Add-on: lint, base images` | Home Assistant's add-on linter; `base-images.yaml` pins `build.yaml`'s bases by digest |
| `image` | `Image (<arch>)` | the add-on image builds for each architecture and runs |
| `repo` | `Repository: version, lint, workflows, privacy` | the version files agree and the changelog has the version; Ruff; zizmor; the privacy check |

A check name lists only the steps that job has (a page without tests is `Web page: lint, types, build`). When the build
output is committed, the `node` or `web` job ends by checking that the build left the checkout unchanged.

The privacy check (`tools/privacy-check.mjs`) reads its patterns from the `PRIVATE_PATTERNS` secret, or locally from
the file its header names. Pull requests from forks and Dependabot get no secrets, so only there may it skip; it runs
again on the push to main.

Dependabot (`.github/dependabot.yml`) opens weekly, grouped updates for the workflows' actions and Python tools
(`ci: ...`) and for the npm packages (`deps: ...`).

## Commits and pull requests

- One logical change per commit. The subject is one line saying what changed, optionally after an area or a type:
  `SR260: text colour (c4.zr.tc)`, `fix(blueprints): ...`, `ci: ...`, `deps: ...`. The body says why, and what was
  checked.
- A pull request passes CI. A change in behaviour comes with a test that fails without it.
- Nothing personal anywhere: no names of people, rooms or houses, no hostnames, IP addresses or email addresses, in
  code, tests, fixtures, commit messages or PR text.

## This repository

The Zigbee Sniffer Home Assistant add-on, the firmware for its sniffer boards, and the page it serves.

| Path | What it is |
| --- | --- |
| `zigbee_sniffer/` | the add-on: `config.yaml`, `build.yaml` and `base-images.yaml`, `Dockerfile`, `run.sh` |
| `zigbee_sniffer/app/` | the Python app (aiohttp server, decoding, the store, the analysis) |
| `zigbee_sniffer/app/static/` | the built page: **committed build output**, not linted, rebuilt with `npm run build` |
| `zigbee_sniffer/web/` | the page's source (Preact, Vite), its tests (`web/tests/`) and its npm project |
| `zigbee_sniffer/web/src/kit/` | the Home Controls UI kit, copied in by its sync tool and checked at build by `check.mjs` |
| `zigbee_sniffer/tests/` | the Python tests (pytest) |
| `zigbee_sniffer/dev/` | simulated sniffer bridges for running the app on a PC |
| `firmware/` | ESP-IDF projects: `c6-radio` (the radio image), `s3-bridge` (the Wi-Fi bridge), `protocol/`, `tools/` |
| `tools/` | `release_info.py` (versions and changelog), `base_digest.sh` (base image digests), `privacy-check.mjs` |

Biome covers `zigbee_sniffer/web/` (without `src/kit/` and `dist/`) and `tools/`; the npm project is
`zigbee_sniffer/web`, so its scripts point Biome at the repository root (`biome ci ../..`). Ruff covers all the Python:
the app, its tests and dev tools, `tools/` and `firmware/tools/`. The C firmware has no formatter yet.

The CI jobs here are `python`, `web`, `firmware`, `addon`, `image` and `repo`:

- `python` (`Python: tests`): the app's tests with the locked libraries (`requirements.lock`, `tests/requirements.lock`).
- `web` (`Web page: lint, types, tests, build`): Biome, `tsc`, the page's tests, the build, and then that the build left
  the checkout unchanged, because `zigbee_sniffer/app/static/` is committed (the Supervisor builds the add-on image
  without running npm).
- `firmware` (`Firmware (<board>)`): the radio images for the ESP32-C6 and the ESP32-C5 over USB, which the release puts
  into the add-on image, and the Wi-Fi bridge for both boards (compiled only: its Wi-Fi settings go into each user's own
  build). There is no `host-tests` job: no firmware logic is compiled for the host yet.
- `addon` (`Add-on: lint, base images`): Home Assistant's add-on linter, and `base-images.yaml` pins `build.yaml`'s base
  images by digest.
- `image` (`Image (<arch>)`): the add-on image builds for amd64 and aarch64, and the Python tests pass inside it.
- `repo` (`Repository: version, lint, workflows, privacy`): `tools/release_info.py`, Ruff, zizmor, the privacy check
  (patterns locally in `~/.config/zigbee-sniffer/private-patterns.txt`).

main takes changes only through pull requests that pass CI (the `main` ruleset). The one exception is the release
workflow: on a `v<version>` tag it moves main to the tag with the release deploy key, the ruleset's only bypass, kept
as a secret of the `release` environment, which only `v*` tags can use.

Run the checks locally:

```
cd zigbee_sniffer/web && npm ci && npm run check       # Biome, tsc, the page's tests, the build (-> app/static)
cd zigbee_sniffer && pip install --require-hashes -r requirements.lock -r tests/requirements.lock && python -m pytest -q
uvx ruff@<version> check . && uvx ruff@<version> format --check .
uvx zizmor@<version> --persona regular --min-severity medium .github/workflows
node tools/privacy-check.mjs
```

With [uv](https://docs.astral.sh/uv/) and no local Python, the tests run from `zigbee_sniffer/` as
`uv run --python 3.12 --with-requirements requirements.lock --with-requirements tests/requirements.lock python -m pytest -q`.
After `npm run build`, commit `zigbee_sniffer/app/static/` with the source change. The firmware builds need ESP-IDF
(the version in `ci.yml`); `firmware/README.md` says how.
