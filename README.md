# LAN Camera / Suspicious Device Scanner

This project is a uv-managed Python CLI for scanning a local network, such as an AirBNB Wi‑Fi, to inventory nearby devices and highlight ones that look like cameras, NVRs, or unusual IoT equipment.

It is deliberately defensive and bounded:

- local subnet only by default
- no credential guessing
- no default-password checks
- no exploit checks
- no stream access or snapshot scraping
- short timeouts and small probe surface

## What changed

The scanner is now structured as a proper Python package under `src/network_scan/` rather than a single monolithic file.

It also includes a lightweight Rich-based terminal UI that shows:

- scan stage progress
- active host probing progress
- approximate remaining work when totals are known
- a colorized final report by risk level

## Requirements

- Python 3.12+
- `uv`
- macOS or Linux recommended

## Install / run with uv

Create and sync the project environment:

```bash
uv sync
```

Run the scanner:

```bash
uv run network-scan
uv run network-scan --no-active
uv run network-scan --subnet 192.168.1.0/24 --timeout 1.0 --concurrency 32
uv run network-scan --json report.json --verbose
```

You can also run it as a module:

```bash
uv run python -m network_scan --help
```

For compatibility during migration, a thin wrapper still exists:

```bash
uv run python lan_camera_scan.py
```

### Options

- `--subnet CIDR` override auto-detected local subnet
- `--json PATH` write a JSON report
- `--timeout SECONDS` socket timeout, default `1.0`
- `--concurrency N` thread count for active probes, default `32`
- `--no-active` lower-impact mode: neighbor table plus multicast discovery only, with no HTTP follow-up from SSDP advertisements
- `--allow-large-subnet` permit scanning broader than `/24`
- `--verbose` print raw evidence fields
- `--no-tui` disable Rich progress UI and use plain text output

## Package layout

```text
src/network_scan/
├── cli.py
├── config.py
├── models.py
├── orchestrator.py
├── scoring.py
├── discovery/
├── output/
├── parsers/
├── probes/
└── tui/
```

This keeps scan logic, parsing, probing, output, and terminal presentation separate and easier to maintain.

## What it checks

The scanner combines several low-impact signals:

- existing ARP / neighbor table entries from the OS
- SSDP / UPnP discovery responses
- ONVIF / WS-Discovery responses
- common admin and media ports
- limited HTTP response hints like `Server`, auth realm, and page title
- RTSP `OPTIONS` on common camera/media ports
- hostnames

It then assigns a transparent score and explains the reasons.

## Interpreting results

The classifications are probabilistic, not proof.

- `likely camera/NVR` means several strong indicators lined up, such as ONVIF plus RTSP plus camera-branded metadata
- `possible camera/media device` means there are meaningful hints, but the result still needs human judgment
- `unknown IoT/device` means some weak signals exist, but they are not enough to confidently call it surveillance gear
- `likely benign/known service` means the scanner found little or nothing suspicious

The final Rich report uses color to make this easier to read quickly:

- red for likely camera/NVR findings
- yellow for possible camera/media devices
- cyan for unknown IoT devices
- green for likely benign devices

## Auto-detection note

When you do not pass `--subnet`, the scanner chooses a conservative guessed `/24` based on the current primary IPv4 route. That keeps the default scan bounded, but it can under-scan networks whose real mask is larger. If you know the actual LAN range, pass `--subnet` explicitly.

## Important limits

This only helps with network-visible devices on the same segment.

It can miss hidden cameras that are:

- on cellular uplinks
- powered off
- on a different VLAN
- blocked by AP/client isolation
- recording locally without network services

Always combine this with a physical inspection.

## Safety and legal boundaries

Use this only on networks you are connected to and reasonably authorized to inspect. Keep the scan narrow and defensive. Do not use it to log into devices, retrieve private media, or test vulnerabilities.

## Tests

```bash
uv run python -m unittest discover -s tests
uv run python -m py_compile src/network_scan/*.py
```
