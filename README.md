# LAN Camera / Suspicious Device Scanner

This project is a uv-managed Python CLI for scanning a local network, such as an AirBNB Wi‑Fi, to inventory nearby devices and highlight privacy/security-relevant device families such as cameras, NVRs, routers/admin infrastructure, smart speakers/displays, and unusual management appliances.

It is deliberately defensive and bounded:

- local subnet only by default
- no credential guessing
- no default-password checks
- no exploit checks
- no stream access or snapshot scraping
- short timeouts and small probe surface

## What it classifies now

Current family-oriented output includes categories such as:

- cameras
- smart speakers/displays
- smart doorbells/intercoms
- NVRs/DVRs
- admin infra (servers etc.)

Each device also gets:

- a concern level
- evidence-based reasons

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

### Options

- `--subnet CIDR` override auto-detected local subnet
- `--json PATH` write a JSON report
- `--timeout SECONDS` socket timeout, default `1.0`
- `--concurrency N` thread count for active probes, default `32`
- `--no-active` lower-impact mode: neighbor table plus multicast discovery only, with no HTTP follow-up from SSDP advertisements
- `--allow-large-subnet` permit scanning broader than `/24`
- `--verbose` print raw evidence fields
- `--no-tui` disable Rich progress UI and use plain text output

## What it checks

The scanner combines several low-impact signals:

- existing ARP / neighbor table entries from the OS
- mDNS / DNS-SD service discovery for selected high-value service types
- SSDP / UPnP discovery responses
- ONVIF / WS-Discovery responses
- common admin and media ports
- limited HTTP response hints like `Server`, auth realm, and page title
- RTSP `OPTIONS` on common camera/media ports
- hostnames

It then applies transparent rule-based classification and explains the reasons.

## Interpreting results

The detected families and concern levels are probabilistic, not proof.

The scanner now separates:

- **family**: what kind of device it most likely is
- **concern**: how relevant it is to privacy/security
- **confidence**: diagnostic detail available in verbose/JSON output

Typical concern levels:

- `high concern` for likely surveillance, recording, voice-assistant, or remote-admin style devices
- `medium concern` for network/admin or access-control infrastructure
- `low concern` or `informational` for weaker or more contextual findings

## Auto-detection note

When you do not pass `--subnet`, the scanner chooses a conservative guessed `/24` based on the current primary IPv4 route. That keeps the default scan bounded, but it can under-scan networks whose real mask is larger. If you know the actual LAN range, pass `--subnet` explicitly.

## Important limits

This only helps with network-visible devices on the same segment.

It can miss devices that are:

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

# Formatting

```bash
ruff check

ruff format
```
