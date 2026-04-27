from __future__ import annotations

import concurrent.futures
import ipaddress
from threading import Event

from network_scan.config import ScanConfig
from network_scan.classification_types import ConcernLevel, ConfidenceLevel
from network_scan.discovery import (
    collect_neighbors,
    discover_mdns,
    discover_onvif,
    discover_ssdp,
)
from network_scan.models import DeviceRecord
from network_scan.probes import (
    active_probe,
    enumerate_targets,
    has_observable_evidence,
    reverse_dns,
)
from network_scan.scoring import classify_device
from network_scan.tui import NullObserver, ScanObserver
from network_scan.utils import detect_local_subnet


CONCERN_SORT = {
    ConcernLevel.HIGH: 0,
    ConcernLevel.MEDIUM: 1,
    ConcernLevel.LOW: 2,
    ConcernLevel.INFORMATIONAL: 3,
}

CONFIDENCE_SORT = {
    ConfidenceLevel.HIGH: 0,
    ConfidenceLevel.MEDIUM: 1,
    ConfidenceLevel.LOW: 2,
}


def device_sort_key(device: DeviceRecord) -> tuple[int, int, str, ipaddress.IPv4Address]:
    return (
        CONCERN_SORT[device.concern],
        CONFIDENCE_SORT[device.confidence],
        device.device_family.value,
        ipaddress.ip_address(device.ip),
    )


def has_reportable_risk(device: DeviceRecord) -> bool:
    return bool(
        device.reasons
        or device.evidence_tags
        or device.concern != ConcernLevel.INFORMATIONAL
    )


def resolve_subnet(config: ScanConfig) -> ipaddress.IPv4Network:
    return config.subnet if config.subnet is not None else detect_local_subnet()


def run_scan(
    config: ScanConfig,
    observer: ScanObserver | None = None,
    stop_event: Event | None = None,
) -> tuple[ipaddress.IPv4Network, list[DeviceRecord]]:
    scan_observer = observer or NullObserver()
    cancellation = stop_event or Event()
    subnet = resolve_subnet(config)

    if cancellation.is_set():
        return subnet, []

    scan_observer.on_stage_started("Collecting neighbors", detail="phase 1/4")
    devices = collect_neighbors()
    scan_observer.on_stage_finished(
        "Collecting neighbors", detail=f"{len(devices)} entries"
    )

    if cancellation.is_set():
        return subnet, []

    scan_observer.on_stage_started("Discovering SSDP devices", detail="phase 2/4")
    ssdp_devices = discover_ssdp(
        subnet, config.timeout, include_descriptions=not config.no_active
    )
    scan_observer.on_stage_finished(
        "Discovering SSDP devices", detail=f"{len(ssdp_devices)} responses"
    )

    scan_observer.on_stage_started("Discovering mDNS services", detail="phase 3/5")
    mdns_devices = discover_mdns(config.timeout)
    scan_observer.on_stage_finished(
        "Discovering mDNS services", detail=f"{len(mdns_devices)} responses"
    )

    scan_observer.on_stage_started("Discovering ONVIF devices", detail="phase 4/5")
    onvif_devices = discover_onvif(config.timeout)
    scan_observer.on_stage_finished(
        "Discovering ONVIF devices", detail=f"{len(onvif_devices)} candidates"
    )

    if cancellation.is_set():
        return subnet, []

    for source in (ssdp_devices, mdns_devices, onvif_devices):
        for ip, device in source.items():
            if ipaddress.ip_address(ip) in subnet:
                devices.setdefault(ip, DeviceRecord(ip=ip)).merge(device)

    if not config.no_active:
        targets = enumerate_targets(subnet, devices.keys())
        scan_observer.on_stage_started(
            "Actively probing hosts", total=len(targets), detail="phase 5/5"
        )
        completed = 0
        pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, config.concurrency)
        )
        futures: dict[concurrent.futures.Future[DeviceRecord], str] = {}
        interrupted = False
        try:
            futures = {
                pool.submit(active_probe, ip, config.timeout, cancellation): ip
                for ip in targets
            }
            for future in concurrent.futures.as_completed(futures):
                if cancellation.is_set():
                    break
                device = future.result()
                if has_observable_evidence(device):
                    devices.setdefault(device.ip, DeviceRecord(ip=device.ip)).merge(
                        device
                    )
                completed += 1
                scan_observer.on_stage_progress(
                    "Actively probing hosts",
                    completed=completed,
                    total=len(targets),
                    detail="phase 5/5",
                )
        except KeyboardInterrupt:
            interrupted = True
            cancellation.set()
            raise
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            if interrupted:
                for future in futures:
                    future.cancel()
        scan_observer.on_stage_finished(
            "Actively probing hosts", detail=f"{len(devices)} observed"
        )
    else:
        scan_observer.on_stage_started(
            "Resolving hostnames", total=len(devices), detail="phase 5/5"
        )
        completed = 0
        for ip, device in devices.items():
            if cancellation.is_set():
                break
            if not device.hostname:
                device.hostname = reverse_dns(ip)
            completed += 1
            scan_observer.on_stage_progress(
                "Resolving hostnames",
                completed=completed,
                total=len(devices),
                detail="phase 5/5",
            )
        scan_observer.on_stage_finished("Resolving hostnames", detail="done")

    results = [
        device
        for ip, device in sorted(
            devices.items(), key=lambda item: ipaddress.ip_address(item[0])
        )
        if ipaddress.ip_address(ip) in subnet
        and not ipaddress.ip_address(ip).is_multicast
        and ipaddress.ip_address(ip) != subnet.network_address
        and ipaddress.ip_address(ip) != subnet.broadcast_address
    ]
    for device in results:
        classify_device(device)
    results = [device for device in results if has_reportable_risk(device)]
    results.sort(key=device_sort_key)
    return subnet, results
