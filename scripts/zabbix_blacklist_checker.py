#!/usr/bin/env python3
"""Check an IP address or sender domain against configured DNS blocklists.

The script deliberately uses ``dig`` instead of a Python DNS package so it can
run on a minimal Zabbix agent host without installing packages from PyPI.
Every invocation emits one JSON object, including configuration and DNS errors.
This lets Zabbix distinguish an actual clean result from a failed check.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote


SCHEMA_VERSION = 1
DEFAULT_TIMEOUT_SECONDS = 3
DEFAULT_TRIES = 1
MAX_TIMEOUT_SECONDS = 30
MAX_TRIES = 5
MAX_ZONES = 64

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DNS_ZONE_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$", re.IGNORECASE
)
DNS_STATUS_RE = re.compile(r"status:\s*([A-Z]+)")


DEFAULT_CONFIG: Dict[str, Any] = {
    "resolver": "",
    "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
    "tries": DEFAULT_TRIES,
    "zones": [
        {
            "id": "spamhaus-zen",
            "name": "Spamhaus ZEN",
            "zone": "zen.spamhaus.org",
            "target_types": ["ipv4", "ipv6"],
            "listed_cidrs": ["127.0.0.0/24"],
            "error_cidrs": ["127.255.255.0/24"],
            "error_messages": {
                "127.255.255.252": "Spamhaus rejected query: invalid DNSBL name (127.255.255.252)",
                "127.255.255.254": "Spamhaus rejected query via public/open resolver (127.255.255.254)",
                "127.255.255.255": "Spamhaus rejected query due to excessive query volume (127.255.255.255)",
            },
            "lookup_url": "https://check.spamhaus.org/query/ip/{target}",
            "enabled": True,
        },
        {
            "id": "spamcop-scbl",
            "name": "SpamCop SCBL",
            "zone": "bl.spamcop.net",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://www.spamcop.net/bl.shtml?{target}",
            "enabled": True,
        },
        {
            "id": "0spam-main",
            "name": "0spam Main DNSBL",
            "zone": "bl.0spam.org",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://0spam.org/check?ip={target}",
            "enabled": True,
        },
        {
            "id": "0spam-realtime",
            "name": "0spam Realtime RBL",
            "zone": "rbl.0spam.org",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://0spam.org/check?ip={target}",
            "enabled": True,
        },
        {
            "id": "nosolicitado",
            "name": "NoSolicitado.org",
            "zone": "bl.nosolicitado.org",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://www.nosolicitado.org/",
            "enabled": True,
        },
        {
            "id": "suomispam",
            "name": "Suomispam Reputation",
            "zone": "bl.suomispam.net",
            "target_types": ["ipv4"],
            "listed_cidrs": [
                "127.0.0.2/31",
                "127.0.0.4/31",
                "127.0.0.99/32",
            ],
            "error_cidrs": [],
            "lookup_url": "https://www.suomispam.net/?ip={target}",
            "enabled": True,
        },
        {
            "id": "suomispam-dbl",
            "name": "Suomispam Domain Blocklist",
            "zone": "dbl.suomispam.net",
            "target_types": ["domain"],
            "listed_cidrs": [
                "127.0.0.2/31",
                "127.0.0.4/31",
                "127.0.0.99/32",
            ],
            "error_cidrs": [],
            "lookup_url": "https://www.suomispam.net/?domain={target}",
            "enabled": True,
        },
        {
            "id": "truncate",
            "name": "GBUdb Truncate",
            "zone": "truncate.gbudb.net",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://www.gbudb.com/truncate/",
            "enabled": True,
        },
        {
            "id": "zapbl",
            "name": "ZapBL DNSBL",
            "zone": "dnsbl.zapbl.net",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://zapbl.net/lookup/?ip={target}",
            "enabled": True,
        },
        {
            "id": "calivent",
            "name": "Calivent DNSBL Peru",
            "zone": "dnsbl.calivent.com.pe",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://dnsbl.calivent.com.pe/?ip={target}",
            "enabled": True,
        },
        {
            "id": "mailspike-bl",
            "name": "Mailspike BL",
            "zone": "bl.mailspike.net",
            "target_types": ["ipv4"],
            "listed_cidrs": [
                "127.0.0.2/32",
                "127.0.0.10/32",
                "127.0.0.11/32",
                "127.0.0.12/32",
                "127.0.0.13/32",
            ],
            "error_cidrs": [],
            "lookup_url": "https://mailspike.io/ip_verify/?ip={target}",
            "enabled": True,
        },
        {
            "id": "psbl",
            "name": "PSBL",
            "zone": "psbl.surriel.com",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://psbl.org/listing?ip={target}",
            "enabled": True,
        },
        {
            "id": "fabel-spamsources",
            "name": "Fabel Spamsources",
            "zone": "spamsources.fabel.dk",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "resolver": "8.8.8.8",
            "lookup_url": "https://www.spamsources.fabel.dk/?query={target}",
            "enabled": True,
        },
        {
            "id": "dronebl",
            "name": "DroneBL",
            "zone": "dnsbl.dronebl.org",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.0/24"],
            "error_cidrs": [],
            "lookup_url": "https://dronebl.org/lookup?ip={target}",
            "enabled": True,
        },
        {
            "id": "spfbl",
            "name": "SPFBL DNSBL",
            "zone": "dnsbl.spfbl.net",
            "target_types": ["ipv4", "ipv6", "domain"],
            "listed_cidrs": ["127.0.0.2/31", "127.0.0.4/32"],
            "error_cidrs": [],
            "nodata_is_clean": True,
            "lookup_url": "https://matrix.spfbl.net/en/{target}",
            "enabled": True,
        },
        {
            "id": "anonmails",
            "name": "Anonmails DNSBL",
            "zone": "spam.dnsbl.anonmails.de",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://anonmails.de/dnsbl.php?ip={target}",
            "enabled": True,
        },
        {
            "id": "s5h-all",
            "name": "s5h.net all",
            "zone": "all.s5h.net",
            "target_types": ["ipv4"],
            "listed_cidrs": ["127.0.0.2/32"],
            "error_cidrs": [],
            "lookup_url": "https://www.s5h.net/",
            "enabled": True,
        },
        {
            "id": "spamhaus-dbl",
            "name": "Spamhaus DBL",
            "zone": "dbl.spamhaus.org",
            "target_types": ["domain"],
            "listed_cidrs": ["127.0.1.0/24"],
            "error_cidrs": ["127.255.255.0/24"],
            "error_addresses": ["127.0.1.255"],
            "error_messages": {
                "127.0.1.255": "Spamhaus DBL cannot be queried with an IP address (127.0.1.255)",
                "127.255.255.252": "Spamhaus rejected query: invalid DNSBL name (127.255.255.252)",
                "127.255.255.254": "Spamhaus rejected query via public/open resolver (127.255.255.254)",
                "127.255.255.255": "Spamhaus rejected query due to excessive query volume (127.255.255.255)",
            },
            "lookup_url": "https://check.spamhaus.org/query/domain/{target}",
            "enabled": True,
        },
    ],
}


class ConfigurationError(ValueError):
    """Raised when the local checker configuration is invalid."""


class TargetError(ValueError):
    """Raised when the supplied IP address or domain is invalid."""


@dataclass(frozen=True)
class Zone:
    name: str
    zone: str
    target_types: Tuple[str, ...]
    listed_networks: Tuple[ipaddress.IPv4Network, ...]
    error_networks: Tuple[ipaddress.IPv4Network, ...]
    error_addresses: Tuple[ipaddress.IPv4Address, ...]
    lookup_url: str
    nonlisted_networks: Tuple[ipaddress.IPv4Network, ...] = ()
    nodata_is_clean: bool = False
    resolver: str = ""
    error_messages: Tuple[Tuple[ipaddress.IPv4Address, str], ...] = ()


@dataclass(frozen=True)
class RuntimeConfig:
    resolver: str
    timeout_seconds: int
    tries: int
    zones: Tuple[Zone, ...]
    targets: Tuple["MonitoredTarget", ...]


@dataclass(frozen=True)
class MonitoredTarget:
    target: str
    target_type: str


def _require_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigurationError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigurationError(
            f"{name} must be between {minimum} and {maximum}"
        )
    return value


def _parse_resolver(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigurationError(f"{name} must be a string")
    resolver = value.strip()
    if resolver and not DNS_ZONE_RE.fullmatch(resolver):
        try:
            ipaddress.ip_address(resolver)
        except ValueError as exc:
            raise ConfigurationError(
                f"{name} is not a valid IP address or hostname"
            ) from exc
    return resolver


def _parse_ipv4_networks(values: Any, name: str) -> Tuple[ipaddress.IPv4Network, ...]:
    if not isinstance(values, list):
        raise ConfigurationError(f"{name} must be a list")

    networks: List[ipaddress.IPv4Network] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(f"Invalid network in {name}: {value}") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise ConfigurationError(f"Only IPv4 response networks are allowed in {name}")
        networks.append(network)
    return tuple(networks)


def _parse_zone(raw: Any, index: int) -> Optional[Zone]:
    if not isinstance(raw, dict):
        raise ConfigurationError(f"zones[{index}] must be an object")
    if raw.get("enabled", True) is False:
        return None

    name = raw.get("name")
    zone = raw.get("zone")
    target_types = raw.get("target_types")
    if not isinstance(name, str) or not name.strip():
        raise ConfigurationError(f"zones[{index}].name is missing")
    if not isinstance(zone, str) or not DNS_ZONE_RE.fullmatch(zone):
        raise ConfigurationError(f"zones[{index}].zone is invalid")
    if "replace-with-api-key" in zone.lower().split("."):
        raise ConfigurationError(
            f"zones[{index}].zone still contains the API-key placeholder"
        )
    if not isinstance(target_types, list) or not target_types:
        raise ConfigurationError(f"zones[{index}].target_types must be a list")

    allowed_types = {"ipv4", "ipv6", "domain"}
    normalized_types: List[str] = []
    for target_type in target_types:
        if target_type not in allowed_types:
            raise ConfigurationError(
                f"Invalid target type in zones[{index}]: {target_type}"
            )
        normalized_types.append(target_type)

    listed_networks = _parse_ipv4_networks(
        raw.get("listed_cidrs", []), f"zones[{index}].listed_cidrs"
    )
    if not listed_networks:
        raise ConfigurationError(f"zones[{index}].listed_cidrs must not be empty")
    error_networks = _parse_ipv4_networks(
        raw.get("error_cidrs", []), f"zones[{index}].error_cidrs"
    )
    nonlisted_networks = _parse_ipv4_networks(
        raw.get("nonlisted_cidrs", []), f"zones[{index}].nonlisted_cidrs"
    )

    error_addresses: List[ipaddress.IPv4Address] = []
    raw_error_addresses = raw.get("error_addresses", [])
    if not isinstance(raw_error_addresses, list):
        raise ConfigurationError(f"zones[{index}].error_addresses must be a list")
    for value in raw_error_addresses:
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid address in zones[{index}].error_addresses: {value}"
            ) from exc
        if not isinstance(address, ipaddress.IPv4Address):
            raise ConfigurationError("DNSBL response codes must be IPv4 addresses")
        error_addresses.append(address)

    lookup_url = raw.get("lookup_url", "")
    if not isinstance(lookup_url, str):
        raise ConfigurationError(f"zones[{index}].lookup_url must be a string")
    nodata_is_clean = raw.get("nodata_is_clean", False)
    if not isinstance(nodata_is_clean, bool):
        raise ConfigurationError(f"zones[{index}].nodata_is_clean must be a boolean")
    resolver = _parse_resolver(raw.get("resolver", ""), f"zones[{index}].resolver")

    raw_error_messages = raw.get("error_messages", {})
    if not isinstance(raw_error_messages, dict):
        raise ConfigurationError(f"zones[{index}].error_messages must be an object")
    error_messages: List[Tuple[ipaddress.IPv4Address, str]] = []
    for raw_address, message in raw_error_messages.items():
        try:
            address = ipaddress.ip_address(raw_address)
        except (TypeError, ValueError) as exc:
            raise ConfigurationError(
                f"Invalid address in zones[{index}].error_messages: {raw_address}"
            ) from exc
        if not isinstance(address, ipaddress.IPv4Address):
            raise ConfigurationError("DNSBL response codes must be IPv4 addresses")
        if not isinstance(message, str) or not message.strip():
            raise ConfigurationError(
                f"zones[{index}].error_messages values must be non-empty strings"
            )
        error_messages.append((address, message.strip()))

    return Zone(
        name=name.strip(),
        zone=zone.lower().rstrip("."),
        target_types=tuple(dict.fromkeys(normalized_types)),
        listed_networks=listed_networks,
        error_networks=error_networks,
        error_addresses=tuple(error_addresses),
        lookup_url=lookup_url,
        nonlisted_networks=nonlisted_networks,
        nodata_is_clean=nodata_is_clean,
        resolver=resolver,
        error_messages=tuple(error_messages),
    )


def load_config(path: Optional[Path]) -> RuntimeConfig:
    raw: Any = DEFAULT_CONFIG
    if path is not None:
        try:
            with path.open("r", encoding="utf-8") as config_file:
                raw = json.load(config_file)
        except OSError as exc:
            raise ConfigurationError(f"Configuration cannot be read: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"Configuration is not valid JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigurationError("The configuration must be a JSON object")

    resolver = _parse_resolver(raw.get("resolver", ""), "resolver")

    timeout_seconds = _require_int(
        raw.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS),
        "timeout_seconds",
        1,
        MAX_TIMEOUT_SECONDS,
    )
    tries = _require_int(raw.get("tries", DEFAULT_TRIES), "tries", 1, MAX_TRIES)

    raw_zones = raw.get("zones")
    if not isinstance(raw_zones, list):
        raise ConfigurationError("zones must be a list")
    if len(raw_zones) > MAX_ZONES:
        raise ConfigurationError(f"A maximum of {MAX_ZONES} DNSBL zones is allowed")
    zones = tuple(
        parsed
        for index, zone in enumerate(raw_zones)
        if (parsed := _parse_zone(zone, index)) is not None
    )
    if not zones:
        raise ConfigurationError("At least one DNSBL zone must be enabled")

    raw_targets = raw.get("targets", [])
    if not isinstance(raw_targets, list):
        raise ConfigurationError("targets must be a list")
    targets: List[MonitoredTarget] = []
    seen_targets = set()
    for index, raw_target in enumerate(raw_targets):
        if not isinstance(raw_target, dict):
            raise ConfigurationError(f"targets[{index}] must be an object")
        value = raw_target.get("target")
        requested_type = raw_target.get("type", "auto")
        if not isinstance(value, str) or not isinstance(requested_type, str):
            raise ConfigurationError(
                f"targets[{index}] requires target and type strings"
            )
        try:
            normalized, detected_type = normalize_target(value, requested_type)
        except TargetError as exc:
            raise ConfigurationError(f"targets[{index}] is invalid: {exc}") from exc
        zabbix_type = "domain" if detected_type == "domain" else "ip"
        identity = (normalized, zabbix_type)
        if identity not in seen_targets:
            targets.append(MonitoredTarget(normalized, zabbix_type))
            seen_targets.add(identity)

    return RuntimeConfig(
        resolver=resolver,
        timeout_seconds=timeout_seconds,
        tries=tries,
        zones=zones,
        targets=tuple(targets),
    )


def _normalize_domain(value: str) -> str:
    candidate = value.strip().lower().rstrip(".")
    if candidate.count("@") == 1:
        local_part, candidate = candidate.rsplit("@", 1)
        if not local_part:
            raise TargetError("The email address has no local part")
    elif "@" in candidate:
        raise TargetError("Invalid email address")

    if not candidate or "/" in candidate or "://" in candidate:
        raise TargetError("Provide a domain or email address, not a URL")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError("The domain cannot be converted to IDNA") from exc

    if len(ascii_domain) > 253:
        raise TargetError("The domain is longer than 253 characters")
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        raise TargetError("The domain syntax is invalid")
    return ascii_domain


def normalize_target(value: str, requested_type: str) -> Tuple[str, str]:
    candidate = value.strip()
    if requested_type not in {"auto", "ip", "domain"}:
        raise TargetError("The type must be auto, ip, or domain")

    if requested_type in {"auto", "ip"}:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            if requested_type == "ip":
                raise TargetError("The target is not a valid IPv4 or IPv6 address")
        else:
            return str(address), "ipv4" if address.version == 4 else "ipv6"

    return _normalize_domain(candidate), "domain"


def build_query_name(target: str, target_type: str, zone: str) -> str:
    if target_type == "domain":
        prefix = target
    else:
        address = ipaddress.ip_address(target)
        prefix = address.reverse_pointer
        for suffix in (".in-addr.arpa", ".ip6.arpa"):
            if prefix.endswith(suffix):
                prefix = prefix[: -len(suffix)]
                break
    return f"{prefix}.{zone}"


def _dig_command(query_name: str, config: RuntimeConfig, zone: Zone) -> List[str]:
    command = ["dig"]
    resolver = zone.resolver or config.resolver
    if resolver:
        command.append(f"@{resolver}")
    command.extend(
        [
            query_name,
            "A",
            "+noall",
            "+comments",
            "+answer",
            f"+time={config.timeout_seconds}",
            f"+tries={config.tries}",
        ]
    )
    return command


def query_zone(target: str, target_type: str, zone: Zone, config: RuntimeConfig) -> Dict[str, Any]:
    query_name = build_query_name(target, target_type, zone.zone)
    resolver_name = zone.resolver or config.resolver or "system resolver"
    started = time.monotonic()
    deadline = started + (config.timeout_seconds * config.tries) + 2
    command = _dig_command(query_name, config, zone)
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if attempt and remaining <= 0:
            break
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=max(remaining, 0),
            )
        except subprocess.TimeoutExpired:
            return {
                "name": zone.name,
                "zone": zone.zone,
                "status": "error",
                "responses": [],
                "error": f"DNS query via {resolver_name} timed out",
                "duration_ms": round((time.monotonic() - started) * 1000),
            }
        except OSError as exc:
            return {
                "name": zone.name,
                "zone": zone.zone,
                "status": "error",
                "responses": [],
                "error": f"dig could not be started: {exc}",
                "duration_ms": round((time.monotonic() - started) * 1000),
            }

        # dig can print multiple replies when it switches system resolvers.
        output = completed.stdout
        status_matches = list(DNS_STATUS_RE.finditer(output))
        status_match = status_matches[-1] if status_matches else None
        dns_status = status_match.group(1) if status_match else ""
        if status_match:
            output = output[status_match.end():]
        if attempt or not (
            completed.returncode == 9
            or (completed.returncode == 0 and dns_status == "SERVFAIL")
        ):
            break
        # Retry transient failures over TCP without extending the agent's budget.
        command = [*command, "+tcp"]

    duration_ms = round((time.monotonic() - started) * 1000)

    responses: List[str] = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[-2] == "A":
            try:
                response = ipaddress.ip_address(fields[-1])
            except ValueError:
                continue
            if isinstance(response, ipaddress.IPv4Address):
                responses.append(str(response))

    common = {
        "name": zone.name,
        "zone": zone.zone,
        "responses": sorted(set(responses)),
        "duration_ms": duration_ms,
    }

    if completed.returncode != 0:
        error_text = (completed.stderr.strip() or completed.stdout.strip()).splitlines()
        detail = error_text[-1][:240] if error_text else "dig returned an error"
        return {
            **common,
            "status": "error",
            "error": f"DNS query via {resolver_name} failed: {detail}",
        }
    if dns_status == "NXDOMAIN":
        return {**common, "status": "clean", "error": ""}
    if dns_status != "NOERROR":
        return {
            **common,
            "status": "error",
            "error": (
                f"DNS status {dns_status or 'unknown'} via {resolver_name}; "
                "the resolver could not complete the DNSBL query"
            ),
        }
    if not responses:
        if zone.nodata_is_clean:
            return {**common, "status": "clean", "error": ""}
        return {
            **common,
            "status": "error",
            "error": "DNS response is NOERROR but contains no A record",
        }

    parsed_responses = [ipaddress.IPv4Address(value) for value in responses]
    error_responses = [
        response
        for response in parsed_responses
        if response in zone.error_addresses
        or any(response in network for network in zone.error_networks)
    ]
    if error_responses:
        messages = dict(zone.error_messages)
        detail = next(
            (messages[response] for response in error_responses if response in messages),
            f"DNSBL returned an access or query error ({error_responses[0]})",
        )
        return {
            **common,
            "status": "error",
            "error": detail,
        }

    if any(
        any(response in network for network in zone.listed_networks)
        for response in parsed_responses
    ):
        lookup_url = zone.lookup_url.replace("{target}", quote(target, safe=".:"))
        return {
            **common,
            "status": "listed",
            "error": "",
            "lookup_url": lookup_url,
        }

    if parsed_responses and all(
        any(response in network for network in zone.nonlisted_networks)
        for response in parsed_responses
    ):
        return {**common, "status": "clean", "error": ""}

    return {
        **common,
        "status": "error",
        "error": "Unexpected DNSBL response code",
    }


def check_target(target: str, requested_type: str, config: RuntimeConfig) -> Dict[str, Any]:
    normalized_target, target_type = normalize_target(target, requested_type)
    applicable_zones = [zone for zone in config.zones if target_type in zone.target_types]
    if not applicable_zones:
        raise ConfigurationError(f"No DNSBL is enabled for target type {target_type}")

    started = time.monotonic()
    # DNSBL zones are independent. Parallel queries keep the flexible agent
    # check below the configured Zabbix agent timeout even if one zone is slow.
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=len(applicable_zones)
    ) as executor:
        results = list(
            executor.map(
                lambda zone: query_zone(normalized_target, target_type, zone, config),
                applicable_zones,
            )
        )
    listed_results = [result for result in results if result["status"] == "listed"]
    error_results = [result for result in results if result["status"] == "error"]
    clean_results = [result for result in results if result["status"] == "clean"]

    if len(error_results) == len(results):
        overall_status = "error"
    elif error_results:
        overall_status = "partial"
    else:
        overall_status = "ok"

    listed_zone_names = [result["name"] for result in listed_results]
    error_messages = [
        f"{result['name']}: {result['error']}" for result in error_results
    ]
    return {
        "schema": SCHEMA_VERSION,
        "target": normalized_target,
        "target_type": target_type,
        "checked_at": int(time.time()),
        "status": overall_status,
        "listed": 1 if listed_results else 0,
        "listed_count": len(listed_results),
        "listed_zones": ", ".join(listed_zone_names) if listed_zone_names else "-",
        "checked_count": len(results),
        "clean_count": len(clean_results),
        "error_count": len(error_results),
        "errors": " | ".join(error_messages) if error_messages else "-",
        "duration_ms": round((time.monotonic() - started) * 1000),
        "results": results,
    }


def discover_targets(config: RuntimeConfig) -> Dict[str, Any]:
    return {
        "data": [
            {
                "{#BLACKLIST_TARGET}": item.target,
                "{#BLACKLIST_TYPE}": item.target_type,
            }
            for item in config.targets
        ]
    }


def error_result(target: str, message: str) -> Dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "target": target,
        "target_type": "unknown",
        "checked_at": int(time.time()),
        "status": "error",
        "listed": 0,
        "listed_count": 0,
        "listed_zones": "-",
        "checked_count": 0,
        "clean_count": 0,
        "error_count": 1,
        "errors": message,
        "duration_ms": 0,
        "results": [],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--target", help="IPv4, IPv6, domain, or email address")
    action.add_argument(
        "--discover",
        action="store_true",
        help="emit configured targets as Zabbix LLD JSON",
    )
    parser.add_argument(
        "--type",
        choices=("auto", "ip", "domain"),
        default="auto",
        help="target type; auto detects an IP address or domain",
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="JSON configuration; safe default zones are used when omitted",
    )
    parser.add_argument("--pretty", action="store_true", help="pretty-print JSON")
    parser.add_argument(
        "--normalize-only",
        action="store_true",
        help="validate the target and emit normalized tab-separated values",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.normalize_only:
        if args.target is None:
            print("--normalize-only requires --target", file=sys.stderr)
            return 2
        try:
            normalized, detected_type = normalize_target(args.target, args.type)
        except TargetError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        zabbix_type = "domain" if detected_type == "domain" else "ip"
        print(f"{normalized}\t{zabbix_type}")
        return 0

    try:
        config = load_config(args.config)
        if args.discover:
            result = discover_targets(config)
        else:
            if shutil.which("dig") is None:
                raise ConfigurationError("The 'dig' program is not installed")
            result = check_target(args.target, args.type, config)
    except (ConfigurationError, TargetError) as exc:
        if args.discover:
            print(str(exc), file=sys.stderr)
            return 1
        result = error_result(args.target or "", str(exc))
    except Exception as exc:  # Defensive: Zabbix must receive valid JSON on every run.
        if args.discover:
            print(f"Unexpected internal error: {exc}", file=sys.stderr)
            return 1
        result = error_result(args.target or "", f"Unexpected internal error: {exc}")

    json.dump(
        result,
        sys.stdout,
        ensure_ascii=False,
        indent=2 if args.pretty else None,
        separators=None if args.pretty else (",", ":"),
        sort_keys=True,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
