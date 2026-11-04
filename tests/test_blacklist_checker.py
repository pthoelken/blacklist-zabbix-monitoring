import ipaddress
import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from scripts import zabbix_blacklist_checker as checker


def default_zone(zone_id: str):
    return next(item for item in checker.DEFAULT_CONFIG["zones"] if item["id"] == zone_id)


def runtime_config(*zones: checker.Zone) -> checker.RuntimeConfig:
    return checker.RuntimeConfig(
        resolver="",
        timeout_seconds=3,
        tries=1,
        zones=zones,
        targets=(),
    )


def zone(
    *,
    target_types=("ipv4",),
    listed_cidrs=("127.0.0.0/24",),
    error_cidrs=("127.255.255.0/24",),
) -> checker.Zone:
    return checker.Zone(
        name="Test DNSBL",
        zone="dnsbl.example",
        target_types=target_types,
        listed_networks=tuple(ipaddress.ip_network(value) for value in listed_cidrs),
        error_networks=tuple(ipaddress.ip_network(value) for value in error_cidrs),
        error_addresses=(),
        lookup_url="https://dnsbl.example/check/{target}",
    )


def dig_result(status: str, answers=(), returncode=0, stderr="") -> subprocess.CompletedProcess:
    answer_lines = "\n".join(
        f"query.dnsbl.example. 60 IN A {answer}" for answer in answers
    )
    stdout = (
        f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n"
        f"{answer_lines}\n"
    )
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


class NormalizeTargetTests(unittest.TestCase):
    def test_normalizes_ipv4(self):
        self.assertEqual(checker.normalize_target("192.0.2.42", "auto"), ("192.0.2.42", "ipv4"))

    def test_normalizes_ipv6_and_builds_nibble_query(self):
        target, target_type = checker.normalize_target("2001:db8::1", "auto")
        query = checker.build_query_name(target, target_type, "zen.example")
        self.assertTrue(query.startswith("1.0.0.0.0.0.0.0."))
        self.assertTrue(query.endswith(".8.b.d.0.1.0.0.2.zen.example"))

    def test_extracts_and_idna_encodes_sender_domain(self):
        self.assertEqual(
            checker.normalize_target("User@BÜCHER.example", "domain"),
            ("xn--bcher-kva.example", "domain"),
        )

    def test_rejects_url_instead_of_domain(self):
        with self.assertRaises(checker.TargetError):
            checker.normalize_target("https://example.com", "domain")


class QueryZoneTests(unittest.TestCase):
    def setUp(self):
        self.zone = zone()
        self.config = runtime_config(self.zone)

    @patch.object(checker.subprocess, "run")
    def test_nxdomain_is_clean(self, run_mock):
        run_mock.return_value = dig_result("NXDOMAIN")
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "clean")

    @patch.object(checker.subprocess, "run")
    def test_expected_response_is_listed(self, run_mock):
        run_mock.return_value = dig_result("NOERROR", ["127.0.0.2"])
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "listed")
        self.assertEqual(result["responses"], ["127.0.0.2"])

    @patch.object(checker.subprocess, "run")
    def test_spamhaus_error_range_is_not_a_listing(self, run_mock):
        run_mock.return_value = dig_result("NOERROR", ["127.255.255.254"])
        spamhaus = checker.Zone(
            name="Spamhaus ZEN",
            zone="zen.spamhaus.org",
            target_types=("ipv4",),
            listed_networks=(ipaddress.ip_network("127.0.0.0/24"),),
            error_networks=(ipaddress.ip_network("127.255.255.0/24"),),
            error_addresses=(),
            lookup_url="",
            error_messages=((
                ipaddress.ip_address("127.255.255.254"),
                "Spamhaus rejected query via public/open resolver (127.255.255.254)",
            ),),
        )
        result = checker.query_zone(
            "192.0.2.42", "ipv4", spamhaus, runtime_config(spamhaus)
        )
        self.assertEqual(result["status"], "error")
        self.assertIn("public/open resolver", result["error"])

    @patch.object(checker.subprocess, "run")
    def test_zone_resolver_overrides_global_resolver(self, run_mock):
        run_mock.return_value = dig_result("NXDOMAIN")
        override_zone = checker.Zone(
            name="Resolver override",
            zone="dnsbl.example",
            target_types=("ipv4",),
            listed_networks=(ipaddress.ip_network("127.0.0.2/32"),),
            error_networks=(),
            error_addresses=(),
            lookup_url="",
            resolver="1.1.1.1",
        )
        config = checker.RuntimeConfig(
            resolver="9.9.9.9",
            timeout_seconds=3,
            tries=1,
            zones=(override_zone,),
            targets=(),
        )
        checker.query_zone("192.0.2.42", "ipv4", override_zone, config)
        self.assertIn("@1.1.1.1", run_mock.call_args.args[0])

    @patch.object(checker.subprocess, "run")
    def test_servfail_names_selected_resolver(self, run_mock):
        run_mock.return_value = dig_result("SERVFAIL")
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "error")
        self.assertIn("system resolver", result["error"])

    @patch.object(checker.subprocess, "run")
    def test_uses_final_response_after_resolver_failover(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=dig_result("SERVFAIL").stdout + dig_result("NXDOMAIN").stdout,
            stderr="",
        )
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "clean")
        run_mock.assert_called_once()

    @patch.object(checker.subprocess, "run")
    def test_ignores_records_from_previous_dns_response(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=(
                dig_result("SERVFAIL", ["127.0.0.2"]).stdout
                + dig_result("NOERROR", ["203.0.113.8"]).stdout
            ),
            stderr="",
        )
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["responses"], ["203.0.113.8"])
        self.assertEqual(result["status"], "error")

    @patch.object(checker.subprocess, "run")
    def test_transient_dns_failure_recovers_over_tcp(self, run_mock):
        for failure in (
            dig_result("SERVFAIL"),
            subprocess.CompletedProcess(
                [], 9, stdout=";; no servers could be reached\n", stderr=""
            ),
        ):
            with self.subTest(failure=failure):
                run_mock.reset_mock()
                run_mock.side_effect = [failure, dig_result("NOERROR", ["127.0.0.2"])]
                config = replace(self.config, resolver="1.1.1.1")
                result = checker.query_zone("192.0.2.42", "ipv4", self.zone, config)
                self.assertEqual(result["status"], "listed")
                self.assertEqual(run_mock.call_count, 2)
                first, second = run_mock.call_args_list
                self.assertNotIn("+tcp", first.args[0])
                self.assertIn("+tcp", second.args[0])
                self.assertIn("@1.1.1.1", second.args[0])

    @patch.object(checker.time, "monotonic")
    @patch.object(checker.subprocess, "run")
    def test_tcp_retry_shares_original_time_budget(self, run_mock, monotonic_mock):
        monotonic_mock.side_effect = [0, 0, 3, 4]
        run_mock.side_effect = [dig_result("SERVFAIL"), dig_result("NXDOMAIN")]
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "clean")
        self.assertEqual(run_mock.call_args_list[0].kwargs["timeout"], 5)
        self.assertEqual(run_mock.call_args_list[1].kwargs["timeout"], 2)
        self.assertEqual(result["duration_ms"], 4000)

    @patch.object(checker.time, "monotonic")
    @patch.object(checker.subprocess, "run")
    def test_tcp_retry_timeout_remains_an_error(self, run_mock, monotonic_mock):
        monotonic_mock.side_effect = [0, 0, 3, 5]
        run_mock.side_effect = [
            dig_result("SERVFAIL"), subprocess.TimeoutExpired("dig", 2)
        ]
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "error")
        self.assertIn("timed out", result["error"])
        self.assertEqual(result["responses"], [])
        self.assertEqual(result["duration_ms"], 5000)
        self.assertEqual(run_mock.call_count, 2)

    @patch.object(checker.time, "monotonic")
    @patch.object(checker.subprocess, "run")
    def test_does_not_retry_after_time_budget_is_exhausted(self, run_mock, monotonic_mock):
        monotonic_mock.side_effect = [0, 0, 5, 5]
        run_mock.return_value = dig_result("SERVFAIL")
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "error")
        run_mock.assert_called_once()

    @patch.object(checker.subprocess, "run")
    def test_reports_stdout_connection_error_and_resolver(self, run_mock):
        run_mock.return_value = subprocess.CompletedProcess(
            [], 9, stdout=";; communications error\n;; no servers could be reached\n",
            stderr="",
        )
        config = replace(self.config, resolver="1.1.1.1")
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, config)
        self.assertEqual(result["status"], "error")
        self.assertIn("no servers could be reached", result["error"])
        self.assertIn("1.1.1.1", result["error"])
        self.assertEqual(run_mock.call_count, 2)

    @patch.object(checker.subprocess, "run")
    def test_does_not_retry_policy_errors(self, run_mock):
        for failure in (
            dig_result("REFUSED"),
            dig_result("NOERROR", ["127.255.255.254"]),
            dig_result("NOERROR", ["203.0.113.8"]),
        ):
            with self.subTest(failure=failure):
                run_mock.reset_mock()
                run_mock.return_value = failure
                result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
                self.assertEqual(result["status"], "error")
                run_mock.assert_called_once()

    @patch.object(checker.subprocess, "run")
    def test_unexpected_answer_is_error(self, run_mock):
        run_mock.return_value = dig_result("NOERROR", ["203.0.113.8"])
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "error")

    @patch.object(checker.subprocess, "run")
    def test_explicit_nonlisted_response_is_clean(self, run_mock):
        run_mock.return_value = dig_result("NOERROR", ["127.0.0.1"])
        hostkarma = checker.Zone(
            name="Mixed reputation list",
            zone="mixed.example",
            target_types=("ipv4",),
            listed_networks=(ipaddress.ip_network("127.0.0.2/32"),),
            error_networks=(),
            error_addresses=(),
            lookup_url="",
            nonlisted_networks=(ipaddress.ip_network("127.0.0.1/32"),),
        )
        result = checker.query_zone(
            "192.0.2.42", "ipv4", hostkarma, runtime_config(hostkarma)
        )
        self.assertEqual(result["status"], "clean")

    @patch.object(checker.subprocess, "run")
    def test_zone_can_treat_noerror_without_a_record_as_clean(self, run_mock):
        run_mock.return_value = dig_result("NOERROR")
        nodata_zone = checker.Zone(
            name="NODATA list",
            zone="nodata.example",
            target_types=("domain",),
            listed_networks=(ipaddress.ip_network("127.0.0.2/32"),),
            error_networks=(),
            error_addresses=(),
            lookup_url="",
            nodata_is_clean=True,
        )
        result = checker.query_zone(
            "example.org", "domain", nodata_zone, runtime_config(nodata_zone)
        )
        self.assertEqual(result["status"], "clean")

    @patch.object(checker.subprocess, "run", side_effect=subprocess.TimeoutExpired("dig", 3))
    def test_timeout_is_error(self, _run_mock):
        result = checker.query_zone("192.0.2.42", "ipv4", self.zone, self.config)
        self.assertEqual(result["status"], "error")


class AggregateTests(unittest.TestCase):
    @patch.object(checker, "query_zone")
    def test_listing_survives_partial_dns_failure(self, query_mock):
        first = zone()
        second = checker.Zone(
            name="Second",
            zone="second.example",
            target_types=("ipv4",),
            listed_networks=(ipaddress.ip_network("127.0.0.2/32"),),
            error_networks=(),
            error_addresses=(),
            lookup_url="",
        )
        query_mock.side_effect = [
            {"name": first.name, "status": "listed", "error": ""},
            {"name": second.name, "status": "error", "error": "timeout"},
        ]
        result = checker.check_target("192.0.2.42", "ip", runtime_config(first, second))
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["listed"], 1)
        self.assertEqual(result["listed_count"], 1)
        self.assertEqual(result["error_count"], 1)


class ConfigurationTests(unittest.TestCase):
    def test_disabled_zone_is_ignored(self):
        raw = {
            "zones": [
                {**default_zone("spamhaus-zen"), "enabled": False},
                default_zone("spamhaus-dbl"),
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            config = checker.load_config(path)
        self.assertEqual([item.name for item in config.zones], ["Spamhaus DBL"])

    def test_targets_are_normalized_deduplicated_and_discovered(self):
        raw = {
            "targets": [
                {"target": "192.0.2.42", "type": "auto"},
                {"target": "192.0.2.42", "type": "ip"},
                {"target": "BÜCHER.example", "type": "domain"},
            ],
            "zones": [default_zone("spamhaus-zen"), default_zone("spamhaus-dbl")],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            config = checker.load_config(path)

        self.assertEqual(len(config.targets), 2)
        self.assertEqual(
            checker.discover_targets(config),
            {
                "data": [
                    {"{#BLACKLIST_TARGET}": "192.0.2.42", "{#BLACKLIST_TYPE}": "ip"},
                    {"{#BLACKLIST_TARGET}": "xn--bcher-kva.example", "{#BLACKLIST_TYPE}": "domain"},
                ]
            },
        )

    def test_rejects_invalid_response_network(self):
        raw = {
            "zones": [
                {
                    "name": "Invalid",
                    "zone": "dnsbl.example",
                    "target_types": ["ipv4"],
                    "listed_cidrs": ["not-a-network"],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(checker.ConfigurationError):
                checker.load_config(path)

    def test_repository_provider_catalog_matches_safe_defaults(self):
        config_path = Path(__file__).parents[1] / "config" / "blacklist-checker.json"
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        zone_ids = [item["id"] for item in raw["zones"]]
        enabled_ids = {
            item["id"] for item in raw["zones"] if item.get("enabled", True)
        }
        default_ids = {item["id"] for item in checker.DEFAULT_CONFIG["zones"]}
        fabel_zone = next(
            item for item in raw["zones"] if item["id"] == "fabel-spamsources"
        )
        default_fabel_zone = next(
            item
            for item in checker.DEFAULT_CONFIG["zones"]
            if item["id"] == "fabel-spamsources"
        )

        self.assertEqual(len(zone_ids), len(set(zone_ids)))
        self.assertEqual(enabled_ids, default_ids)
        self.assertEqual(fabel_zone.get("resolver"), "8.8.8.8")
        self.assertEqual(default_fabel_zone.get("resolver"), "8.8.8.8")
        self.assertNotIn("dnsbl.sorbs.net", {item["zone"] for item in raw["zones"]})
        self.assertLessEqual(len(raw["zones"]), checker.MAX_ZONES)

    def test_enabled_api_key_placeholder_is_rejected(self):
        raw = {
            "zones": [
                {
                    "name": "Credentialed DNSBL",
                    "zone": "replace-with-api-key.dnsbl.example",
                    "target_types": ["ipv4"],
                    "listed_cidrs": ["127.0.0.2/32"],
                    "enabled": True,
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(checker.ConfigurationError):
                checker.load_config(path)


if __name__ == "__main__":
    unittest.main()
