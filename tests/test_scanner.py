import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).parents[1] / "code"))

from nmap_to_postgresql import load_to_postgres
from scanner_core import ServiceRecord, match_vulnerabilities, parse_nmap_xml


class ScannerCoreTests(unittest.TestCase):
    def test_bundled_scan_has_stable_open_service_count(self):
        services, metadata = parse_nmap_xml("scans/metasploitable-scan.xml")
        self.assertEqual(len(services), 30)
        self.assertEqual(metadata["scanner"], "nmap")
        self.assertTrue(all(service.state == "open" for service in services))

    def test_rule_requires_version_when_rule_is_version_specific(self):
        service = ServiceRecord("192.0.2.1", 21, "tcp", "open", "ftp", "vsftpd", "3.0.5")
        self.assertEqual(match_vulnerabilities([service]), [])

    def test_port_only_heuristic_is_marked_as_such(self):
        service = ServiceRecord("192.0.2.1", 1524, "tcp", "open", "unknown", "", "")
        matches = match_vulnerabilities([service])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][1].evidence_type, "port-heuristic")

    def test_malformed_xml_raises_parse_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".xml") as source:
            source.write("<nmaprun>")
            source.flush()
            with self.assertRaises(Exception):
                parse_nmap_xml(source.name)

    def test_database_loader_never_marks_service_matches_verified(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [(1,), (2,)]
        connection = Mock()
        connection.cursor.return_value = cursor
        psycopg2 = Mock()
        psycopg2.connect.return_value = connection
        psycopg2.OperationalError = Exception
        finding = (
            "192.0.2.10", 1524, "tcp", "unknown", "", "", "Direct RCE",
            10.0, "metasploitable-bindshell", "port-heuristic",
        )

        with patch.dict(sys.modules, {"psycopg2": psycopg2}):
            load_to_postgres([finding], "test-dsn")

        vulnerability_insert = next(
            call for call in cursor.execute.call_args_list
            if "INSERT INTO vulnerabilities" in call.args[0]
        )
        self.assertIs(vulnerability_insert.args[1][4], False)
        self.assertFalse(any("DELETE FROM" in call.args[0] for call in cursor.execute.call_args_list))


if __name__ == "__main__":
    unittest.main()
