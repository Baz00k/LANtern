import unittest

import ipaddress

from network_scan.discovery.ssdp import location_matches_scope
from network_scan.parsers import (
    parse_arp_output,
    parse_ip_neigh_output,
    parse_onvif_probe_match,
    parse_ssdp_headers,
)
from network_scan.config import positive_float


class ParsingTests(unittest.TestCase):
    def test_parse_arp_output_mac(self) -> None:
        text = "? (192.168.1.20) at a:b:c:d:e:f on en0 ifscope [ethernet]"
        records = parse_arp_output(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].ip, "192.168.1.20")
        self.assertEqual(records[0].mac, "0a:0b:0c:0d:0e:0f")

    def test_parse_ip_neigh_output(self) -> None:
        text = "192.168.1.10 dev wlan0 lladdr 44:55:66:77:88:99 REACHABLE"
        records = parse_ip_neigh_output(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].ip, "192.168.1.10")
        self.assertEqual(records[0].mac, "44:55:66:77:88:99")

    def test_parse_ssdp_headers(self) -> None:
        payload = (
            "HTTP/1.1 200 OK\r\n"
            "LOCATION: http://192.168.1.9:80/desc.xml\r\n"
            "SERVER: Linux/3 UPnP/1.0 IP Camera\r\n\r\n"
        )
        headers = parse_ssdp_headers(payload)
        self.assertEqual(headers["location"], "http://192.168.1.9:80/desc.xml")
        self.assertIn("IP Camera", headers["server"])

    def test_parse_onvif_probe_match(self) -> None:
        xml = """
        <Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
          <Body>
            <ProbeMatches xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <ProbeMatch>
                <XAddrs>http://192.168.1.8/onvif/device_service</XAddrs>
                <Scopes>onvif://www.onvif.org/type/video_encoder</Scopes>
              </ProbeMatch>
            </ProbeMatches>
          </Body>
        </Envelope>
        """
        xaddrs, scopes = parse_onvif_probe_match(xml)
        self.assertEqual(xaddrs, ["http://192.168.1.8/onvif/device_service"])
        self.assertEqual(scopes, ["onvif://www.onvif.org/type/video_encoder"])

    def test_location_matches_scope_requires_same_ip(self) -> None:
        subnet = ipaddress.ip_network("192.168.1.0/24")
        self.assertTrue(
            location_matches_scope(
                "http://192.168.1.9:80/desc.xml", "192.168.1.9", subnet
            )
        )
        self.assertFalse(
            location_matches_scope(
                "http://192.168.1.20:80/desc.xml", "192.168.1.9", subnet
            )
        )
        self.assertFalse(
            location_matches_scope("http://example.com/desc.xml", "192.168.1.9", subnet)
        )

    def test_positive_float_rejects_non_positive_values(self) -> None:
        self.assertEqual(positive_float("0.5"), 0.5)
        with self.assertRaises(Exception):
            positive_float("0")
        with self.assertRaises(Exception):
            positive_float("-1")


if __name__ == "__main__":
    unittest.main()
