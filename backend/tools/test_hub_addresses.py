#!/usr/bin/env python3
"""The addresses Settings > Machines offers when the page is opened on the hub itself (2026-12-20: a node at another site was
handed --hub-url http://127.0.0.1:5000). Reads made-up `ip -o -4 addr` output; nothing is run or sent.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_hub_addresses.py"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import hub_addresses  # noqa: E402


def ip_lines(*pairs):
    return "\n".join(f"{n}: {iface}    inet {cidr} brd 0.0.0.0 scope global {iface}\\       valid_lft forever"
                     for n, (iface, cidr) in enumerate(pairs, 2))


class Reachable(unittest.TestCase):
    def test_lan_first_then_tailscale_and_bridges_left_out(self):
        text = ip_lines(("tailscale0", "100.64.0.7/32"), ("docker0", "172.17.0.1/16"), ("br-1a2b", "172.18.0.1/16"),
                        ("virbr0", "192.168.122.1/24"), ("enp3s0", "192.168.1.10/24"), ("wlp2s0", "10.1.2.3/24"))
        r = hub_addresses.reachable(env={"SSAI_PORT": "5000"}, ip_text=text, wsl=False)
        self.assertEqual([a["address"] for a in r["addresses"]], ["192.168.1.10", "10.1.2.3", "100.64.0.7"])
        self.assertEqual([a["kind"] for a in r["addresses"]], ["lan", "lan", "tailscale"])
        self.assertEqual(r["addresses"][0]["url"], "http://192.168.1.10:5000")
        self.assertFalse(r["local_only"] or r["wsl_nat"])

    def test_the_port_comes_from_the_hub_settings(self):
        r = hub_addresses.reachable(env={"SSAI_PORT": "8080"}, ip_text=ip_lines(("eth0", "192.168.1.10/24")), wsl=False)
        self.assertEqual(r["addresses"][0]["url"], "http://192.168.1.10:8080")
        r = hub_addresses.reachable(env={"SSAI_PORT": "junk"}, ip_text=ip_lines(("eth0", "192.168.1.10/24")), wsl=False)
        self.assertEqual(r["addresses"][0]["url"], "http://192.168.1.10:5000")

    def test_a_hub_that_listens_on_itself_offers_nothing(self):
        r = hub_addresses.reachable(env={"SSAI_BIND": "127.0.0.1"}, ip_text=ip_lines(("eth0", "192.168.1.10/24")), wsl=False)
        self.assertEqual(r["addresses"], [])
        self.assertTrue(r["local_only"])

    def test_wsl_nat_offers_nothing_but_says_why(self):
        r = hub_addresses.reachable(env={}, ip_text=ip_lines(("eth0", "172.28.144.5/20")), wsl=True)
        self.assertEqual(r["addresses"], [])
        self.assertTrue(r["wsl_nat"])

    def test_mirrored_wsl_offers_the_pcs_real_addresses(self):
        # Mirrored networking: the PC's own adapters, plus an internal address on lo that nobody else can use.
        text = ip_lines(("lo", "10.255.255.254/32"), ("eth0", "100.64.0.7/32"), ("eth3", "192.168.1.10/24"))
        r = hub_addresses.reachable(env={}, ip_text=text, wsl=True)
        self.assertEqual([(a["address"], a["kind"]) for a in r["addresses"]], [("192.168.1.10", "lan"), ("100.64.0.7", "tailscale")])
        self.assertFalse(r["wsl_nat"])

    def test_loopback_link_local_junk_and_duplicates_are_skipped(self):
        text = ip_lines(("eth0", "127.0.1.1/8"), ("eth0", "169.254.3.4/16"), ("eth0", "not-an-ip/24"),
                        ("eth0", "192.168.1.10/24"), ("eth0:1", "192.168.1.10/24")) + "\nsomething else entirely"
        r = hub_addresses.reachable(env={}, ip_text=text, wsl=False)
        self.assertEqual([a["address"] for a in r["addresses"]], ["192.168.1.10"])

    def test_no_ip_command_output_means_no_addresses(self):
        r = hub_addresses.reachable(env={}, ip_text="", wsl=False)
        self.assertEqual(r, {"addresses": [], "local_only": False, "wsl_nat": False})


if __name__ == "__main__":
    unittest.main(verbosity=2)
