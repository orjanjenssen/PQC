"""Leverandørnøytral gjenkjenning av plattform fra SSH-banner, HTTP Server-header og sertifikat.

Ingen leverandør er foretrukket. Mønstrene matcher hele ord (regex med ordgrenser) slik at
korte merker som «ise» eller «f5» ikke treffer tilfeldige ord.
"""
from __future__ import annotations

import re

# (leverandør/plattform, kategori, mønstre)
VENDORS: list[tuple[str, str, tuple[str, ...]]] = [
    # Nettverk, brannmur, VPN
    ("Cisco", "network", (r"cisco", r"ios-self-signed", r"asa temporary", r"catalyst", r"meraki", r"firepower",
                          r"ftd", r"ise", r"dnac", r"nx-?os")),
    ("Juniper", "network", (r"juniper", r"junos", r"netscreen")),
    ("Fortinet", "network", (r"fortinet", r"fortigate", r"fortios", r"fortiweb", r"fortimail", r"fortissh")),
    ("Palo Alto Networks", "network", (r"palo ?alto", r"pan-?os", r"globalprotect")),
    ("Check Point", "network", (r"check ?point", r"gaia")),
    ("SonicWall", "network", (r"sonicwall", r"sonicos")),
    ("F5", "network", (r"big-?ip", r"f5")),
    ("NetScaler (Citrix)", "network", (r"netscaler", r"citrix")),
    ("Ivanti / Pulse Secure", "network", (r"ivanti", r"pulse secure")),
    ("Arista", "network", (r"arista",)),
    ("Extreme Networks", "network", (r"extreme ?networks", r"exos")),
    ("HPE Aruba", "network", (r"aruba(os)?", r"procurve", r"comware")),
    ("Huawei", "network", (r"huawei",)),
    ("MikroTik", "network", (r"mikrotik", r"routeros", r"rosssh")),
    ("Ubiquiti", "network", (r"ubiquiti", r"unifi", r"edgeos")),
    ("Zyxel", "network", (r"zyxel",)),
    ("Netgear", "network", (r"netgear",)),
    ("TP-Link", "network", (r"tp-?link",)),
    ("D-Link", "network", (r"d-?link",)),
    ("WatchGuard", "network", (r"watchguard", r"fireware")),
    ("Sophos", "network", (r"sophos",)),
    ("Nokia", "network", (r"nokia", r"timos")),
    ("Ericsson", "network", (r"ericsson",)),
    # Servere, virtualisering, lagring
    ("VMware", "server", (r"vmware", r"vcenter", r"esxi")),
    ("HPE", "server", (r"ilo", r"hewlett", r"hpe")),
    ("Dell", "server", (r"idrac", r"dell")),
    ("Lenovo", "server", (r"xclarity", r"lenovo")),
    ("Supermicro", "server", (r"supermicro",)),
    ("Synology", "server", (r"synology",)),
    ("QNAP", "server", (r"qnap",)),
    ("NetApp", "server", (r"netapp", r"ontap")),
    # IoT, kamera, OT
    ("Hikvision", "iot", (r"hikvision",)),
    ("Dahua", "iot", (r"dahua",)),
    ("Axis", "iot", (r"axis",)),
    ("Siemens", "iot", (r"siemens", r"simatic")),
    ("Schneider Electric", "iot", (r"schneider",)),
    ("Moxa", "iot", (r"moxa",)),
    ("Phoenix Contact", "iot", (r"phoenix contact",)),
    ("Rockwell", "iot", (r"rockwell", r"allen-bradley")),
    # VoIP og samhandling
    ("Mitel", "voip", (r"mitel",)),
    ("Avaya", "voip", (r"avaya",)),
    ("Poly", "voip", (r"polycom", r"poly")),
    ("Yealink", "voip", (r"yealink",)),
]

# Egen programvarestakk (operatøren styrer selv oppgradering)
OWN_STACK: list[tuple[str, tuple[str, ...]]] = [
    ("OpenSSH", (r"openssh",)),
    ("Dropbear", (r"dropbear",)),
    ("nginx", (r"nginx",)),
    ("Apache", (r"apache",)),
    ("Microsoft IIS", (r"microsoft-iis", r"iis")),
    ("Caddy", (r"caddy",)),
    ("HAProxy", (r"haproxy",)),
    ("Envoy", (r"envoy",)),
    ("Traefik", (r"traefik",)),
    ("lighttpd", (r"lighttpd",)),
    ("Jetty", (r"jetty",)),
    ("Tomcat", (r"tomcat", r"apache-coyote")),
]

_C = [(name, cat, re.compile(r"(?<![a-z0-9])(?:" + "|".join(p) + r")(?![a-z0-9])")) for name, cat, p in VENDORS]
_O = [(name, re.compile(r"(?<![a-z0-9])(?:" + "|".join(p) + r")(?![a-z0-9])")) for name, p in OWN_STACK]


def detect(text: str) -> tuple[str, str] | None:
    """(leverandør, kategori) for første treff, ellers None."""
    t = (text or "").lower()
    for name, cat, rx in _C:
        if rx.search(t):
            return name, cat
    return None


def own_stack(text: str) -> str | None:
    t = (text or "").lower()
    for name, rx in _O:
        if rx.search(t):
            return name
    return None
