import ipaddress

from profiles import BIN, D, load

SITES = ("geosite-category-ru", "geosite-steam", "geosite-github")
SETS = ("geoip-ru", *SITES)


def tunnel(c):
    ru_domains = ["ru", "su", "xn--p1ai", "yandex.com", "yandex.net", "yastatic.net"]
    domains = [*ru_domains, ".lan", ".local", ".home.arpa"]
    nets = ["100.64.0.0/10", "169.254.0.0/16", "fe80::/10"]
    for item in load(D / "direct.json", []):
        try:
            nets.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError:
            domains.append("." + item.strip(". ").encode("idna").decode())
    c["inbounds"].append(
        {
            "type": "tun",
            "tag": "tun",
            "interface_name": "AutoVPN",
            "address": ["172.29.254.1/30", "fdab:23:45::1/126"],
            "auto_route": True,
            "route_exclude_address_set": ["geoip-ru"],
            "strict_route": True,
            "stack": "mixed",
            "mtu": 1400,
        }
    )
    c["outbounds"].append({"type": "direct", "tag": "direct"})
    vpn = c["route"]["final"]
    c["dns"] = {
        "servers": [
            {"type": "udp", "tag": "direct-dns", "server": "77.88.8.8"},
            {"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": vpn},
            {"type": "local", "tag": "local-dns"},
        ],
        "rules": [
            {"domain_suffix": [".lan", ".local", ".home.arpa"], "server": "local-dns"},
            {"domain_suffix": domains, "server": "direct-dns"},
            {"rule_set": list(SITES), "server": "direct-dns"},
        ],
        "final": "remote",
        "reverse_mapping": True,
    }
    c["route"]["rule_set"] = [
        {
            "type": "local",
            "tag": name,
            "format": "binary",
            "path": str(
                next(
                    p / (name + ".srs")
                    for p in (D, BIN)
                    if (p / (name + ".srs")).exists()
                )
            ),
        }
        for name in SETS
    ]
    c["route"]["rules"] = [
        {"inbound": "local-proxy", "domain_suffix": ru_domains, "outbound": "direct"},
        {
            "inbound": "local-proxy",
            "rule_set": ["geosite-category-ru", "geoip-ru"],
            "outbound": "direct",
        },
        {"inbound": "local-proxy", "outbound": vpn},
        {"process_name": ["xray.exe", "sing-box.exe"], "outbound": "direct"},
        {"action": "sniff", "timeout": "300ms"},
        {"protocol": "dns", "action": "hijack-dns"},
        {
            "process_name": [
                "steam.exe",
                "steamwebhelper.exe",
                "steamservice.exe",
                "SteamService.exe",
                "GitHubDesktop.exe",
                "gh.exe",
            ],
            "outbound": "direct",
        },
        {
            "network": "tcp",
            "port": [22, 443, 9418],
            "ip_cidr": (BIN / "github-git.txt").read_text().splitlines(),
            "outbound": "direct",
        },
        {"ip_is_private": True, "outbound": "direct"},
        {"ip_cidr": nets, "outbound": "direct"},
        {"domain_suffix": domains, "outbound": "direct"},
        {"rule_set": list(SETS), "outbound": "direct"},
    ]
    return c
