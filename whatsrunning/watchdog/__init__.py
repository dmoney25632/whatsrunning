"""Security watchdog: detection and reporting about your own devices.

Nothing here blocks or alters traffic; it only raises alerts (with a
severity and a one-line "why this matters") and stores audit results.

Pieces:
  threats.py    free threat-intel feeds (`whatsrunning threat-update`)
  behavior.py   periodic main-thread checks against stored history
                (unusual hours, upload spikes, first contact with a company)
  audit.py      `whatsrunning audit`: open ports + UPnP port mappings
  api.py        /api/alerts
Packet analyzers live in analyzers/ (threat, dns_bypass, insecure, scan).

Settings: config.json key "watchdog" (a dict) overrides any of DEFAULTS
below; unknown keys are ignored. Each detector is also a feature toggle
(config["features"][name] = False turns it off): threat_intel, dns_bypass,
insecure_protocols, lan_scan, unusual_hours, upload_spike, new_company.
"""

from __future__ import annotations

import copy

THREAT_FEEDS = {
    # abuse.ch Feodo Tracker, botnet C2 IPs, "recommended" (low false-positive)
    # list. CC0 per https://abuse.ch/terms-of-use/ (checked Dec 2026).
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    # abuse.ch SSL Blacklist, botnet C2 IPs (non-aggressive). CC0, same terms.
    "sslbl": "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
    # URLhaus (malware-hosting domains) is NOT on by default: its downloads now
    # need a personal abuse.ch Auth-Key and its terms allow non-commercial use
    # only. To use it, add your own export URL (hosts-file, plain host or URL
    # list formats all parse) as "urlhaus" under watchdog.threat_feeds.
}

DEFAULTS: dict = {
    # name -> URL. Merged over THREAT_FEEDS; set a name to "" to drop it.
    "threat_feeds": {},
    # Shared hosting platforms that malware lists sometimes contain, but that
    # ordinary devices reach all day. Exact host match is skipped for these.
    "threat_allowlist": [
        "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
        "gitlab.com", "bitbucket.org", "drive.google.com", "docs.google.com",
        "storage.googleapis.com", "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com",
        "onedrive.live.com", "1drv.ms", "cdn.discordapp.com", "s3.amazonaws.com",
    ],
    # Non-LAN DNS resolvers that are fine (e.g. the ISP resolver your router
    # hands out). Plain DNS to any other internet resolver raises an info alert.
    "allowed_resolvers": [],
    # LAN scanning (analyzers/scan.py), all within lan_scan_window_s seconds:
    "lan_scan_window_s": 60,
    "lan_scan_hosts": 30,        # distinct LAN IPs asked for (ARP) or SYN'd
    "lan_scan_ports": 25,        # distinct ports SYN'd on one host
    "internet_scan_hosts": 40,   # distinct internet IPs SYN'd on one non-web port
    # Behavior checks (behavior.py) run on the main thread this often:
    "check_interval_s": 60,
    # Upload spike: the last 10 minutes of upload is at least `multiplier`
    # times the device's own 95th-percentile 10-minute upload AND at least
    # min_bytes, judged only once it has min_windows active 10-min windows.
    "upload_spike_multiplier": 10.0,
    "upload_spike_min_bytes": 50_000_000,
    "upload_spike_min_windows": 36,
    # Unusual hours: a minute is "active" with >= active_bytes; the device
    # needs >= min_days of stored buckets, and is flagged when it has
    # >= min_active_minutes in the current hour while its history in this
    # hour-of-week averages <= max_per_week active minutes per week.
    "unusual_hours_min_days": 7,
    "unusual_hours_active_bytes": 50_000,
    "unusual_hours_min_active_minutes": 5,
    "unusual_hours_max_per_week": 1.0,
    # audit
    "audit_ports": [21, 22, 23, 80, 443, 445, 554, 1883, 3389, 5000, 5900, 7547,
                    8080, 8443, 9100, 32400],
    "audit_timeout_s": 0.8,
    "audit_workers": 8,
}


def settings(cfg: dict | None = None) -> dict:
    """DEFAULTS overridden by config["watchdog"]; threat_feeds fully resolved."""
    out = copy.deepcopy(DEFAULTS)
    user = (cfg or {}).get("watchdog") or {}
    if isinstance(user, dict):
        for k, v in user.items():
            if k in out:
                out[k] = v
    feeds = dict(THREAT_FEEDS)
    feeds.update(out.get("threat_feeds") or {})
    out["threat_feeds"] = {k: v for k, v in feeds.items() if v}
    return out
