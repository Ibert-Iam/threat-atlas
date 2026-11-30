# Screensaver cards and attribution (0.8.0, not yet published)

What the shared-core screensaver can show. Sources that need a key appear on Windows only, using keys saved by AtlasSOC;
the macOS screensaver never reads the Keychain. The stable 0.4.8 screensaver has no OSINT cards at all.

| Source | Card title or row on screen | Key | Terms to credit |
|---|---|---|---|
| GreyNoise | base map view | no | GreyNoise public threat map |
| CISA KEV + FIRST EPSS | KNOWN EXPLOITED / CISA (EPSS in the caption) | no | FIRST requires attribution |
| Tor Project | TOR EXIT NODES | no | attribution |
| SANS ISC / DShield | TOP ATTACKED PORTS / DSHIELD | no | CC BY-NC-SA 4.0 |
| ransomware.live | RANSOMWARE / LAST N DAYS | no | non-commercial aggregate use |
| abuse.ch SSLBL | THREAT LISTS: BAD SSL CERTS | no | CC0 |
| Spamhaus DROP | THREAT LISTS: SPAMHAUS DROP | no | name not for marketing |
| Phishing.Database | THREAT LISTS: PHISHING DOMAINS | no | MIT |
| abuse.ch URLhaus | URLHAUS MALWARE LINKS / RECENT | Windows | abuse.ch fair use |
| abuse.ch ThreatFox | THREATFOX INDICATORS / 24 H | Windows | abuse.ch fair use |
| AlienVault OTX | OTX COMMUNITY PULSES / 24 H | Windows | non-commercial use |
| SSLMate CT Search | CERTIFICATE WATCH / YOUR DOMAINS | Windows | own key, own domains |

Not in the saver: Shodan InternetDB and AbuseIPDB (a click is needed) and Cloudflare Radar.

## Open before release

- Each card shows up to two short muted source and licence lines inside the card, and still shows three data rows.
  SANS ISC is named first, then CC BY-NC-SA 4.0. Phishing.Database is credited as MIT. A column too narrow to name
  SANS ISC shows none of that source's rows.
- `Spamhaus` is used only as the factual data-source label; do not use it in marketing or promotional material.
- No new logo is required. If a logo is used, only the approved Threat Atlas pack is allowed.
- Review this list with the privacy section before any saver release.
