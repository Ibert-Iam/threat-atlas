# Privacy policy

Threat Atlas SOC displays public GreyNoise internet threat-map telemetry.
When the screensaver or preview runs, it automatically connects to
`wss://threat-map-api.greynoise.io/ws`. GreyNoise receives your public IP address
and normal connection metadata, such as connection time. DNS requests are handled
by your configured DNS resolver. GreyNoise controls the upstream service; see
https://www.greynoise.io/privacy-policy for its privacy practices.

The base view does not require an account, cookies or API keys. Optional OSINT sources may use your own
provider key (stored by the operating system, never by AtlasSOC). The app adds no analytics, advertising or
tracking. Received telemetry is kept in bounded memory
for display and is discarded when the process ends. It does not visit, probe or
connect to observed IP addresses. OS crash reports are subject to your OS settings.

A viewer position, when you type a city name in Settings, is stored in the local settings file and resolved offline
from a bundled city table. The city is not logged or uploaded. No position means no marker.
The screensaver reads the local `saver_focus` choice from AtlasSOC Settings to show all arcs or one country;
this choice stays in the local settings file and is not sent to providers.
MaxMind GeoLite2 is an optional local database file supplied by the user; it is not bundled.
The current source contains GeoLite2 validation helpers; database lookup integration remains pending.

The optional developer audit tool writes received country/coordinate records,
receipt times, counters, payload fingerprints and rendered frames to a local
folder you choose. It does not upload those audit files.

GitHub handles repository downloads, issues and discussions under GitHub's own
privacy policy. Signing providers process release artifacts and maintainer account
information under their own policies. This policy does not claim that third-party
services collect no data. Changes to network behavior should update this policy.

When update checks are enabled, the app sends exactly two HTTPS GET requests, only to
`raw.githubusercontent.com` on the public GitHub repository: `feed.json` and
`feed.json.sig`. It sends no account, token, identifier or telemetry; GitHub sees the
request IP address and normal request metadata. The app verifies the detached Ed25519
signature against the built-in recovery key, with no unsigned fallback, and rejects a
feed older than the newest one it already accepted (rollback). It then verifies the
download's exact size and SHA-256; on macOS it also requires Developer ID, notarization
and a Gatekeeper pass. Nothing installs without your approval. A local status file records
the latest result and is not uploaded. Only after you click to download an update does the
app also fetch that package from the GitHub release (`github.com` and its download host).
The check runs once a day after you accept the licence; to avoid it, block the two
addresses or do not run the app.

## AtlasSOC standalone beta

The standalone beta first requires version/build/terms consent before constructing its GreyNoise worker. On Windows and macOS, a user-supplied Radar Read token, kept in Windows Credential Manager or macOS Keychain, lets the app retrieve past-day aggregates from api.cloudflare.com after consent, at most every 15 minutes, until paused or the token is removed. It retains aggregate cache/receipt time and persisted cooldown under Application Support/ThreatAtlasPrivateRadar with one worker lock and a15-minute request floor. Data is aggregated, not individual live events. No added analytics or host probing. Profile/Keychain data is not deleted automatically on bundle/folder removal. The standalone installs no updater/startup task; screensaver updater statements above apply only to that separate product. See docs/ATLAS-SOC-BETA.md for all paths, scope and limitations.

After consent, the Windows Desktop app sends one anonymous request to `api.github.com` at each start to see whether a newer version exists. It sends no token, account or cookie. GitHub sees the IP address and app name. A download happens only after the user chooses to update.

## OSINT sources (AtlasSOC Desktop 0.8.0 beta, draft)

This section applies only when an OSINT source is enabled. The sources are optional and all are non-commercial.
The full user guide is [docs/OSINT-SOURCES.md](docs/OSINT-SOURCES.md); key setup and tester approval steps are in
[docs/OSINT-API-KEYS.md](docs/OSINT-API-KEYS.md).

- **Keyless feed providers:** CISA (`cisa.gov`), FIRST EPSS (`epss.empiricalsecurity.com`), the Tor Project
  (`check.torproject.org`; `onionoo.torproject.org` for the optional relay map layer), SANS ISC (`isc.sans.edu`), Team Cymru, abuse.ch (`urlhaus-api.abuse.ch`,
  `threatfox-api.abuse.ch`, `sslbl.abuse.ch`), Spamhaus (`spamhaus.org`), ransomware.live (`ransomware.live`) and
  GitHub raw for the Phishing.Database list. Each sees the tester's public IP and normal HTTPS request metadata
  when the app fetches the feed. No account, token, screen content or address from the user's own network is sent
  with those fetches.
- **Click-only lookups:** Shodan InternetDB receives the clicked **public** IP and the tester's public IP after an
  explicit clipboard confirmation naming Shodan; AbuseIPDB receives the clicked public IP and the tester's own
  key. Neither is called unless the user explicitly asks for it. Private, loopback, link-local, multicast,
  documentation and other non-public addresses are never sent. Results are cached locally for 24 hours (at most
  200 InternetDB entries) and are not uploaded.
- **Keyed sources:** abuse.ch ThreatFox/URLhaus, AlienVault OTX, AbuseIPDB and SSLMate Cert Spotter use the user's
  own key, stored in Windows Credential Manager or macOS Keychain. The key is sent only to that provider, together
  with the normal request metadata (and, for Cert Spotter, the domains the user chose to watch; for AbuseIPDB,
  the clicked IP). It is never shipped, logged, or sent to another source.
- **Cert Spotter:** sends the watched domain names and the user's key to SSLMate. Watch only domains you are
  authorised to watch.
- **ransomware.live:** the app sends no address or account; the provider sees the request IP. The app keeps only
  aggregate country/group/sector counts, never victim names or links. Groups and sectors per country are kept only
  from three claims, so that they do not point to a single victim.
- **Spamhaus DROP:** the app downloads the public list; Spamhaus sees the request IP. The list is checked locally;
  no addresses from the user's screen are sent.
- **Phishing.Database:** the app downloads the public list from GitHub and matches it locally. GitHub sees the
  request IP; no domain from the user's screen is sent. If the feed is stale, the app says so and stops using it.
- **No probing:** AtlasSOC never fetches, resolves or connects to a URL, domain or address taken from threat data.
  Links are shown defanged and only the provider's own page is linked.
- **Local data:** source caches, source state, settings and consent stay under the app's local data folder
  (`%LOCALAPPDATA%\ThreatAtlasSOC` on Windows, Application Support on macOS). They are not uploaded. Removing the
  folder clears them; removing the app does not necessarily remove the folder.
- **Provider terms:** each source's licence, attribution and rate limit is shown in the app's OSINT sources
  dialog and in [docs/OSINT-SOURCES.md](docs/OSINT-SOURCES.md). A provider's privacy policy also applies to the
  requests that reach it.

## Screensaver with optional OSINT sources (0.8.0)

This section describes the shared-core screensaver (Windows and macOS), not the historical 0.4.8 screensaver. The
0.4.8 package sends only the GreyNoise feed described above.

The screensaver reads the source switches and watched domains from AtlasSOC's `settings.json`. A source that is
switched off makes no request. The screensaver never opens a key-entry dialog and never writes, shows or logs a key.

- **Windows:** for a source that is switched on and needs a key, the screensaver reads that source's entry in Windows
  Credential Manager, where AtlasSOC saved it, and sends the key only to that provider: abuse.ch (URLhaus and
  ThreatFox), AlienVault OTX and SSLMate (certificate watch). An enabled AbuseIPDB entry is also read, but the saver
  makes no AbuseIPDB request because that lookup needs a click.
- **macOS:** the screensaver never reads the Keychain. Sources that need a key stay off.

When a source is enabled, its provider sees the user's public IP address and normal HTTPS request metadata. The keyless
providers are CISA (KEV), FIRST (EPSS), the Tor Project, SANS ISC/DShield, abuse.ch (SSLBL), Spamhaus (DROP),
ransomware.live and the Phishing.Database list on GitHub. No screen content or local address is sent. The saver does
not fetch, resolve or connect to a URL, domain or address taken from threat data. Click-only lookups (Shodan
InternetDB, AbuseIPDB) and Cloudflare Radar are not part of the saver.

**Certificate watch (Windows):** your watched domain names are sent to SSLMate, and the saver's card shows them on
screen, where anyone near an idle or locked computer can read them. Switch the source off if that is not wanted.

On macOS the screensaver runs in Apple's sandboxed screen-saver host. If it cannot see AtlasSOC's settings file, every
optional source stays off; it does not fall back to a Keychain read. Source caches and state stay under the saver's
own application-data folder and are not uploaded. The cards and their sources are listed in
[docs/SAVER-ATTRIBUTION.md](docs/SAVER-ATTRIBUTION.md); the full notices remain in
[docs/OSINT-ATTRIBUTION.md](docs/OSINT-ATTRIBUTION.md).
