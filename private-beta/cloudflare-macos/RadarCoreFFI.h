// Shared Rust core (crates/core) entry points for the standalone SOC Radar view.
#include <stddef.h>
#include <stdint.h>

void *ta_radar_new(void);
// 0 when the Cloudflare response body was accepted; -1 when rejected (prior data kept).
int32_t ta_radar_set(void *session, const uint8_t *body, size_t len, uint64_t received_ms);
// RGBA premultiplied, ta_width() x ta_height(); valid until the next frame or ta_radar_drop.
const uint8_t *ta_radar_frame(void *session);
void ta_radar_drop(void *session);
uint32_t ta_width(void);
uint32_t ta_height(void);

// Live SOC session: GreyNoise public threat-map feed (shared with the screensaver core) plus Radar.
// Creating a session opens the GreyNoise WebSocket; dropping it lets the feed thread stop.
void ta_soc_set_beta(const char *label);
void ta_soc_set_intel(void *session, void *osint);
void *ta_soc_new(void);
int32_t ta_soc_set_radar(void *session, const uint8_t *body, size_t len, uint64_t received_ms);
// severities: bit 0 malicious, bit 1 suspicious, bit 2 benign. motion: 0 calm, 1 still, 2 realtime.
void ta_soc_set_options(void *session, uint32_t severities, uint32_t motion);
// Layout theme: 0 classic (default), 1 dashboard, 2 overview, 3 threats.
void ta_soc_set_theme(void *session, uint32_t theme);
// City name for the map marker. NULL, empty or unknown clears it. The text is not logged.
void ta_soc_set_viewer_city(void *session, const char *city);
uint32_t ta_soc_set_width(void *session, uint32_t width);
uint32_t ta_soc_width(const void *session);
// Cloudflare icon layer: enabled 0/1 and comma-separated origin codes to hide (e.g. "BR,HK").
void ta_soc_set_radar_layer(void *session, uint32_t enabled, const uint8_t *hidden, size_t len);
// Frame coordinates (1440x900). Same country or open water clears focus. Returns index or -1.
int32_t ta_soc_focus_at(void *session, float x, float y);
// JSON country details into out; returns byte length or 0.
size_t ta_soc_inspect(void *session, float x, float y, uint8_t *out, size_t capacity);
const uint8_t *ta_soc_frame(void *session);
void ta_soc_drop(void *session);

// Globe view (Task 1033): the same shared feed as the SOC session, drawn as a rotating globe with its far side.
// Frame width follows the view's shape (1440 to 2160, 900 high); returns the width in use (0 for NULL).
void *ta_globe_new(void);
uint32_t ta_globe_set_size(void *session, uint32_t width, uint32_t height);
// Same severity mask and motion code as ta_soc_set_options (motion: 0 calm, 1 still, 2 realtime).
void ta_globe_set_options(void *session, uint32_t severities, uint32_t motion);
uint32_t ta_globe_width(const void *session);
const uint8_t *ta_globe_frame(void *session);
void ta_globe_drop(void *session);

// Shared OSINT worker (crates/core/src/osint_ffi.rs). Strings are NUL-terminated UTF-8.
void *ta_osint_start(const char *directory, const char *enabled_json);
void ta_osint_set_enabled(void *handle, const char *enabled_json);
void ta_osint_refresh(void *handle);
// 1 = can be a provider key (16 to 512 printable ASCII characters, no spaces). Ask before saving one.
int32_t ta_osint_key_ok(const uint8_t *key, size_t len);
int32_t ta_osint_set_key(void *handle, const char *source_id, const char *key);
// 0 = queued, -1 = refused (not a public address, source off, bad input). Ask the user first.
int32_t ta_osint_lookup(void *handle, const char *ip);
int32_t ta_osint_lookup_abuse(void *handle, const char *ip);
int32_t ta_osint_set_watch(void *handle, const char *domains_json);
// Writes the page text and returns its full length in bytes.
size_t ta_osint_page(void *handle, const char *source_id, const char *clipboard, uint8_t *out, size_t cap);
size_t ta_osint_status(void *handle, const char *source_id, uint8_t *out, size_t cap);
size_t ta_osint_sources(uint8_t *out, size_t cap);
void ta_osint_drop(void *handle);
// Settings > Updates: one pure update check over the signed feed. Writes at most cap bytes of response
// JSON (no NUL) to out and returns its full length; call with out NULL first to learn the size.
size_t ta_update_check(const uint8_t *feed, size_t feed_len, const uint8_t *signature, size_t signature_len,
                       const char *request_json, uint8_t *out, size_t cap);
/* 0 = the downloaded bytes match the offer (release URL, name, size, SHA-256); 1 URL, 2 name, 3 announced
   size, 4 size differs, 5 SHA-256 differs, 9 offer JSON not understood. */
int32_t ta_update_verify_package(const char *offer_json, const uint8_t *bytes, size_t len);
/* The feed this build reads, as JSON {"feed": url, "signature": url, "test": bool}: the official feed unless
   this is a test-feed build (updater tests) given a test path. Same size/buffer convention as above. */
size_t ta_update_source(uint8_t *out, size_t cap);
