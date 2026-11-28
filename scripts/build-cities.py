"""Build assets/cities.bin from Natural Earth populated places.

The source file is untrusted. Check its SHA-256, then keep only rows with a
name, an ASCII name, a two-letter country code, in-range coordinates and a
non-negative population. Run with python3 -I. Pass the geojson path as the
only argument. This script does not download anything.
"""

import hashlib
import json
import struct
import sys
import unicodedata
from pathlib import Path

EXPECTED = "fd3fa867a320cbd5c5b6bb5bc550afeec2939fb2cef688e508007282a55ac42f"
# Letters that do not decompose to ASCII under NFKD.
MANUAL = {
    "ß": "ss",
    "Æ": "ae",
    "æ": "ae",
    "Ø": "o",
    "ø": "o",
    "Ł": "l",
    "ł": "l",
    "Đ": "d",
    "đ": "d",
    "Ð": "d",
    "ð": "d",
    "Þ": "th",
    "þ": "th",
    "Œ": "oe",
    "œ": "oe",
    "İ": "i",
    "ı": "i",
    "Ŋ": "n",
    "ŋ": "n",
    "Ħ": "h",
    "ħ": "h",
    "Ŧ": "t",
    "ŧ": "t",
}
MAX_TEXT = 64


def mapped(char):
    """ASCII stand-in for one character, or None when the character stays."""
    if unicodedata.category(char) == "Cf":
        return ""
    if char in MANUAL:
        return MANUAL[char]
    decomposed = unicodedata.normalize("NFKD", char)
    decomposed = "".join(c for c in decomposed if not unicodedata.combining(c))
    if decomposed.isascii() and decomposed.casefold() != char:
        return decomposed.lower()
    if unicodedata.category(char).startswith("L"):
        raise SystemExit(f"no ASCII fold for {char!r} U+{ord(char):04X}")
    return None


def fold(text, table):
    out = []
    for char in text:
        if char in table:
            out.append(table[char])
        elif "A" <= char <= "Z":
            out.append(char.lower())
        else:
            out.append(char)
    return "".join(out)


def e6(value):
    scaled = int(round(float(value) * 1_000_000))
    if scaled < -180_000_000 or scaled > 180_000_000:
        return None
    return scaled


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 -I scripts/build-cities.py GEOJSON")
    blob = Path(sys.argv[1]).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != EXPECTED:
        raise SystemExit("source hash mismatch")
    features = json.loads(blob.decode("utf-8-sig"))["features"]
    seen = set()
    for feature in features:
        props = feature.get("properties") or {}
        for field in ("name", "nameascii"):
            value = props.get(field)
            if isinstance(value, str):
                seen.update(ch for ch in value if not ch.isascii())
    table = {}
    for char in sorted(seen):
        replacement = mapped(char)
        if replacement is not None:
            table[char] = replacement
    rows = []
    rejected = {"name": 0, "country": 0, "coord": 0, "pop": 0}
    for feature in features:
        props = feature.get("properties") or {}
        name = props.get("name")
        ascii_name = props.get("nameascii")
        country = props.get("iso_a2")
        lat = props.get("latitude")
        lon = props.get("longitude")
        pop = props.get("pop_max")
        if (
            not isinstance(name, str)
            or not isinstance(ascii_name, str)
            or not name.strip()
            or not ascii_name.strip()
            or len(name.strip()) > MAX_TEXT
            or len(ascii_name.strip()) > MAX_TEXT
        ):
            rejected["name"] += 1
            continue
        name = name.strip()
        ascii_name = ascii_name.strip()
        if (
            not isinstance(country, str)
            or len(country) != 2
            or not country.isascii()
            or not country.isalpha()
        ):
            rejected["country"] += 1
            continue
        if (
            isinstance(lat, bool)
            or isinstance(lon, bool)
            or not isinstance(lat, (int, float))
            or not isinstance(lon, (int, float))
            or not -90 <= float(lat) <= 90
            or not -180 <= float(lon) <= 180
        ):
            rejected["coord"] += 1
            continue
        lat_e6 = e6(lat)
        lon_e6 = e6(lon)
        if lat_e6 is None or lon_e6 is None or not -90_000_000 <= lat_e6 <= 90_000_000:
            rejected["coord"] += 1
            continue
        if (
            isinstance(pop, bool)
            or not isinstance(pop, (int, float))
            or float(pop) < 0
            or float(pop) != int(pop)
            or int(pop) > 0xFFFFFFFF
        ):
            rejected["pop"] += 1
            continue
        rows.append(
            (
                fold(name, table),
                country.upper(),
                -int(pop),
                name,
                ascii_name,
                lat_e6,
                lon_e6,
                int(pop),
            )
        )
    rows.sort()
    out = bytearray()
    out += b"ATC1"
    out += struct.pack("<HH", 1, len(table))
    for char, replacement in sorted(table.items()):
        raw = char.encode("utf-8")
        repl = replacement.encode("ascii")
        if len(raw) > 255 or len(repl) > 255:
            raise SystemExit("fold entry does not fit")
        out += struct.pack("<B", len(raw)) + raw + struct.pack("<B", len(repl)) + repl
    out += struct.pack("<I", len(rows))
    for _key, country, _neg, name, ascii_name, lat_e6, lon_e6, pop in rows:
        name_b = name.encode("utf-8")
        ascii_b = ascii_name.encode("utf-8")
        if len(name_b) > 255 or len(ascii_b) > 255:
            raise SystemExit("name does not fit")
        out += struct.pack("<B", len(name_b)) + name_b
        out += struct.pack("<B", len(ascii_b)) + ascii_b
        out += country.encode("ascii")
        out += struct.pack("<iiI", lat_e6, lon_e6, pop)
    dest = Path(__file__).resolve().parents[1] / "assets" / "cities.bin"
    dest.write_bytes(out)
    print(
        f"kept {len(rows)} rejected {rejected} "
        f"fold {len(table)} bytes {len(out)}"
    )


if __name__ == "__main__":
    main()
