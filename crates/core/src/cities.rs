//! Offline lookup of a typed city name. The typed text is never logged.

use std::sync::OnceLock;

/// A typed query longer than this, in Unicode scalars, is ignored.
pub const MAX_QUERY_CHARS: usize = 64;
/// A typed query longer than this, in bytes, is ignored.
pub const MAX_QUERY_BYTES: usize = 128;

const TABLE_BYTES: &[u8] = include_bytes!("../../../assets/cities.bin");

/// One place from the bundled table. Population is not part of the result.
#[derive(Clone, Debug, PartialEq)]
pub struct City {
    pub name: String,
    pub country: String,
    pub latitude: f64,
    pub longitude: f64,
}

struct Row {
    name: String,
    key_name: String,
    key_ascii: String,
    country: String,
    latitude: f64,
    longitude: f64,
    population: u32,
}

struct Table {
    fold: Vec<(char, String)>,
    rows: Vec<Row>,
}

/// Places whose name matches `typed` exactly, largest population first.
///
/// `City, CC` limits the result to that ISO country code. Matching ignores case
/// and accents. An empty query, an unknown name, a partial name and a very long
/// query return nothing.
pub fn lookup(typed: &str) -> Vec<City> {
    if typed.len() > MAX_QUERY_BYTES || typed.chars().nth(MAX_QUERY_CHARS).is_some() {
        return Vec::new();
    }
    let trimmed = typed.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let (city, country) = split_country(trimmed);
    if city.is_empty() {
        return Vec::new();
    }
    let table = table();
    let key = fold(&table.fold, city);
    let mut hits: Vec<&Row> = table
        .rows
        .iter()
        .filter(|row| {
            let same_country = country.as_ref().is_none_or(|code| code == &row.country);
            same_country && (row.key_name == key || row.key_ascii == key)
        })
        .collect();
    hits.sort_by(|left, right| {
        right
            .population
            .cmp(&left.population)
            .then_with(|| left.country.cmp(&right.country))
            .then_with(|| left.name.cmp(&right.name))
    });
    hits.into_iter()
        .map(|row| City {
            name: row.name.clone(),
            country: row.country.clone(),
            latitude: row.latitude,
            longitude: row.longitude,
        })
        .collect()
}

/// The first match from [`lookup`] (largest population), as latitude and longitude.
/// An empty or unknown name is `None`. The typed text is not logged.
pub fn place(typed: &str) -> Option<(f64, f64)> {
    lookup(typed)
        .into_iter()
        .next()
        .map(|city| (city.latitude, city.longitude))
}

fn split_country(trimmed: &str) -> (&str, Option<String>) {
    let Some(split) = trimmed.rfind(',') else {
        return (trimmed, None);
    };
    let name = trimmed[..split].trim();
    let code = trimmed[split + 1..].trim();
    if code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        (name, Some(code.to_ascii_uppercase()))
    } else {
        (trimmed, None)
    }
}

fn fold(table: &[(char, String)], text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for char in text.chars() {
        if let Ok(index) = table.binary_search_by_key(&char, |entry| entry.0) {
            out.push_str(&table[index].1);
        } else if char.is_ascii_uppercase() {
            out.push(char.to_ascii_lowercase());
        } else {
            out.push(char);
        }
    }
    out
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| load(TABLE_BYTES).expect("bundled city table"))
}

fn load(bytes: &[u8]) -> Result<Table, &'static str> {
    let mut cursor = 0;
    if take(bytes, &mut cursor, 4)? != b"ATC1" {
        return Err("city table magic");
    }
    if u16(bytes, &mut cursor)? != 1 {
        return Err("city table version");
    }
    let fold_len = u16(bytes, &mut cursor)? as usize;
    let mut accents = Vec::with_capacity(fold_len);
    for _ in 0..fold_len {
        let raw = text(bytes, &mut cursor)?;
        let mut scalars = raw.chars();
        let Some(letter) = scalars.next() else {
            return Err("empty fold character");
        };
        if scalars.next().is_some() {
            return Err("fold character is not one scalar");
        }
        let replacement = text(bytes, &mut cursor)?;
        if !replacement.is_ascii() {
            return Err("fold replacement is not ASCII");
        }
        accents.push((letter, replacement.to_string()));
    }
    if accents.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err("fold table is not strictly sorted");
    }
    let count = u32(bytes, &mut cursor)? as usize;
    if count > 100_000 {
        return Err("city table is too large");
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let name = text(bytes, &mut cursor)?.to_string();
        let ascii = text(bytes, &mut cursor)?;
        let country_bytes = take(bytes, &mut cursor, 2)?;
        if !country_bytes.iter().all(|byte| byte.is_ascii_uppercase()) {
            return Err("country code");
        }
        let country = std::str::from_utf8(country_bytes)
            .map_err(|_| "country code")?
            .to_string();
        let latitude = i32(bytes, &mut cursor)?;
        let longitude = i32(bytes, &mut cursor)?;
        if !(-90_000_000..=90_000_000).contains(&latitude)
            || !(-180_000_000..=180_000_000).contains(&longitude)
        {
            return Err("coordinate");
        }
        let population = u32(bytes, &mut cursor)?;
        let key_name = fold(&accents, &name);
        let key_ascii = fold(&accents, ascii);
        if name.is_empty() || ascii.is_empty() || key_name.is_empty() || key_ascii.is_empty() {
            return Err("empty city name");
        }
        rows.push(Row {
            key_name,
            key_ascii,
            name,
            country,
            latitude: f64::from(latitude) / 1_000_000.0,
            longitude: f64::from(longitude) / 1_000_000.0,
            population,
        });
    }
    if cursor != bytes.len() {
        return Err("city table trailing bytes");
    }
    Ok(Table {
        fold: accents,
        rows,
    })
}

fn text<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a str, &'static str> {
    let len = *bytes.get(*cursor).ok_or("truncated city table")? as usize;
    *cursor += 1;
    let raw = take(bytes, cursor, len)?;
    std::str::from_utf8(raw).map_err(|_| "city name is not UTF-8")
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], &'static str> {
    let end = cursor.checked_add(len).ok_or("truncated city table")?;
    let raw = bytes.get(*cursor..end).ok_or("truncated city table")?;
    *cursor = end;
    Ok(raw)
}

fn u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, &'static str> {
    let raw = take(bytes, cursor, 2)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, &'static str> {
    let raw = take(bytes, cursor, 4)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn i32(bytes: &[u8], cursor: &mut usize) -> Result<i32, &'static str> {
    let raw = take(bytes, cursor, 4)?;
    Ok(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
mod tests {
    use super::{lookup, table, MAX_QUERY_BYTES, MAX_QUERY_CHARS};

    fn near(got: f64, expect: f64) {
        assert!(
            (got - expect).abs() < 1e-5,
            "coordinate differs from the bundled place"
        );
    }

    #[test]
    fn stockholm_and_goteborg_without_accents() {
        let stockholm = lookup("Stockholm");
        assert_eq!(stockholm.len(), 1);
        assert_eq!(stockholm[0].name, "Stockholm");
        assert_eq!(stockholm[0].country, "SE");
        near(stockholm[0].latitude, 59.352706);
        near(stockholm[0].longitude, 18.095389);
        assert_eq!(lookup("stockholm, se"), stockholm);
        let goteborg = lookup("Goteborg");
        assert_eq!(goteborg.len(), 1);
        assert_eq!(goteborg[0].name, "Göteborg");
        assert_eq!(goteborg[0].country, "SE");
        near(goteborg[0].latitude, 57.750001);
        near(goteborg[0].longitude, 12.000032);
        assert_eq!(lookup("Göteborg"), goteborg);
        assert_eq!(lookup("GOTEBORG"), goteborg);
        assert!(lookup("Gote").is_empty());
        assert!(lookup("Stock").is_empty());
    }

    #[test]
    fn ambiguous_name_uses_population_then_country_code() {
        let london = lookup("London");
        assert_eq!(
            london
                .iter()
                .map(|city| city.country.as_str())
                .collect::<Vec<_>>(),
            ["GB", "CA", "US"]
        );
        near(london[0].latitude, 51.501941);
        near(london[0].longitude, -0.118668);
        let canada = lookup("London, CA");
        assert_eq!(canada.len(), 1);
        assert_eq!(canada[0].country, "CA");
        near(canada[0].latitude, 42.969999);
        near(canada[0].longitude, -81.249987);
        assert!(lookup("London, NO").is_empty());
    }

    #[test]
    fn unknown_empty_and_overlong_match_nothing() {
        assert!(lookup("Nopeville").is_empty());
        assert!(lookup("").is_empty());
        assert!(lookup("   ").is_empty());
        assert!(lookup(&"S".repeat(MAX_QUERY_CHARS + 1)).is_empty());
        assert!(lookup(&"a".repeat(MAX_QUERY_BYTES + 1)).is_empty());
    }

    #[test]
    fn every_bundled_row_has_valid_coordinates() {
        let rows = &table().rows;
        assert!(!rows.is_empty());
        for row in rows {
            assert!((-90.0..=90.0).contains(&row.latitude));
            assert!((-180.0..=180.0).contains(&row.longitude));
            assert_eq!(row.country.len(), 2);
            assert!(row.country.bytes().all(|byte| byte.is_ascii_uppercase()));
            assert!(!row.name.is_empty());
            assert!(!row.key_name.is_empty());
            assert!(!row.key_ascii.is_empty());
        }
    }
}
