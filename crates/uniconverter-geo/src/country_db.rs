use std::net::IpAddr;
use std::path::Path;

use maxminddb::{Reader, geoip2};

use crate::GeoError;

/// Maps an IP address to an ISO country code, or `None` when the database has no answer.
pub trait CountryLookup: Sync {
    /// Looks up the ISO 3166-1 alpha-2 country code for `address`.
    fn lookup(&self, address: IpAddr) -> Option<String>;
}

impl<F> CountryLookup for F
where
    F: Fn(IpAddr) -> Option<String> + Sync,
{
    fn lookup(&self, address: IpAddr) -> Option<String> {
        self(address)
    }
}

/// Loaded MaxMind Country `.mmdb` database implementing [`CountryLookup`].
#[derive(Debug)]
pub struct CountryDb {
    reader: Reader<Vec<u8>>,
}

impl CountryLookup for CountryDb {
    fn lookup(&self, address: IpAddr) -> Option<String> {
        let result = self.reader.lookup(address).ok()?;
        let record = result.decode::<geoip2::Country<'_>>().ok()?;
        pick_country(record.as_ref()).map(str::to_owned)
    }
}

/// Picks the country ISO code from a MaxMind Country record.
///
/// `registered_country` is a fallback, never a preference. Anycast ranges, including
/// Cloudflare's (behind which plenty of entry hosts sit), carry no `country` at all, so
/// without the fallback they go unlabelled. Where both exist they can disagree (for example,
/// an Alibaba Hong Kong address reports `country: HK` and `registered_country: US`), and
/// `country` describes where traffic enters.
#[must_use]
pub fn pick_country<'a>(found: Option<&'a geoip2::Country<'a>>) -> Option<&'a str> {
    let record = found?;
    record
        .country
        .iso_code
        .or(record.registered_country.iso_code)
}

/// Loads a MaxMind Country `.mmdb` database from disk into memory.
///
/// # Errors
///
/// Returns [`GeoError::OpenDatabase`] when the file cannot be read or parsed as a valid
/// MaxMind database.
pub fn read_country_db(path: &Path) -> Result<CountryDb, GeoError> {
    let reader = Reader::open_readfile(path).map_err(|source| GeoError::OpenDatabase {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(CountryDb { reader })
}
