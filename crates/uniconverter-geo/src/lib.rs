//! Entry-point `GeoIP` lookup and DNS resolution for annotating IR proxy documents.

#![expect(
    clippy::multiple_crate_versions,
    reason = "hickory-resolver 0.26 pulls duplicate transitive dependency versions"
)]

mod annotate;
mod country_db;
mod resolver;

use std::path::PathBuf;

// Ensures the `std` critical-section implementation required by hickory-resolver 0.26.4 is linked.
use critical_section as _;
use hickory_resolver::net::NetError;
use maxminddb::MaxMindDbError;
use thiserror::Error;

pub use self::annotate::{DEFAULT_CONCURRENCY, EntryGeoOptions, annotate_entry_geo};
pub use self::country_db::{CountryDb, CountryLookup, pick_country, read_country_db};
pub use self::resolver::{HostResolver, ResolveFuture, SystemResolver};

/// Error returned when loading a MaxMind Country database or initializing DNS resolution.
#[derive(Debug, Error)]
pub enum GeoError {
    /// Reading or parsing the MaxMind `.mmdb` file failed.
    #[error("failed to open MaxMind Country database \"{path}\": {source}")]
    OpenDatabase {
        /// Path that failed to load.
        path: PathBuf,
        /// Underlying `maxminddb` error.
        #[source]
        source: MaxMindDbError,
    },
    /// Initializing the system DNS resolver failed.
    #[error("failed to initialize system DNS resolver: {source}")]
    InitResolver {
        /// Underlying `hickory-resolver` error.
        #[source]
        source: NetError,
    },
}
