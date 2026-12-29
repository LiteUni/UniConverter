//! Integration tests for MaxMind Country database selection and loading.

#[cfg(test)]
mod tests {
    use std::path::Path;

    use clash2sing_box_geo::{GeoError, pick_country, read_country_db};
    use maxminddb::geoip2;

    #[test]
    fn prefers_country_over_registered_country_where_they_disagree() {
        let mut record = geoip2::Country::default();
        record.country.iso_code = Some("HK");
        record.registered_country.iso_code = Some("US");
        assert_eq!(pick_country(Some(&record)), Some("HK"));
    }

    #[test]
    fn falls_back_to_registered_country_when_there_is_no_country() {
        let mut record = geoip2::Country::default();
        record.registered_country.iso_code = Some("US");
        assert_eq!(pick_country(Some(&record)), Some("US"));
    }

    #[test]
    fn returns_none_for_miss_or_empty_record() {
        let empty = geoip2::Country::default();
        assert_eq!(pick_country(None), None);
        assert_eq!(pick_country(Some(&empty)), None);
    }

    #[test]
    fn returns_error_when_database_file_is_missing() {
        let result = read_country_db(Path::new("/nonexistent/clash2sing-box-missing.mmdb"));
        assert!(matches!(result, Err(GeoError::OpenDatabase { .. })));
    }
}
