use crate::countries::types::country::Country;
use crate::mmdb::types::mmdb_country_entry::MmdbCountryEntry;
use crate::mmdb::types::mmdb_reader::MmdbReader;
use std::net::IpAddr;

pub const COUNTRY_MMDB: &[u8] = include_bytes!("../../resources/DB/dbip-country-lite.mmdb");

#[allow(clippy::module_name_repetitions)]
pub fn get_country(address: &IpAddr, country_db_reader: &MmdbReader) -> Country {
    if let Some(res) = country_db_reader.lookup::<MmdbCountryEntry>(*address) {
        return res.get_country();
    }
    Country::ZZ // unknown
}

#[cfg(test)]
mod tests {
    use crate::countries::types::country::Country;
    use crate::mmdb::country::{COUNTRY_MMDB, get_country};
    use crate::mmdb::types::mmdb_reader::MmdbReader;
    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn test_get_country_with_default_reader() {
        let reader_1 = MmdbReader::from(&String::from("unknown path"), COUNTRY_MMDB);
        assert!(matches!(reader_1, MmdbReader::Default(_)));
        let reader_2 = MmdbReader::from(&String::new(), COUNTRY_MMDB);
        assert!(matches!(reader_2, MmdbReader::Default(_)));
        let reader_3 = MmdbReader::from(&String::from("resources/repository/hr.png"), COUNTRY_MMDB);
        assert!(matches!(reader_3, MmdbReader::Default(_)));
        let reader_4 = MmdbReader::from(
            &String::from("resources/DB/dbip-country-lite.mmdb"),
            COUNTRY_MMDB,
        );
        assert!(matches!(reader_4, MmdbReader::Custom(_)));
        let reader_5 = MmdbReader::from(&String::from("resources/DB/dbip-country-lite.mmdb"), &[]);
        assert!(matches!(reader_5, MmdbReader::Custom(_)));

        for reader in vec![reader_1, reader_2, reader_3, reader_4, reader_5] {
            // known IP
            let res = get_country(&IpAddr::from([8, 8, 8, 8]), &reader);
            assert_eq!(res, Country::US);

            // another known IP
            let res = get_country(&IpAddr::from([78, 35, 248, 93]), &reader);
            assert_eq!(res, Country::DE);

            // known IPv6
            let res = get_country(&IpAddr::from_str("2806:230:2057::").unwrap(), &reader);
            assert_eq!(res, Country::MX);

            // unknown IP
            let res = get_country(&IpAddr::from([127, 0, 0, 1]), &reader);
            assert_eq!(res, Country::ZZ);

            // unknown IPv6
            let res = get_country(&IpAddr::from_str("::1").unwrap(), &reader);
            assert_eq!(res, Country::ZZ);
        }
    }

    /// IPinfo-style location database (`country_code`); synthetic documentation data.
    #[test]
    fn test_get_country_with_custom_ipinfo_single_reader() {
        let path = String::from("resources/test/synthetic_location.mmdb");
        for reader in [MmdbReader::from(&path, COUNTRY_MMDB), MmdbReader::from(&path, &[])] {
            assert!(matches!(reader, MmdbReader::Custom(_)));
            assert_eq!(get_country(&IpAddr::from([192, 0, 2, 1]), &reader), Country::CA);
            assert_eq!(get_country(&IpAddr::from([198, 51, 100, 7]), &reader), Country::JP);
            assert_eq!(get_country(&IpAddr::from_str("2001:db8:1::1").unwrap(), &reader), Country::DE);
            assert_eq!(get_country(&IpAddr::from([127, 0, 0, 1]), &reader), Country::ZZ);
            assert_eq!(get_country(&IpAddr::from_str("::1").unwrap(), &reader), Country::ZZ);
        }
    }

    /// IPinfo-style combined ("lite") database: the country comes from the same record as the ASN.
    #[test]
    fn test_get_country_with_custom_ipinfo_combined_reader() {
        let path = String::from("resources/test/synthetic_lite.mmdb");
        for reader in [MmdbReader::from(&path, COUNTRY_MMDB), MmdbReader::from(&path, &[])] {
            assert!(matches!(reader, MmdbReader::Custom(_)));
            assert_eq!(get_country(&IpAddr::from([203, 0, 113, 1]), &reader), Country::US);
            assert_eq!(get_country(&IpAddr::from([203, 0, 113, 129]), &reader), Country::IN);
            assert_eq!(get_country(&IpAddr::from_str("2001:db8:2::9").unwrap(), &reader), Country::FR);
            assert_eq!(get_country(&IpAddr::from([127, 0, 0, 1]), &reader), Country::ZZ);
        }
    }
}
