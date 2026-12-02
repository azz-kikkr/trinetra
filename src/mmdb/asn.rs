use crate::mmdb::types::mmdb_asn_entry::MmdbAsnEntry;
use crate::mmdb::types::mmdb_reader::MmdbReader;
use crate::networking::types::asn::Asn;
use std::net::IpAddr;

pub const ASN_MMDB: &[u8] = include_bytes!("../../resources/DB/dbip-asn-lite.mmdb");

#[allow(clippy::module_name_repetitions)]
pub fn get_asn(address: &IpAddr, asn_db_reader: &MmdbReader) -> Asn {
    if let Some(res) = asn_db_reader.lookup::<MmdbAsnEntry>(*address) {
        return res.get_asn();
    }
    Asn::default()
}

#[cfg(test)]
mod tests {
    use crate::mmdb::asn::{ASN_MMDB, get_asn};
    use crate::mmdb::types::mmdb_reader::MmdbReader;
    use std::net::IpAddr;
    use std::str::FromStr;

    #[test]
    fn test_get_asn_with_default_reader() {
        let reader_1 = MmdbReader::from(&String::from("unknown path"), ASN_MMDB);
        assert!(matches!(reader_1, MmdbReader::Default(_)));
        let reader_2 = MmdbReader::from(&String::new(), ASN_MMDB);
        assert!(matches!(reader_2, MmdbReader::Default(_)));
        let reader_3 = MmdbReader::from(&String::from("resources/repository/hr.png"), ASN_MMDB);
        assert!(matches!(reader_3, MmdbReader::Default(_)));
        let reader_4 = MmdbReader::from(&String::from("resources/DB/dbip-asn-lite.mmdb"), ASN_MMDB);
        assert!(matches!(reader_4, MmdbReader::Custom(_)));
        let reader_5 = MmdbReader::from(&String::from("resources/DB/dbip-asn-lite.mmdb"), &[]);
        assert!(matches!(reader_5, MmdbReader::Custom(_)));

        for reader in vec![reader_1, reader_2, reader_3, reader_4, reader_5] {
            // known IP
            let res = get_asn(&IpAddr::from([8, 8, 8, 8]), &reader);
            assert_eq!(res.code, "15169");
            assert_eq!(res.name, "Google LLC");

            // another known IP
            let res = get_asn(&IpAddr::from([78, 35, 248, 93]), &reader);
            assert_eq!(res.code, "8422");
            assert_eq!(
                res.name,
                "NetCologne Gesellschaft fur Telekommunikation mbH"
            );

            // known IPv6
            let res = get_asn(&IpAddr::from_str("2806:230:2057::").unwrap(), &reader);
            assert_eq!(res.code, "11888");
            assert_eq!(res.name, "Television Internacional, S.A. de C.V.");

            // unknown IP
            let res = get_asn(&IpAddr::from([127, 0, 0, 1]), &reader);
            assert_eq!(res.code, "");
            assert_eq!(res.name, "");

            // unknown IPv6
            let res = get_asn(&IpAddr::from_str("::1").unwrap(), &reader);
            assert_eq!(res.code, "");
            assert_eq!(res.name, "");
        }
    }

    /// IPinfo-style ASN database (`asn` as text, `as_name`); synthetic documentation data.
    #[test]
    fn test_get_asn_with_custom_ipinfo_single_reader() {
        let path = String::from("resources/test/synthetic_asn.mmdb");
        for reader in [MmdbReader::from(&path, ASN_MMDB), MmdbReader::from(&path, &[])] {
            assert!(matches!(reader, MmdbReader::Custom(_)));
            let res = get_asn(&IpAddr::from([192, 0, 2, 28]), &reader);
            assert_eq!((res.code.as_str(), res.name.as_str()), ("AS64496", "Example Transit Inc."));
            let res = get_asn(&IpAddr::from([198, 51, 100, 0]), &reader);
            assert_eq!((res.code.as_str(), res.name.as_str()), ("AS64511", "Documentation Hosting, a.s."));
            let res = get_asn(&IpAddr::from_str("2001:db8:1::5").unwrap(), &reader);
            assert_eq!((res.code.as_str(), res.name.as_str()), ("AS65536", "Example IPv6 Network"));
            for unknown in ["127.0.0.1", "::1", "203.0.113.1"] {
                let res = get_asn(&IpAddr::from_str(unknown).unwrap(), &reader);
                assert_eq!((res.code.as_str(), res.name.as_str()), ("", ""), "{unknown}");
            }
        }
    }

    /// IPinfo-style combined ("lite") database: ASN and country in one record.
    #[test]
    fn test_get_asn_with_custom_ipinfo_combined_reader() {
        let path = String::from("resources/test/synthetic_lite.mmdb");
        for reader in [MmdbReader::from(&path, ASN_MMDB), MmdbReader::from(&path, &[])] {
            assert!(matches!(reader, MmdbReader::Custom(_)));
            let res = get_asn(&IpAddr::from([203, 0, 113, 1]), &reader);
            assert_eq!((res.code.as_str(), res.name.as_str()), ("AS64500", "Lite Example One"));
            let res = get_asn(&IpAddr::from([203, 0, 113, 200]), &reader);
            assert_eq!((res.code.as_str(), res.name.as_str()), ("AS64501", "Lite Example Two, Ltd."));
            let res = get_asn(&IpAddr::from_str("2001:db8:2::1").unwrap(), &reader);
            assert_eq!((res.code.as_str(), res.name.as_str()), ("AS64502", "Lite Example IPv6"));
            for unknown in ["127.0.0.1", "::1"] {
                let res = get_asn(&IpAddr::from_str(unknown).unwrap(), &reader);
                assert_eq!((res.code.as_str(), res.name.as_str()), ("", ""), "{unknown}");
            }
        }
    }
}
