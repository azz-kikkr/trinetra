"""Generates the synthetic MMDB fixtures used by src/mmdb tests (IPinfo-style schemas).

All data is invented: documentation address ranges (RFC 5737, RFC 3849) and documentation
AS numbers (RFC 5398). Requires `pip install mmdb-writer==0.2.5 netaddr`.
Run from this folder: python make_synthetic_mmdb.py
"""
from mmdb_writer import MMDBWriter
from netaddr import IPSet

ASN = [
    ("192.0.2.0/24", {"asn": "AS64496", "as_name": "Example Transit Inc.", "as_domain": "example.net"}),
    ("198.51.100.0/24", {"asn": "AS64511", "as_name": "Documentation Hosting, a.s.", "as_domain": "example.org"}),
    ("2001:db8:1::/48", {"asn": "AS65536", "as_name": "Example IPv6 Network", "as_domain": "example.com"}),
]
LOCATION = [
    ("192.0.2.0/24", {"country_code": "CA", "country": "Canada", "city": "Example City"}),
    ("198.51.100.0/24", {"country_code": "JP", "country": "Japan", "city": "Example Town"}),
    ("2001:db8:1::/48", {"country_code": "DE", "country": "Germany", "city": "Beispielstadt"}),
]
LITE = [
    ("203.0.113.0/25", {"asn": "AS64500", "as_name": "Lite Example One", "as_domain": "example.net",
                        "country_code": "US", "country": "United States", "continent_code": "NA", "continent": "North America"}),
    ("203.0.113.128/25", {"asn": "AS64501", "as_name": "Lite Example Two, Ltd.", "as_domain": "example.org",
                          "country_code": "IN", "country": "India", "continent_code": "AS", "continent": "Asia"}),
    ("2001:db8:2::/48", {"asn": "AS64502", "as_name": "Lite Example IPv6", "as_domain": "example.com",
                         "country_code": "FR", "country": "France", "continent_code": "EU", "continent": "Europe"}),
]

for name, database_type, rows in [
    ("synthetic_asn.mmdb", "synthetic-asn", ASN),
    ("synthetic_location.mmdb", "synthetic-location", LOCATION),
    ("synthetic_lite.mmdb", "synthetic-lite", LITE),
]:
    w = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type=database_type,
                   description={"en": "Synthetic test data (documentation ranges and ASNs)"})
    for cidr, record in rows:
        w.insert_network(IPSet([cidr]), record)
    w.to_db_file(name)
    print("wrote", name)
