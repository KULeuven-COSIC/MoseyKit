# Data

What was replaced in the stored runs before release. No original value is kept anywhere in the package.

- Device names, global IPv6 prefixes, public IPv4 hosts, carrier names, the country code, the time zone, SIM identifiers and home-directory paths are replaced with stable placeholders.
- Relations survive. One device keeps one name in every file. Each real `/64` maps to one documentation prefix under `2001:db8::/32`, with the 64-bit interface identifier kept. Each public IPv4 host maps to one host. The country code reads `XA` or `XAA`, user-assigned ISO 3166-1 codes that belong to no country.
- Link-local addresses, RFC 1918 addresses, public resolvers and the application's obfuscated class and method names are as the devices emitted them. So are link-layer addresses, except in the passive capture `09_supporting/results/awdl_tracking_20260810_095848/`, where every link-layer address is a consistent pseudonym (`fa:ce:00:00:00:01` onwards, and `02:02:02:02:02:02` for the injector). The AWDL identifiers in that capture are salted hashes in `frames.csv` and consistent eight-digit pseudonyms in the text outputs.
- Names and AirDrop sender identifiers of third-party devices in the analysis notes, and one account identifier and email address in a device log, are replaced with `X` characters of the same length.
- Binary packet captures are not rewritten, apart from one length-preserving replacement recorded in `03_election/results/README.md`.
- Image metadata is stripped, including one GPS position in the delivered payload. `tools/strip_image_metadata.py --check` re-reads any image and prints `clean` or names what it found.
- One 63 MB AWDL daemon log is withheld, because it records every device the adapter heard.
