# Adopters

Organizations and services using **DNS-collector** in production. Want to be listed? Open an issue or pull request.

> Note: Adopters list is kept in chronological order.

* [nip.io](https://nip.io) / [sslip.io](https://github.com/cunnie/sslip.io) uses DNS-collector in production to consolidate DNS logs from 3 nameservers into ClickHouse.
* A major European telecom operator uses DNS-collector in production to collect internal network DNS logs and forward them to its SIEM.

---

## Production Case Studies

### nip.io / sslip.io

> "For years I've been looking for a solution to consolidate the logs on one machine, and DNS-collector was the key."
> — Brian Cunnie ([#1396](https://github.com/dmachard/DNS-collector/issues/1396))

| Metric | Value |
|--------|-------|
| Workload | 3 nameservers aggregated into ClickHouse |
| Throughput | ~45,000 DNS queries/s (12h average) |
| Enrichment | GeoIP ASN lookup (`transforms.geoip.mmdb-asn-file`) |
| CPU | < 5% (4-core Proxmox VM, `Intel(R) Xeon(R) D-1736NT @ 2.70GHz`) |
| Memory | 1.4 GB used (64 GB allocated) |
| Storage | Consumer-grade SSDs in ZFS RAIDZ2 (4× WD Blue SN5100 2TB NVMe + 2× WD Blue 3D NAND SATA SSD) |
| Key tuning | ClickHouse `buffer-size: 50000` (default `100` dropped ~90% of records) |

Source: [Issue #1396](https://github.com/dmachard/DNS-collector/issues/1396)
