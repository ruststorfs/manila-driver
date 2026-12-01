# RustStorFS OpenStack Manila Shared File Systems Driver

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0ea5e9?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-v1.3.0-f97316?style=flat-square)](https://github.com/ruststorfs/ruststorfs)
[![Website](https://img.shields.io/badge/website-ruststorfs.com-10b981?style=flat-square)](https://ruststorfs.com)
[![Unit Tests](https://github.com/ruststorfs/manila-driver/actions/workflows/ci.yml/badge.svg)](https://github.com/ruststorfs/manila-driver/actions/workflows/ci.yml)

Official OpenStack Manila Shared File Systems Driver (`RuststorFSDriver`) for **[RustStorFS](https://ruststorfs.com)** — ultra-high-performance distributed file system written in 100% Safe Rust.

> **Architecture Reference:** See [09-openstack-manila-integration.md](https://github.com/ruststorfs/ruststorfs/blob/main/docs/architecture/09-openstack-manila-integration.md) for the full Zero-Trust Direct Connect architecture, Virtual Inode Jailing, and comparison vs. `virtiofs` and NFS-Ganesha.

---

## Supported Capabilities

- **Full Share Lifecycle:** `create_share`, `delete_share`, online `extend_share`, safe `shrink_share` (with data-loss guard), `ensure_share`, and live `get_share_stats`.
- **Instant Copy-on-Write Snapshots & Clones:** `create_snapshot`, `create_snapshot_cow`, `delete_snapshot`, and `create_share_from_snapshot`.
- **Zero-Trust Direct Connect Access Control:** `allow_access`, `deny_access`, and `update_access` issue IP-anchored, HMAC-SHA256 signed **Opaque Mount Tickets** with `< 1 ms` epoch-based cluster-wide revocation (zero plaintext mount paths, 0% compute-host CPU proxy tax).
- **Automatic Keystone Multi-Tenancy:** Maps OpenStack Keystone `project_id` automatically onto RustStorFS's 3-tier `Tenant -> Volume -> Subvolume` hierarchy with hard capacity and inode quotas.

---

## Installation

Install directly into your OpenStack Manila virtual environment (or system Python on `manila-share` nodes):

```bash
pip install git+https://github.com/ruststorfs/manila-driver.git
```

---

## Configuration (`manila.conf`)

```ini
[DEFAULT]
enabled_share_backends = ruststorfs

[ruststorfs]
share_driver = manila.share.drivers.ruststorfs.driver.RuststorFSDriver
share_backend_name = RUSTSTORFS
driver_handles_share_servers = False
ruststorfs_mds_addr = 203.0.113.11:9000
ruststorfs_rstcli_path = /usr/local/bin/rstcli
ruststorfs_default_pool_id = 1
ruststorfs_ticket_ttl = 86400
ruststorfs_auto_create_tenant = True
ruststorfs_auto_create_volume = True
```

---

## Running Standalone Unit Tests

```bash
PYTHONPATH=. python3 -m unittest tests.test_manila_driver.TestRuststorFSDriverUnit -v
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
