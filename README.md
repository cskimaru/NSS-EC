# Cryptographically Sovereign Multi-Cloud Storage
## A Nested Secret Sharing and Erasure-Coded Architecture for Data Sovereignty Without Sovereign Infrastructure

**Author:** Noah Kimaru · **Institution:** Kyoto Institute of Technology · **Supervisor:** Masuda Hideo

This is the final thesis repository. The earlier NSS work (SNPD 2026, tests T1–T17)
stays in `cskimaru/nested-sss-project` as the archive.

## Architecture (NSS-EC)

```
File
 ├─► Reed-Solomon RS(9,6), zfec      → 9 shards, any 6 rebuild the file
 ├─► AES-256-GCM per shard           → key_i = HKDF-SHA256(master_key, "nss-ec-shard-i")
 └─► Shamir (2,3) over GF(2^521 − 1) → one share of the master key per provider

Provider 0 → shards 0,1,2 + Shamir share 1 + AES keys for provider 1's shards
Provider 1 → shards 3,4,5 + Shamir share 2 + AES keys for provider 2's shards
Provider 2 → shards 6,7,8 + Shamir share 3 + AES keys for provider 0's shards
```

No provider holds the key for the shards it stores (full-rotation placement). Any two
providers rebuild the master key; any six shards rebuild the file. File integrity is
checked with an HMAC under a key derived from the master key, so no provider can
confirm a guessed file.

## Repository layout

```
NSS-EC/
├── PROTOCOL.md          the fixed test protocol, acceptance criteria and report template
├── CHANGELOG.md         every design or testbed change, dated, with the reason
├── run_all.py           runs T01–T16 (also --dry-run, --report)
├── config/
│   ├── testbed.yaml     endpoints, network profiles, standard sizes and reps, approved host
│   └── secrets.example.yaml   copy to secrets.yaml (git-ignored)
├── nssec/               the library
│   ├── pipeline.py      RS + AES-GCM + HKDF + Shamir + placement rule + file MAC
│   ├── storage.py       S3 / QUIC / in-memory stores; upload, robust download, rekey, regenerate
│   ├── harness.py       run ids, host and git checks, environment capture, acceptance
│   ├── stats.py         mean, SD, median, 95 % CI, IQR outliers
│   ├── network.py       per-provider tc-netem profiles
│   └── report.py        Word report in the fixed format
├── tests/T01_…/ … T16_…/   spec.yaml, run.py, results/, report/
├── unit_tests/          pytest: library checks and a dry run of every test
├── infra/               QUIC proxy, certificate script, SeaweedFS compose file
├── thesis/              LaTeX thesis
├── docs/                research gap
└── archive/             superseded material kept for traceability
```

## The 16 tests

| ID | Test | Property | RQ |
| --- | --- | --- | --- |
| T01 | Full-rotation key placement | Confidentiality (sovereignty) | RQ1 |
| T02 | Shamir (2,3) threshold | Confidentiality | RQ2 |
| T03 | AES-256-GCM tamper detection | Integrity | RQ1 |
| T04 | RS(9,6) exhaustive threshold | Availability | RQ2 |
| T05 | Ciphertext entropy and single-provider leakage | Confidentiality | RQ1 |
| T06 | Adversary: subpoena, collusion, brute force | Confidentiality | RQ3 |
| T07 | Single provider failure recovery | Availability | RQ5 |
| T08 | Cascading provider failure | Availability | RQ5 |
| T09 | Malicious and stale provider responses | Integrity | RQ3 |
| T10 | Proactive rekeying | Confidentiality over time | RQ5 |
| T11 | Provider replacement without plaintext exposure | Sovereignty | RQ5 |
| T12 | Storage overhead | Efficiency | RQ4 |
| T13 | Same-hardware baseline comparison | Cost of security | RQ4 |
| T14 | Pipeline profiling | Performance | RQ4 |
| T15 | Network conditions: RTT, loss, transport | Performance | RQ4 |
| T16 | Real multi-cloud validation (optional) | All, real conditions | RQ1–RQ5 |

Each test's hypothesis, parameters and pass criteria are in its `spec.yaml`.

## Testbed

| Emulated provider | Endpoint | Network profile (RTT / rate / loss) |
| --- | --- | --- |
| CSP0-Japan | 133.16.241.50:8333 | 2 ms / 1 Gbit/s / 0 % |
| CSP1-APAC | 133.16.241.50:8334 | 80 ms / 100 Mbit/s / 0.01 % |
| CSP2-US | 133.16.241.50:8335 | 180 ms / 50 Mbit/s / 0.02 % |

Client: HP Z2 SFF G4 workstation at 133.16.241.60 (encoding, sharding, encryption, key rotation).
Storage: TrueNAS SCALE 25 at 133.16.241.50 running SeaweedFS S3 (`infra/docker-compose.yml`), which replaced MinIO.
Real cloud providers (T16) are optional and not part of the default run. Shaping: `tc` HTB + netem on
the client NIC, one class per provider (`python -m nssec.network status`).

## Quick start

```bash
pip install -r requirements.txt
python -m pytest unit_tests -q            # 54 checks, includes a dry run of every test
python run_all.py --dry-run --report      # any machine; in-memory storage; not thesis data

# On the workstation:
cp config/secrets.example.yaml config/secrets.yaml   # fill in
sudo -E python run_all.py --only T01 --report
```

Results: `tests/<T..>/results/run_<run-id>.json` (never overwritten).
Reports: `tests/<T..>/report/<T..>_report_<run-id>.docx`.
