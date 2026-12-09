# Cryptographically Sovereign Multi-Cloud Storage
## A Nested Secret Sharing and Erasure-Coded Architecture for Data Sovereignty Without Sovereign Infrastructure

**Author:** Noah Kimaru  
**Institution:** Kyoto Institute of Technology  
**Supervisor:** Masuda Hideo  
**Updated:** 2026-11-25

---

## Research Objective

Enforce cryptographic key-data separation and master-key availability across multiple cloud providers through one architectural mechanism — without replicating full ciphertext data and without trusting any single provider.

## Architecture (NSS-EC)

Three production-grade cryptographic layers composed in sequence:

```
File
 │
 ├─► Reed-Solomon (zfec k=6, m=3, n=9)  → 9 shards (any 6 reconstruct)
 │
 ├─► AES-256-GCM per shard              → authenticated ciphertext
 │   (key = HKDF-SHA256(master_key, shard_index))
 │
 └─► Shamir SSS (k=2, n=3)             → 3 shares of master key
     stored CROSS-CLOUD (full rotation)

Provider 0 (AWS/Japan)   → shards [0,1,2]  + keys for GCP + SSS share S1
Provider 1 (GCP/APAC)    → shards [3,4,5]  + keys for Azure + SSS share S2
Provider 2 (Azure/US)    → shards [6,7,8]  + keys for AWS + SSS share S3
```

No provider holds the decryption key for its own shards. Any 2 of 3 providers reconstruct the master key. Any 6 of 9 shards reconstruct the file.

## Infrastructure (Silo S3 — 3 x MinIO on TrueNAS)

| Simulated CSP | MinIO endpoint (direct S3) | QUIC proxy (client side) | Bucket |
|---------------|---------------------------|--------------------------|--------|
| AWS / Japan | 133.16.241.50:9000 | 127.0.0.1:14433 | nss-aws |
| GCP / APAC | 133.16.241.50:9010 | 127.0.0.1:14434 | nss-gcp |
| Azure / US | 133.16.241.50:9020 | 127.0.0.1:14435 | nss-azure |

The storage backend is Silo S3: three MinIO instances on TrueNAS, one per simulated CSP, exposing an S3-compatible API. Start the QUIC proxies with `bash infra/start_quic_proxies.sh` before running any test that uploads or downloads.

## Experiment Series

| Test | Name | Dimension |
|------|------|-----------|
| T01 | Throughput: Parallel vs Sequential Transfer | Performance |
| T02 | Network Conditions | Availability |
| T03 | Pipeline Overhead | Performance |
| T04 | One-Cloud Offline Recovery | Availability |
| T05 | Shannon Entropy | Confidentiality |
| T06 | Tamper Detection | Integrity |
| T07 | Threshold Proof | Availability |
| T08 | Key-Data Mismatch | Confidentiality |
| T09 | Provider Replacement Without Exposure | Sovereignty |
| T10 | Erasure Coding on Real CSP Profiles | Availability |
| T11 | Proactive Re-keying | Security |
| T12 | Storage Efficiency | Efficiency |
| T13 | Sequential Cascading Failure | Resilience |
| T14 | Throughput Diagnostic — 4 Stages | Diagnostic |
| T15 | Per-Stage Memory & Time Profiling | Diagnostic |
| T16A | Unencrypted Baseline | Optimisation |
| T16B | Broad RTT Sweep 2–250 ms | Optimisation |
| T16B2 | Dense RTT Sweep 40–60 ms | Optimisation |
| T16B3 | Straddle Zone 49–51 ms | Optimisation |
| T16C | Batch vs Stream Pipeline | Optimisation |
| T16D | Kernel RTO_MIN Fix Attempt | Optimisation |
| T16E | Chunked Upload — 4 MB Chunks | Optimisation |

## Quick Start

```bash
# 1. Start infrastructure
cd infra && docker compose up -d
cd infra && bash tc_netem.sh apply

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run any test
python tests/T01_parallel/run.py
```

## Results

All results saved to `results/<test_id>/run_<n>.json`. Each file contains raw measurements, computed statistics, and environment metadata. Never modify result files — append only.

## Transport Options

- **Default:** boto3 S3-compatible (TCP, BDP-tuned buffers, BBR congestion control)
- **QUIC:** `--transport quic` (aioquic-based, eliminates TCP RTO cliff)
- **Enhanced TCP:** `--transport tcp-enhanced` (BBR + 128 MB buffers + SO_SNDBUF tuning)
