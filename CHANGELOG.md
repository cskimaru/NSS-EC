# Changelog

Every change to the pipeline, the testbed or the protocol, newest first, with the reason
and the tests it affects (PROTOCOL.md criterion 10).

## 2026-12-04 — Protocol v1.0: fixed T01–T16 suite

**Testbed (corrected)**
* Default testbed: HP Z2 client at 133.16.241.60 and TrueNAS at 133.16.241.50 with SeaweedFS S3 on
  8333/8334/8335 (MinIO on 9000/9010/9020 is no longer running). `backend: seaweedfs`.
* T16 real cloud (R2, Wasabi, B2) was a one-day trial: it is now optional and skipped by `run_all.py`
  unless `--with-real-cloud` or `--only T16`.
* Checked against the "multi-cloud paper writing" chat (Nov–Dec 2026):
  * Default transport is QUIC (the whole setup moved to QUIC). The loopback-proxy rule now applies only to
    the shaped performance tests (T13–T15); correctness tests accept a proxy on the client.
  * T15 adds enhanced TCP (`s3-bbr`: BBR + 128 MB BDP buffers), the supervisor's second remedy, next to
    QUIC, plain S3 and 4 MB chunking. The old T16A–E series stays consolidated in one test (T15).
  * T14 hypothesis: RS encode dominates the stall; the client CPU has AES-NI, so AES is not the bottleneck
    (the old "no AES-NI" root cause was wrong).
  * Kept against the chat, with reasons: T08 tests up to 3 provider failures but expects survival of only
    one (2 of 3 CSPs down leaves 3 shards < 6 and 1 share < 2, so recovery is impossible by design);
    reps stay at 10 for correctness and 30 for performance, as in the suite that was running.

**Repository**
* One library, `nssec/` (was `core/`): `pipeline`, `storage`, `harness`, `stats`, `network`, `report`, `config`.
* Tests renumbered to the approved T01–T16 list; each folder has `spec.yaml`, `run.py`, `results/`, `report/`.
  Old → new: T03_tamper → T03, T04 → T04, T05_entropy → T05, T05_adversary → T06, T06 → T07,
  T07 → T08, new T09, T08 → T10, T09 → T11, T10 → T12, T11 → T13, T03_pipeline_overhead + T12 → T14,
  T13 → T15, new T16.
* Credentials and the QUIC TLS private key removed from the repo; they now live in git-ignored
  `config/secrets.yaml` and `infra/quic_proxy.key`. **The old MinIO passwords and the key are still in git
  history: change the MinIO passwords and regenerate the key (`infra/make_quic_cert.sh`).**
* `results/` per test, unique run ids, never overwritten (was `RUN_NUMBER = 1` in every test).
* Old T01 report moved to `archive/legacy_reports/` (it used container results, deleted on 3 Dec).

**Pipeline (affects all tests)**
* Plaintext SHA-256 no longer stored next to each Shamir share. It let any single provider confirm a
  guessed file. Replaced by `file_mac` = HMAC-SHA256 under a key derived from the master key. Share
  metadata now also records `size` and `version`.
* `decode()` decrypts every shard it is given, not only the first six.
* New robust download: reads all available shards and shares, tries share pairs, flags shards that fail
  AES-GCM, verifies the file MAC, and reports which provider misbehaved (used by T03, T07–T11).
* New `rekey()` (T10) and `regenerate()` (T11: rebuild a lost provider from the other two).

**Bugs fixed in the tests**
* Network shaping never applied: `tc_netem.sh` matched SeaweedFS ports 8333–8335 while data went to
  MinIO 9000/9010/9020, on `eth0` while the workstation NIC is `eno1`; the old T13 sweep also addressed
  classes 1:3–1:5 of which only 1:3 existed, with all `tc` errors silenced.
  Replaced by `nssec/network.py`, which matches each provider's real ports and records `tc` state.
* Shaping was egress-only with delay = RTT/2, giving half the intended RTT. Now delay = full RTT on egress.
* QUIC proxies ran on the client (127.0.0.1), so the shaped link carried the proxy's TCP traffic and QUIC
  results did not measure QUIC. Proxies must now run on the storage host; the harness enforces it.
* Old T03 tamper test downloaded only shards 0–5, so tampering with shards 6–8 was never seen.
* Old T04 sampled 10 of the 126 five-shard subsets; now all 126.
* Old T05 measured entropy of encrypted random data, which is high with or without encryption. Now uses
  zeros and structured text too, with an RS-only control and a chi-square test.
* Old T07 (cascading) expected survival of two provider failures; with RS(9,6) and Shamir (2,3) only one
  failure is survivable. T08 now expects an explicit loss report after the second failure.
* Old T05 adversary only attacked provider 0; T06 attacks every provider and every pair.
* Results were labelled "SeaweedFS" while the code used MinIO; the backend is now a config value.

**New tests**
* T09 malicious and stale responses (reviewer 2: concrete attacks; M2 direction: integrity and freshness).
* T16 real multi-cloud validation (supervisor, 1 Oct 2026: real environment).
