# A Controlled Evaluation of Active, Passive, and Hybrid IPv6 Device Discovery Under Varying Host Activity and Neighbor Cache Conditions

Temur Tursunboev · Riga Technical University · Bachelor thesis

## Reproduce the results

From the repository root, run the following command using Python 3.10 or later. No network, virtual machines or third-party Python packages are needed.

```bash
python3 tools/reproduce.py
```

This rewrites four derived CSV files in `results/`. It leaves the source CSVs intact. Blank measurements are undefined or unobserved. Zero is a measured value.

| Chapter 4 | Input under data/ | Result |
|---|---|---|
| 4.2, 4.4, 4.9 | comparison_summary.csv and per_run_metrics.csv | comparison.csv |
| 4.3, 4.8 | h2_dataset_summary.csv | activity.csv |
| 4.5 | churn_results.csv | Five address replacements checked |
| 4.7 | initial/ and integrated/ (original IDS outputs) | ids.csv (Tables 4.5 and 4.6) |
| 4.8 | per_run_metrics.csv | validation.csv |

## Interpretation

The same two Linux endpoints were observed repeatedly. The independent inventory identified the two targets. Multiple addresses per target counted once. The retrospective selection rule requires both endpoints in all five blocks of a condition, then minimises the mean transmitted discovery requests.

* Low activity after removal of current global cache entries. Active discovery used 10 requests across five blocks. Access to history restored hybrid recall from 0% to 100% but required 14 requests. Both endpoints together account for ten detection opportunities.
* Periodic activity. Passive and both hybrid configurations reached full recall with zero additional requests. Passive monitoring required no router records.
* The separate H2 passive experiment used four profiles and five runs each. Low-activity mean recall was 20%. Do not pool it with the integrated low-activity observations. Mean observation times include only successful detections. Validation time excludes the preceding observation window and history collection.

## Evidence and limits

The CSVs come from the completed laboratory batches. The H2 and rotation summaries omit local PCAP path columns. The successful retry counts once. The configuration summary in `config/design.json` describes the observation windows and schedules. Profiles used timing derived from [UNSW-IoTraffic](https://iotanalytics.unsw.edu.au/unsw-iotraffic.html) and [MIRAGE-2019](https://doi.org/10.5281/zenodo.23158592). The laboratory workload used synthetic ICMPv6 events.

The IDS table is calculated from both original summary.csv files. The script checks the integrated records against capture_plan.csv and grouped_summary.csv. Of 80 integrated monitoring files, 47 contained packets and 33 were empty. The 47 processed files plus 20 earlier files produced zero ET Open alerts. The integrated manifest records one control alert (SID 9900002). The initial control is outside this package. Blank alert cells indicate no processed files. Capture viewpoints can overlap. These counts do not measure unique incidents or prove undetectability.

## Optional private checks

Original archives are identified by SHA-256 in `config/private_inputs.sha256`. Keep them outside this repository. For a local copy of the integrated evidence, set BATCH to the extracted batch folder and ARCHIVE to the original archive. Use fresh output folders.

```bash
python3 tools/independent_h1h3_audit.py --batch-dir "$BATCH" --archive "$ARCHIVE" --output-dir audit
python3 tools/export_final_tables.py --audit-json audit/audit_results.json --output-dir tables
python3 tools/run_ids_offline.py --archive "$ARCHIVE" --output-dir plan
```

The archive audit performed 912 checks with zero flagged issues and 34 matched discovery requests. This covers the implemented checks only. The last command builds a plan. Repeating the actual IDS evaluation requires the matching laboratory rules, Suricata configuration and engine. The CSV workflow does not replay packets.

## Provenance

The nine files under data/initial and data/integrated are byte-for-byte copies from Thesis_IDS_Evidence.zip. The source directories were ids_etopen_20261023_064454 and ids_integrated_20261222_233401. All 80 capture hashes were checked against the private H1/H3 archive during preparation. The initial summary has no per-file status column. Its 20 reported rows are counted as processed. The failures column covers listed inputs only. The offline tools are separate from laboratory acquisition scripts.

This repository supports offline verification of recorded measurements. It omits raw captures, live acquisition scripts, credentials and full VM configurations. AI assistance was used in script preparation, analysis checks and documentation.
