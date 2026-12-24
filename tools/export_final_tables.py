#!/usr/bin/env python3
"""Export descriptive final tables from the saved, issue-free H1/H3 PCAP audit.
No network access. Does not change experimental inputs. Python standard library only.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, statistics
from collections import defaultdict
from pathlib import Path


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open('x', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--audit-json', type=Path, required=True)
    p.add_argument('--output-dir', type=Path, required=True)
    a = p.parse_args()
    report = json.loads(a.audit_json.read_text(encoding='utf-8'))
    if report.get('issues') or report.get('completed_blocks') != 10:
        raise ValueError('Require an issue-free audit of the ten completed blocks.')
    if a.output_dir.exists():
        raise FileExistsError('Use a new output directory; previous outputs are not overwritten.')
    a.output_dir.mkdir(parents=True)
    per_run, timings, capture_plan = [], [], []
    groups = defaultdict(list)
    for b in report['blocks']:
        for method, m in b['methods'].items():
            n = len(m['devices'])
            phase = m.get('source_phase_duration_s')
            first = m.get('first_target_reply_relative_to_phase_s', {})
            row = dict(run=b['run'], evidence_directory=b['evidence_directory'],
                       profile=b['profile'], method=method, recall_pct=m['recall_pct'],
                       probes=m['probes'], probes_per_discovered_device=m['probes']/n if n else '',
                       request_frame_bytes=m['intentional_echo_request_bytes'],
                       matched_target_reply_frame_bytes=m['target_echo_reply_bytes'],
                       validation_phase_s=phase if phase is not None else '',
                       first_reply_HostA_s=first.get('HostA1', ''),
                       first_reply_HostB_s=first.get('HostB1', ''),
                       timing_status='MEASURED_VALIDATION' if phase is not None else 'VALIDATION_NOT_EXECUTED')
            per_run.append(row); groups[b['profile'], method].append(row)
        for phase in ('passive_only','active_only','current_data_hybrid','history_enabled_hybrid'):
            for seg in ('A','B'):
                capture_plan.append(dict(run=b['run'],profile=b['profile'],phase=phase,segment=seg,
                    relative_path=f"{b['evidence_directory']}/{phase}/monitor_{seg}.pcap"))
    for (profile, method), rows in groups.items():
        measured = [r for r in rows if r['validation_phase_s'] != '']
        item = dict(profile=profile, method=method, completed_blocks=len(rows),
                    measured_validation_phases=len(measured))
        for field in ('validation_phase_s','first_reply_HostA_s','first_reply_HostB_s'):
            vals = [r[field] for r in measured if r[field] != '']
            item['mean_'+field] = round(statistics.mean(vals), 6) if vals else ''
            item['sample_sd_'+field] = round(statistics.stdev(vals), 6) if len(vals)>1 else ''
        timings.append(item)
    write_csv(a.output_dir/'per_run_metrics.csv',per_run)
    write_csv(a.output_dir/'validation_timing_summary.csv',timings)
    write_csv(a.output_dir/'ids_capture_manifest.csv',capture_plan)
    (a.output_dir/'derivation.json').write_text(json.dumps({
        'audit_json_sha256':hashlib.sha256(a.audit_json.read_bytes()).hexdigest(),
        'original_archive_sha256':report['archive_sha256'],
        'completed_blocks':10,'pcap_audit_issues':0,
        'notes':['Descriptive statistics only; no population significance claim.',
                 'Validation timing is not full workflow time or RTT.',
                 'Missing validation is blank, not zero discovery time.',
                 'The IDS plan selects 80 SPAN PCAPs from completed blocks only.',
                 'These CSVs do not contain newly obtained IDS outcomes.']}, indent=2)+'\n',encoding='utf-8')
    print('FINAL_TABLES_READY:',a.output_dir.resolve())
    for r in timings: print(r)

if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, KeyError) as e: raise SystemExit(f'ERROR: {e}')
