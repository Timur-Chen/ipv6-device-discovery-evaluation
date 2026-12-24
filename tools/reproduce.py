"""Recompute descriptive results from local CSVs. No third-party dependencies."""
from pathlib import Path
import csv, json
from statistics import mean, stdev
root = Path(__file__).resolve().parents[1]
design = json.loads((root / 'config/design.json').read_text())
out = root / 'results'
out.mkdir(exist_ok=True)

def read(name):
    with (root / 'data' / (name+'.csv')).open(encoding='utf-8-sig') as file:
        return list(csv.DictReader(file))

def save(name, header, rows):
    with (out / (name+'.csv')).open('w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(header.split())
        writer.writerows(rows)

def check(test, note):
    if not test:
        raise ValueError(note)

blocks = read('comparison_summary')
metrics = read('per_run_metrics')
passive = read('h2_dataset_summary')
check(len({r['run'] for r in blocks}) == len(blocks) == 10, 'blocks')
check(len(metrics) == 30 and len(passive) == 20, 'batch sizes')
comparison, timings, activity = [], [], []
modes = {'active_only':'active', 'passive_only':'passive',
         'current_data_hybrid':'current_hybrid','history_enabled_hybrid':'history_hybrid'}
for profile in ('low', 'unsw_periodic'):
    subset = [r for r in blocks if r['profile']==profile]
    check(len(subset)==5, profile)
    for mode,key in modes.items():
        recalls = [float(r[key+'_recall_pct']) for r in subset]
        probes = [0 if key=='passive' else int(r[key+'_probes']) for r in subset]
        devices = sum(recalls)*len(design['endpoints'])/100
        cost = sum(probes)/devices if devices else ''
        comparison.append([profile,mode,mean(recalls),mean(probes),cost,min(recalls)==100])
        if key=='passive':
            continue
        records = [r for r in metrics if r['profile']==profile and r['method']==mode]
        by_run = {r['run']:r for r in records}
        check(len(by_run)==len(records)==5,mode)
        for block,recall,count in zip(subset,recalls,probes):
            row = by_run[block['run']]
            check(float(row['recall_pct'])==recall and int(row['probes'])==count,block['run'])
        times = [float(r['validation_phase_s']) for r in records if r['validation_phase_s']]
        timings.append([profile, mode, len(times), round(mean(times),6) if times else '',
                        round(stdev(times),6) if len(times)>1 else '',
                        mean(int(r['request_frame_bytes']) for r in records)])
for profile, offsets in design['H2_offsets_s'].items():
    rows = [r for r in passive if r['profile']==profile]
    check(len(rows)==5 and all(int(r['observed_workload_echo_requests_A'])==len(offsets) for r in rows),profile)
    first=[]
    for host in ('A','B'):
        field = 'ttfo_Host'+host+'_s'
        obs=[float(r[field]) for r in rows if r[field]]
        first.extend([len(obs),round(mean(obs),3) if obs else ''])
    activity.append([profile,mean(float(r['recall_pct']) for r in rows),5*len(offsets),*first])
rotation = read('churn_results')
check(len(rotation)==5 and all(r['old_replied_after_change']=='0' and r['new_replied_after_change']=='1' for r in rotation),'rotation')

# Tables 4.5 and 4.6 use the original Suricata output summaries.
early = read('initial/summary')
plan = read('integrated/capture_plan')
runs = read('integrated/summary')
groups = read('integrated/grouped_summary')
manifest = json.loads((root/'data/integrated/analysis_manifest.json').read_text())
check(manifest['rules_sha256']==(root/'data/initial/rules_sha256.txt').read_text().split()[0], 'ruleset')
check(len(early)==len({r['pcap'] for r in early})==20, 'initial files')
check(len(plan)==len(runs)==len({r['archive_member'] for r in plan})==80, 'capture plan')
for a,b in zip(plan,runs):
    check(all(a[k]==b[k] for k in a), 'plan mismatch')
    if int(a['input_packets']):
        check(b['status']=='COMPLETE' and b['decoder_packets']==a['input_packets'] and b['alerts']=='0', b['archive_member'])
    else:
        check(b['status']=='EMPTY_INPUT_NOT_RUN' and not b['alerts'], 'empty input')
def totals(rows):
    used=[r for r in rows if r.get('status','COMPLETE')=='COMPLETE']
    alerts=sum(int(r['alerts']) for r in used) if used else ''
    return [len(rows),len(used),len(rows)-len(used),0,alerts]
keys=['profile','phase','segment']
check(len(groups)==len({tuple(g[k] for k in keys) for g in groups})==16,'group count')
for g in groups:
    selected=[r for r in runs if all(r[k]==g[k] for k in keys)]
    check(len(selected)==5 and list(map(str,totals(selected)))==[g[k] for k in
          ('files_selected','files_processed','empty_files','files_failed','alert_records')], str(g))
rows=[]
for label,phase in [('active','active_only'),('hybrid','history_guided')]:
    rows.append(['initial','paired',phase]+totals([r for r in early if r['pcap'].split('_')[1]==label]))
for profile in ['low','unsw_periodic']:
    for phase in ['active_only','passive_only','current_data_hybrid','history_enabled_hybrid']:
        rows.append(['integrated',profile,phase]+totals([r for r in runs if r['profile']==profile and r['phase']==phase]))
check(all(r[3]==10 for r in rows) and sum(r[4] for r in rows)==67 and sum(r[-1] or 0 for r in rows)==0,'IDS totals')
save('ids','batch profile phase selected processed empty failures et_open_alerts',rows)
print('Processed captures: 67. ET Open alerts: 0.')
print('Separate integrated control alerts:',manifest['positive_control_alerts'])
save('comparison','profile method mean_recall_pct mean_probes probes_per_detection full_coverage_all_blocks',comparison)
save('validation','profile method phases mean_seconds sample_sd_seconds mean_request_frame_bytes',timings)
save('activity','profile mean_recall_pct workload_requests observed_A mean_A_s observed_B mean_B_s',activity)
print('Checks passed. Four result files written.')
