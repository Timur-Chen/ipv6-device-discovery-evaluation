#!/usr/bin/env python3
"""Supplementary OFFLINE Suricata analysis of 80 completed-block SPAN captures.
Reads a supplied archive; does not execute Nmap/ping or change the laboratory.
New SID 9900002 is a separate positive control, not the historical SID 9900001.
Requires a working local Suricata installation and file-based EVE alert/stat logging.
"""
from __future__ import annotations
import argparse,csv,hashlib,io,json,os,re,shutil,struct,subprocess,tarfile
from collections import defaultdict
from datetime import datetime,timezone
from pathlib import Path

BATCH='h1h3_integrated_20261023_045159'
PHASES=('passive_only','active_only','current_data_hybrid','history_enabled_hybrid')

def digest(raw: bytes)->str: return hashlib.sha256(raw).hexdigest()
def dump(path:Path,obj)->None: path.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8')
def csv_write(path:Path,rows:list[dict])->None:
    if not rows:return
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)

def pcap_count(raw:bytes)->int:
    endian={b'\xd4\xc3\xb2\xa1':'<',b'\xa1\xb2\xc3\xd4':'>',b'\x4d\x3c\xb2\xa1':'<',b'\xa1\xb2\x3c\x4d':'>'}
    if len(raw)<24 or raw[:4] not in endian:raise ValueError('Only valid classic PCAP inputs are accepted.')
    pos=24;n=0;en=endian[raw[:4]]
    while pos<len(raw):
        if pos+16>len(raw):raise ValueError('Truncated PCAP record header.')
        _,_,length,_=struct.unpack_from(en+'IIII',raw,pos);pos+=16
        if pos+length>len(raw):raise ValueError('Truncated PCAP packet.')
        pos+=length;n+=1
    return n

def execute(argv:list[str],log:Path)->int:
    with log.open('w',encoding='utf-8') as f:
        f.write('COMMAND '+json.dumps(argv)+'\n');f.flush()
        r=subprocess.run(argv,stdout=f,stderr=subprocess.STDOUT,timeout=300,check=False)
    return r.returncode

def read_eve(folder:Path):
    path=folder/'eve.json'
    if not path.is_file():raise RuntimeError(f'No eve.json in {folder}; check EVE file output settings.')
    alerts=[];decoded=None;events=0
    with path.open(encoding='utf-8') as f:
        for line in f:
            if not line.strip():continue
            e=json.loads(line);events+=1
            if e.get('event_type')=='alert':alerts.append(e)
            if e.get('event_type')=='stats':
                v=e.get('stats',{}).get('decoder',{}).get('pkts')
                if v is not None: decoded=max(decoded or 0,int(v))
    if decoded is None:
        log=folder/'stats.log'
        if log.is_file():
            vals=re.findall(r'^decoder\.pkts\s*\|[^|]*\|\s*(\d+)',log.read_text(errors='replace'),re.M)
            if vals:decoded=max(map(int,vals))
    return alerts,decoded,events

def main()->None:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',type=Path,required=True)
    p.add_argument('--output-dir',type=Path,required=True)
    p.add_argument('--config',type=Path,default=Path('/etc/suricata/suricata.yaml'))
    p.add_argument('--rules',type=Path,default=Path('/var/lib/suricata/rules/suricata.rules'))
    p.add_argument('--execute',action='store_true',help='Without this flag only a capture plan is written.')
    a=p.parse_args();a.archive=a.archive.resolve();a.output_dir=a.output_dir.resolve()
    if a.output_dir.exists():raise FileExistsError('Output directory exists; choose a NEW directory.')
    inputs=[]
    with tarfile.open(a.archive,'r:gz') as t:
        def get(name):
            m=t.getmember(BATCH+'/'+name)
            if not m.isfile():raise ValueError('Expected a regular archive member: '+name)
            return t.extractfile(m).read()
        rows=list(csv.DictReader(io.StringIO(get('comparison_summary.csv').decode('utf-8-sig'))))
        if len(rows)!=10 or len({r['run'] for r in rows})!=10:raise ValueError('Expected ten unique completed blocks.')
        for r in rows:
            directory='01_unsw_periodic_retry2' if r['run']=='01_unsw_periodic' else r['run']
            for phase in PHASES:
                for seg in ('A','B'):
                    member=f'{directory}/{phase}/monitor_{seg}.pcap';raw=get(member)
                    item=dict(run=r['run'],profile=r['profile'],phase=phase,segment=seg,
                              archive_member=BATCH+'/'+member,input_packets=pcap_count(raw),pcap_sha256=digest(raw))
                    inputs.append((item,raw))
        control=get('01_low/active_only/kali_source_A.pcap')
    a.output_dir.mkdir(parents=True)
    csv_write(a.output_dir/'capture_plan.csv',[x[0] for x in inputs])
    if not a.execute:
        print('PLAN_ONLY:',len(inputs),'SPAN captures. No Suricata analysis performed.');return
    engine=shutil.which('suricata')
    if not engine:raise FileNotFoundError('suricata is not installed/on PATH. No experiment result was produced.')
    config=a.config.resolve();rules=a.rules.resolve()
    config_raw=config.read_bytes();rules_raw=rules.read_bytes()
    if not rules_raw.strip():raise ValueError('The supplied ruleset is empty.')
    for line in rules_raw.decode(errors='replace').splitlines():
        if not line.lstrip().startswith('#') and re.search(r'\bsid\s*:\s*990000[12]\s*;',line):
            raise ValueError('A thesis control SID occurs in the main ruleset. Use a separate unmodified ET ruleset.')
    (a.output_dir/'configuration_used.yaml').write_bytes(config_raw)
    frozen_rules=a.output_dir/'rules_used.rules';frozen_rules.write_bytes(rules_raw)
    versions=subprocess.run([engine,'-V'],capture_output=True,text=True,check=True).stdout.strip()
    (a.output_dir/'version.txt').write_text(versions+'\n')
    execute([engine,'--build-info'],a.output_dir/'build_info.txt')
    base=[engine,'-c',str(config),'--set','unix-command.enabled=no','--init-errors-fatal']
    pre=a.output_dir/'preflight';pre.mkdir()
    if execute(base+['-S',str(frozen_rules),'-T','-l',str(pre)],pre/'console.log')!=0:
        raise RuntimeError('Main ruleset/configuration validation failed; inspect preflight/console.log.')
    if execute(base+['-S',str(frozen_rules),'--dump-config'],a.output_dir/'effective_configuration.txt')!=0:
        raise RuntimeError('Effective configuration could not be recorded.')
    ctrl=a.output_dir/'positive_control';ctrl.mkdir()
    (ctrl/'input.pcap').write_bytes(control)
    control_rules=ctrl/'control.rules'
    control_rules.write_text('alert ip any any -> any any (msg:"THESIS new offline ICMPv6 control"; ip_proto:58; itype:128; sid:9900002; rev:1;)\n')
    rc=execute(base+['-S',str(control_rules),'-r',str(ctrl/'input.pcap'),'-l',str(ctrl)],ctrl/'console.log')
    if rc:raise RuntimeError('Positive-control processing failed; inspect its console.log.')
    ca,cd,ce=read_eve(ctrl)
    hits=sum(e.get('alert',{}).get('signature_id')==9900002 for e in ca)
    if hits<1 or cd!=pcap_count(control):raise RuntimeError('Control alert or decoded-packet verification failed.')
    metadata=dict(analysis_started_utc=datetime.now(timezone.utc).isoformat(),
        archive_sha256=digest(a.archive.read_bytes()),suricata_version=versions,
        config_sha256=digest(config_raw),rules_sha256=digest(rules_raw),
        config_source=str(config),rules_source=str(rules),
        rule_scope='Only supplied -S ruleset; separate control not included.',
        capture_scope='80 original SPAN files from 10 completed blocks; failed attempt and preflight excluded.',
        positive_control_sid=9900002,positive_control_alerts=hits,
        note='New offline analysis. Not historical SID 9900001 output. Alerts from duplicate viewpoints are not unique incidents.')
    dump(a.output_dir/'analysis_manifest.json',metadata)
    summaries=[];details=[];bad=False
    for index,(item,raw) in enumerate(inputs,1):
        rec=dict(item,status='',decoder_packets='',eve_events='',alerts='',alert_sids='')
        if item['input_packets']==0:
            rec['status']='EMPTY_INPUT_NOT_RUN';summaries.append(rec)
            csv_write(a.output_dir/'summary.csv',summaries);continue
        folder=a.output_dir/'runs'/item['run']/item['phase']/item['segment'];folder.mkdir(parents=True)
        inp=folder/'input.pcap';inp.write_bytes(raw)
        try:
            rc=execute(base+['-S',str(frozen_rules),'-r',str(inp),'-l',str(folder)],folder/'console.log')
            if rc:raise RuntimeError(f'Suricata exit code {rc}')
            alerts,decoded,events=read_eve(folder)
            rec.update(decoder_packets=decoded if decoded is not None else '',eve_events=events,
                       alerts=len(alerts),alert_sids=';'.join(map(str,sorted({e['alert']['signature_id'] for e in alerts}))))
            if decoded!=item['input_packets']:raise RuntimeError('Decoded packet count is absent or differs from PCAP count.')
            rec['status']='COMPLETE'
            for e in alerts:
                details.append(dict(run=item['run'],profile=item['profile'],phase=item['phase'],segment=item['segment'],
                    timestamp=e.get('timestamp',''),sid=e['alert'].get('signature_id',''),signature=e['alert'].get('signature',''),
                    src_ip=e.get('src_ip',''),dest_ip=e.get('dest_ip',''),src_port=e.get('src_port',''),dest_port=e.get('dest_port',''),
                    proto=e.get('proto',''),manual_traffic_classification='REVIEW'))
        except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as exc:
            rec['status']='FAILED_OR_REVIEW_REQUIRED';rec['error']=str(exc);bad=True
        if 'error' not in rec:rec['error']=''
        for prev in summaries:prev.setdefault('error','')
        summaries.append(rec);csv_write(a.output_dir/'summary.csv',summaries)
        print(f'{index}/80 {item["run"]} {item["phase"]} {item["segment"]}: {rec["status"]}',flush=True)
        if bad:break
    for rec in summaries:rec.setdefault('error','')
    csv_write(a.output_dir/'summary.csv',summaries);csv_write(a.output_dir/'alerts_detail.csv',details)
    grouped=defaultdict(list)
    for rec in summaries:grouped[rec['profile'],rec['phase'],rec['segment']].append(rec)
    agg=[]
    for (prof,phase,seg),rs in grouped.items():
        ok=[r for r in rs if r['status']=='COMPLETE']
        agg.append(dict(profile=prof,phase=phase,segment=seg,files_selected=len(rs),
            files_processed=len(ok),empty_files=sum(r['status']=='EMPTY_INPUT_NOT_RUN' for r in rs),
            files_failed=sum(r['status']=='FAILED_OR_REVIEW_REQUIRED' for r in rs),
            alert_records=sum(r['alerts'] for r in ok) if ok else '',
            interpretation='Counts per capture viewpoint, not independent events.'))
    csv_write(a.output_dir/'grouped_summary.csv',agg)
    if config.read_bytes()!=config_raw or frozen_rules.read_bytes()!=rules_raw:
        raise RuntimeError('Configuration or frozen rules changed during processing.')
    metadata.update(analysis_ended_utc=datetime.now(timezone.utc).isoformat(),
                    completed_without_processing_errors=not bad and len(summaries)==80)
    dump(a.output_dir/'analysis_manifest.json',metadata)
    if bad:raise RuntimeError('An input failed. Do not report a complete 80-file evaluation.')
    print('IDS_OFFLINE_FINISHED:',a.output_dir)

if __name__=='__main__':
    try:main()
    except (OSError,KeyError,ValueError,RuntimeError,tarfile.TarError,subprocess.SubprocessError) as exc:
        raise SystemExit('ERROR: '+str(exc))
