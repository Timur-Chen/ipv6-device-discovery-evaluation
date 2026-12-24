#!/usr/bin/env python3
"""Read-only independent audit of the supplied H1/H3 evidence (no network access)."""
from __future__ import annotations
import csv,json,struct,ipaddress,hashlib,re,statistics
from pathlib import Path
from datetime import datetime
from collections import Counter,defaultdict
from decimal import Decimal

import argparse
_cli=argparse.ArgumentParser(description=__doc__)
_cli.add_argument('--batch-dir', type=Path, required=True, help='Extracted experiment batch directory')
_cli.add_argument('--output-dir', type=Path, required=True, help='Separate audit output directory')
_cli.add_argument('--archive', type=Path, help='Optional original archive for SHA-256')
_opt=_cli.parse_args()
ROOT=_opt.batch_dir.resolve()
OUT=_opt.output_dir.resolve()
OUT.mkdir(parents=True, exist_ok=True)
MAC={'A':'02:42:e2:c6:78:00','B':'02:42:49:66:79:00','kaliA':'08:00:27:d4:cc:2a','kaliB':'08:00:27:a0:89:dd'}
NAME={MAC['A']:'HostA1',MAC['B']:'HostB1'}
PREFIX={s:ipaddress.IPv6Network(f'2001:db8:{i}::/64') for s,i in [('A',1),('B',2)]}
EXCLUDE={str(ipaddress.ip_address(x.strip())) for x in (ROOT/'excluded_infrastructure.txt').read_text().splitlines() if x.strip()}
ISSUES=[]; CHECKS=0

def expect(a,b,desc):
 global CHECKS
 CHECKS+=1
 if a!=b:ISSUES.append({'check':desc,'actual':a,'recorded_or_expected':b})

def js(path): return json.loads(path.read_text())
def rows(path):
 with path.open(newline='') as f:return list(csv.DictReader(f))
def stamp(t):
 return Decimal(str(datetime.fromisoformat(t.replace('Z','+00:00')).timestamp()))
def mac(bs):return ':'.join(f'{x:02x}' for x in bs)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def read_pcap(path):
 data=path.read_bytes();magic=data[:4]
 formats={b'\xd4\xc3\xb2\xa1':('<',Decimal(10)**6),b'\xa1\xb2\xc3\xd4':('>',Decimal(10)**6),b'\x4d\x3c\xb2\xa1':('<',Decimal(10)**9),b'\xa1\xb2\x3c\x4d':('>',Decimal(10)**9)}
 if magic not in formats:raise ValueError(f'Unsupported capture magic in {path}')
 en,scale=formats[magic]
 if len(data)<24:raise ValueError(f'Short header {path}')
 link=struct.unpack_from(en+'I',data,20)[0]
 if link!=1:raise ValueError(f'Not Ethernet: {link} {path}')
 pos=24;packets=[]
 while pos<len(data):
  if pos+16>len(data):raise ValueError(f'Truncated record {path}')
  sec,frac,caplen,origlen=struct.unpack_from(en+'IIII',data,pos);pos+=16
  raw=data[pos:pos+caplen];pos+=caplen
  if len(raw)!=caplen:raise ValueError(f'Truncated packet {path}')
  r={'epoch':Decimal(sec)+Decimal(frac)/scale,'len':origlen,'caplen':caplen,'ethsrc':mac(raw[6:12]),'ethdst':mac(raw[0:6]),'type':None,'src':None,'dst':None,'payload':None,'id':None,'seq':None,'ipv6':False}
  if len(raw)<14:raise ValueError('short Ethernet')
  proto=struct.unpack_from('!H',raw,12)[0];off=14
  while proto in (0x8100,0x88a8,0x9100):proto=struct.unpack_from('!H',raw,off+2)[0];off+=4
  if proto==0x86dd:
   if len(raw)<off+40:raise ValueError('Short IPv6')
   r.update(ipv6=True,src=str(ipaddress.IPv6Address(raw[off+8:off+24])),dst=str(ipaddress.IPv6Address(raw[off+24:off+40])))
   nh=raw[off+6];plen=struct.unpack_from('!H',raw,off+4)[0];end=off+40+plen;off+=40
   while nh in (0,43,44,51,60):
    nxt=raw[off]
    if nh==44:
     frag=struct.unpack_from('!H',raw,off+2)[0]
     if frag>>3:nh=-1;break
     size=8
    elif nh==51:size=(raw[off+1]+2)*4
    else:size=(raw[off+1]+1)*8
    off+=size;nh=nxt
   r['next_header']=nh
   if nh==58 and off<len(raw):
    r['type']=raw[off]
    if r['type'] in (128,129) and len(raw)>=off+8:
     r['id'],r['seq']=struct.unpack_from('!HH',raw,off+4)
     r['payload']=raw[off+8:min(end,len(raw))].hex()
   if nh==6 and len(raw)>=off+4:r['ports']=struct.unpack_from('!HH',raw,off)
  packets.append(r)
 if pos!=len(data):raise ValueError('Pcap boundary error')
 return packets

ALL={p:read_pcap(p) for p in ROOT.rglob('*.pcap')}
SUMMARY=rows(ROOT/'comparison_summary.csv')
completed={}
for rd in ROOT.iterdir():
 if not rd.is_dir() or not (rd/'run_manifest.json').exists():continue
 m=js(rd/'run_manifest.json')
 if 'summary' in m:
  ident=m['summary']['run']
  if ident in completed:raise ValueError('Duplicate completed run '+ident)
  completed[ident]=(rd,m)
expect(len(completed),10,'completed block count')
expect(set(completed),{r['run'] for r in SUMMARY},'summary run membership')

checks=[];match_records=[];cache_records=[];filecounts=Counter();unknown_inputs=[]
for summary in SUMMARY:
 ident=summary['run'];rd,bm=completed[ident];block={'run':ident,'evidence_directory':rd.name,'profile':summary['profile']}
 for k,v in summary.items():expect(str(bm['summary'][k]),str(v),f'{ident}: summary {k}')
 pdir=rd/'passive_only';pm=js(pdir/'run_manifest.json');start=stamp(pm['start_utc']);cutoff=stamp(pm['cutoff_utc'])
 expect(cutoff-start,Decimal(60),f'{ident}: passive duration')
 passive=[]
 for s in 'AB':
  path=pdir/f'monitor_{s}.pcap';allp=ALL[path]
  p=[dict(x,segment=s) for x in allp if x['ipv6'] and start<=x['epoch']<cutoff]
  expect(sum(x['len'] for x in p),pm[f'segment{s}_ipv6_bytes'],f'{ident}: passive {s} bytes')
  passive+=p
 names={NAME[x['ethsrc']] for x in passive if x['ethsrc'] in NAME}
 expect(sorted(names),pm['observed_device_names'],f'{ident}: passive detected names')
 expect(len(names)*50,float(summary['passive_recall_pct']),f'{ident}: passive recall')
 for hn,macid in [('HostA',MAC['A']),('HostB',MAC['B'])]:
  tt=[x['epoch'] for x in passive if x['ethsrc']==macid]
  val=round(float(min(tt)-start),6) if tt else None
  rec=pm[f'ttfo_{hn}_s']
  if val is None:expect(val,rec,f'{ident}: passive {hn} first observation')
  else:expect(abs(val-rec)<0.000002,True,f'{ident}: passive {hn} first observation')
 workload=[p for p in passive if p['segment']=='A' and p['ethsrc']==MAC['A'] and p['dst']=='2001:db8:2::30' and p['type']==128]
 expect(len(workload),int(summary['observed_workload_events']),f'{ident}: workload count')
 expect(len(workload),int(summary['planned_workload_events']),f'{ident}: planned workload count')
 block['workload_packets']=len(workload);block['actual_event_offsets_s']=[round(float(p['epoch']-start),6) for p in workload]
 if (pdir/'dataset_activity_schedule.json').exists():
  sch=js(pdir/'dataset_activity_schedule.json');ex=sch['executed_offsets_s'];orig=sch['original_dataset_lab_offsets_s']
  expect(ex,[round(2+.88*v,3) for v in orig],f'{ident}: declared affine schedule')
  block['schedule_offsets_s']=ex
  block['event_scheduling_error_s']=[round(a-b,6) for a,b in zip(block['actual_event_offsets_s'],ex)]
 # Independent passive candidate extraction (all IPv6 sources; as recorded schema).
 agg={}
 for p in passive:
  # See H2 passive extractor: valid local sources incl. link-local; exclude unspecified, multicast.
  a=ipaddress.IPv6Address(p['src'])
  if a.is_unspecified or a.is_multicast:continue
  key=(p['segment'],p['src'],p['ethsrc'])
  agg.setdefault(key,[]).append(p['epoch'])
 pc=rows(pdir/'passive_candidates.csv')
 for r in pc:
  key=(r['segment'],str(ipaddress.ip_address(r['ipv6_source'])),r['source_mac'].lower())
  ts=agg.get(key,[])
  expect(len(ts),int(r['packet_count']),f'{ident}: passive CSV count {key}')
  if ts:
   expect(abs(stamp(r['first_seen_utc'])-min(ts))<Decimal('0.000002'),True,f'{ident}: passive first timestamp {key}')
   expect(abs(stamp(r['last_seen_utc'])-max(ts))<Decimal('0.000002'),True,f'{ident}: passive last timestamp {key}')
 # Reconstruct cache observations directly from timestamped snapshot file.
 snapshots=[];ts=None;cache_ob=[]
 for line in (rd/'neighbor_cache_snapshots.txt').read_text().splitlines():
  head=re.match(r'^=== Snapshot \d+ UTC (.+) ===$',line)
  if head:
   ts=stamp(head.group(1));snapshots.append(ts);continue
  parts=line.split()
  if not parts or 'dev' not in parts:continue
  try:addr=ipaddress.IPv6Address(parts[0]);dev=parts[parts.index('dev')+1]
  except (ValueError,IndexError):continue
  seg={'br-lan':'A','eth1':'B'}.get(dev)
  if not seg or addr not in PREFIX[seg] or str(addr) in EXCLUDE:continue
  cache_ob.append((ts,seg,str(addr),parts[parts.index('lladdr')+1].lower() if 'lladdr' in parts else ''))
 expect(all(start-900<=ts<cutoff for ts in snapshots),True,f'{ident}: snapshot lookback boundaries')
 expect(sum(ts<start for ts in snapshots),int(summary['historical_snapshot_count']),f'{ident}: history snapshot count')
 expect(sum(start<=ts<cutoff for ts in snapshots),int(summary['current_snapshot_count']),f'{ident}: current snapshot count')
 passiveglobal={(p['segment'],p['src']) for p in passive if ipaddress.IPv6Address(p['src']) in PREFIX[p['segment']] and p['src'] not in EXCLUDE}
 current=passiveglobal|{(s,a) for ts,s,a,m in cache_ob if start<=ts<cutoff}
 hist=current|{(s,a) for ts,s,a,m in cache_ob if start-900<=ts<start}
 for mode,expected in [('current',current),('history_enabled',hist)]:
  rs=rows(rd/'candidate_output'/f'{mode}_candidates.csv')
  expect({(r['segment'],str(ipaddress.ip_address(r['ipv6']))) for r in rs},expected,f'{ident}: independently reconstructed {mode} candidates')
  for r in rs:
   times=[stamp(t) for t in r['source_timestamps_utc'].split(';')]
   expect(all(start-900<=t<cutoff for t in times),True,f'{ident}: {mode} candidate timestamp boundaries {r["ipv6"]}')
   if mode=='current':expect(all(start<=t<cutoff for t in times),True,f'{ident}: current-only timestamps {r["ipv6"]}')
 cachemeta=js(rd/'candidate_output/summary.json')
 for label,path in [('passive',pdir/'passive_candidates.csv'),('cache',rd/'neighbor_cache_snapshots.txt')]:
  expect(digest(path),cachemeta['source_file_sha256'][label],f'{ident}: frozen input hash {label}')
 clock=js(rd/'router_clock_calibration.json')
 # Raw integer router seconds imply true integer-quantisation interval [epoch,epoch+1).
 # Robust offset interval is [GNS3_start-router_epoch-1, GNS3_end-router_epoch].
 for stage in ['before','after']:
  c=clock[stage];lo=stamp(c['gns3_begin_utc'])-c['router_epoch']-1;hi=stamp(c['gns3_end_utc'])-c['router_epoch']
  cache_records.append({'run':ident,'stage':stage,'stored_offset_s':c['offset_s'],'stored_uncertainty_s':c['uncertainty_s'],'bracket_low_s':float(lo),'bracket_high_s':float(hi)})
 # Check whether classification is invariant to the full bracketing correction (integer second quantization).
 raw=(rd/'r1_raw_autonomous_cache.log').read_text();epochs=[Decimal(m) for m in re.findall(r'^=== Snapshot \d+ EPOCH (\d+) ===$',raw,re.M)]
 c=clock['before'];lo=stamp(c['gns3_begin_utc'])-c['router_epoch']-1;hi=stamp(c['gns3_end_utc'])-c['router_epoch']
 def category(t):return 'old' if t<start-900 else 'history' if t<start else 'current' if t<cutoff else 'after'
 robust=all(category(t+lo)==category(t+hi) for t in epochs)
 expect(robust,True,f'{ident}: snapshot membership invariant within integer-clock bracket')
 block['current_candidate_count']=len(current);block['history_candidate_count']=len(hist)
 block['methods']={}
 passkeys={(p['segment'],p['ethsrc']) for p in passive if ipaddress.IPv6Address(p['src']).is_link_local or ipaddress.IPv6Address(p['src']) in PREFIX[p['segment']]}
 for method in ['active_only','current_data_hybrid','history_enabled_hybrid']:
  md=rd/method;manifest=js(md/'run_manifest.json');cmd=js(md/'commands.json')
  source=[]
  if (md/'source_measurement.json').exists():
   meta=js(md/'source_measurement.json')
   for s in 'AB':
    path=md/f'kali_source_{s}.pcap';expect(digest(path),meta['source_pcap_sha256'][s],f'{ident}: source hash {method} {s}')
    source += [dict(p,segment=s) for p in ALL[path] if p['ipv6']]
  else:meta={}
  probes=[p for p in source if p['type']==128 and p['ethsrc']==MAC['kali'+p['segment']]]
  targetreplies=[p for p in source if p['type']==129 and p['ethsrc'] in NAME]
  # Actually match replies rather than just count type 129 from target MACs.
  matched=[]
  for r in targetreplies:
   req=[p for p in probes if p['segment']==r['segment'] and p['src']==r['dst'] and (p['dst']==r['src'] or ipaddress.IPv6Address(p['dst']).is_multicast) and p['id']==r['id'] and p['seq']==r['seq'] and p['payload']==r['payload'] and p['epoch']<=r['epoch']]
   expect(len(req),1,f'{ident}: unique echo request/reply match {method} {r["segment"]} {r["id"]} {r["seq"]}')
   if len(req)==1:
    matched.append(r);match_records.append({'run':ident,'method':method,'segment':r['segment'],'request_source':req[0]['src'],'request_target':req[0]['dst'],'reply_source':r['src'],'echo_id':r['id'],'sequence':r['seq'],'rtt_ms':float((r['epoch']-req[0]['epoch'])*1000)})
  detected={NAME[p['ethsrc']] for p in matched}
  if method!='active_only':detected|=names
  for k,actual in [('probes_on_wire',len(probes)),('matched_target_echo_replies',len(matched)),('device_recall_pct',50*len(detected))]:
   expect(actual,manifest[k],f'{ident}: {method} {k}')
  for s in 'AB':
   path=md/f'monitor_{s}.pcap';st=stamp(manifest['start_utc']);en=stamp(manifest['end_utc'])+Decimal('.65')
   ps=[p for p in ALL[path] if p['ipv6'] and st<=p['epoch']<en]
   expect(sum(p['len'] for p in ps),manifest['capture_ipv6_bytes_'+s],f'{ident}: {method} SPAN {s} bytes')
  if method!='active_only':
   candfile=rd/'candidate_output'/('current_candidates.csv' if method=='current_data_hybrid' else 'history_enabled_candidates.csv')
   candidates=rows(candfile);should_skip=[]
   for r in candidates:
    cms=r.get('mac_addresses','').replace(';',',').split(',')
    if any((r['segment'],m.strip().lower()) in passkeys for m in cms):should_skip.append((r['segment'],str(ipaddress.IPv6Address(r['ipv6']))))
   expect(set(should_skip),{(r['segment'],str(ipaddress.IPv6Address(r['ipv6']))) for r in cmd['candidates_without_validation']},f'{ident}: {method} MAC-based skip rule')
   expect(len(candidates)-len(should_skip),len(cmd['source_execution']),f'{ident}: {method} command count')
   for cr in cmd['source_execution']:
    target=str(ipaddress.IPv6Address(cr['ipv6']));seg=cr['segment']
    q=[p for p in probes if p['segment']==seg and p['dst']==target]
    rp=[p for p in matched if p['segment']==seg and p['src']==target]
    expect(len(q),1,f'{ident}: {method} individual on-wire probe {target}')
    expect(len(rp),cr['ping_received'],f'{ident}: {method} command log replies {target}')
  pref={'active_only':'active','current_data_hybrid':'current_hybrid','history_enabled_hybrid':'history_hybrid'}[method]
  expect(len(probes),int(summary[pref+'_probes']),f'{ident}: summary {method} probe count')
  expect(50*len(detected),float(summary[pref+'_recall_pct']),f'{ident}: summary {method} recall')
  block['methods'][method]={'probes':len(probes),'matched_target_echo_replies':len(matched),'devices':sorted(detected),'recall_pct':len(detected)*50,'intentional_echo_request_bytes':sum(p['len'] for p in probes),'target_echo_reply_bytes':sum(p['len'] for p in matched),'source_icmpv6_bytes':sum(p['len'] for p in source if p['type'] is not None),'source_ipv6_packet_types':dict(Counter(str(p['type']) for p in source))}
  if meta:
   phase_start=stamp(meta['kali_measurement_started_utc']);phase_end=stamp(meta['kali_measurement_ended_utc'])
   block['methods'][method]['source_phase_duration_s']=float(phase_end-phase_start)
   block['methods'][method]['first_target_reply_relative_to_phase_s']={hn:round(float(min(r['epoch'] for r in matched if NAME[r['ethsrc']]==hn)-phase_start),6) for hn in {NAME[r['ethsrc']] for r in matched}}
 # Verify no autonomous control traffic in passive observation windows.
 block['passive_management_tcp_22_count']=sum(p.get('next_header')==6 and 22 in p.get('ports',()) for p in passive)
 block['frozen_passive_devices']=sorted(names)
 checks.append(block)

aggregate={}
for profile in ['low','unsw_periodic']:
 bs=[b for b in checks if b['profile']==profile];ss=[s for s in SUMMARY if s['profile']==profile]
 stats={}
 for name in ['passive_recall_pct','active_recall_pct','current_hybrid_recall_pct','history_hybrid_recall_pct','active_probes','current_hybrid_probes','history_hybrid_probes','history_minus_current_recall_pp','h1_probe_reduction_pct']:
  x=[float(s[name]) for s in ss];stats[name]={'values':x,'mean':statistics.mean(x),'sample_sd':statistics.stdev(x)}
 aggregate[profile]=stats

# Full archive accounting includes failed attempt and source-capture preflight.
report={'archive_sha256':(digest(_opt.archive) if _opt.archive else None),
        'completed_blocks':len(checks),'completed_evidence_directories':[x['evidence_directory'] for x in checks],
        'all_pcap_files':len(ALL),'all_pcap_packet_records':sum(len(v) for v in ALL.values()),
        'completed_pcap_files':sum(len(list(rd.rglob('*.pcap'))) for rd,_ in completed.values()),
        'checks_performed':CHECKS,'issues':ISSUES,'aggregates':aggregate,'verified_echo_matches':len(match_records),
        'matches':match_records,'blocks':checks,'router_time_brackets':cache_records}
# JSON serialization handles Decimal and sets explicitly, preventing opaque representations.
def serial(x):
 if isinstance(x,Decimal):return str(x)
 if isinstance(x,set):return sorted(x)
 raise TypeError(type(x).__name__)
(OUT/'audit_results.json').write_text(json.dumps(report,indent=2,default=serial)+'\n')
print('CHECKS',CHECKS,'ISSUES',len(ISSUES),'PCAPS',len(ALL),'COMPLETED_PCPS',report['completed_pcap_files'],'ECHO_MATCHES',len(match_records))
for e in ISSUES:print('ISSUE',e)
print('\nAGGREGATES\n'+json.dumps(aggregate,indent=2))
print('\nBLOCKS')
for b in checks:
 print(b['run'],b['evidence_directory'],'WORKLOAD',b['workload_packets'],'OFFSETS',b['actual_event_offsets_s'],'TCP22',b['passive_management_tcp_22_count'])
 for name,m in b['methods'].items():print(' ',name,m)
