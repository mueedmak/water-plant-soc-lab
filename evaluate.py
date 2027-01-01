"""Evaluate labeled incident windows; export actual Wireshark/TShark analysis."""
import argparse,csv,json,subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path
def stamp(v):return datetime.fromisoformat(v).timestamp()
def detect(events):
    alerts=[];groups={}
    for e in events:
        t=stamp(e['timestamp']);kind=e['event_type']
        if kind=='authentication' and e.get('outcome')=='failure':
            key=(e['actor'],e['source_ip']);recent=[x for x in groups.get(key,[]) if t-stamp(x['timestamp'])<=60]+[e];groups[key]=recent
            if len(recent)==3:alerts.append({'rule':'SOC-01','timestamp':e['timestamp'],'event_id':e['event_id'],'reason':'three failed logins within 60 seconds','source_ip':e['source_ip']})
        if kind=='operator_action' and e.get('action')=='setpoint_change' and e.get('outcome')=='applied' and (e.get('role') not in ('operator','maintenance') or abs(e.get('delta',0))>1):
            alerts.append({'rule':'SOC-02','timestamp':e['timestamp'],'event_id':e['event_id'],'reason':'unexpected applied setpoint change'})
        if kind=='telemetry' and abs(e['ph']-e['reference_ph'])>.5:
            alerts.append({'rule':'SOC-03','timestamp':e['timestamp'],'event_id':e['event_id'],'reason':'reported and reference pH disagree by >0.5'})
    return alerts
def tshark(capture,options):
    # Piped in because Ubuntu's security profile can stop tshark from opening files itself.
    result=subprocess.run(['tshark','-r','-',*options],input=capture.read_bytes(),capture_output=True)
    if result.returncode:raise SystemExit('tshark failed: '+result.stderr.decode(errors='replace').strip())
    return result.stdout.decode('utf-8','replace')
def main():
    p=argparse.ArgumentParser();p.add_argument('run');a=p.parse_args();folder=Path(a.run)
    events=[json.loads(x) for x in (folder/'events.jsonl').read_text().splitlines()]
    ground=json.loads((folder/'ground-truth.json').read_text());alerts=detect(events);results=[]
    for case in ground:
        inside=[e for e in events if case['start']<=e['timestamp']<=case['end']]
        hit=[e for e in alerts if case['start']<=e['timestamp']<=case['end']]
        expected=case['expected'];matching=[e for e in hit if e['rule']==expected.get('rule')]
        results.append({'scenario':case['scenario'],'events':len(inside),'expected_rule':expected.get('rule'),
                        'detected':bool(matching) if expected['attack'] else not hit,
                        'alert_events':len(hit),'first_matching_alert':matching[0]['timestamp'] if matching else None,
                        'delay_from_scenario_start_seconds':round(stamp(matching[0]['timestamp'])-stamp(case['start']),3) if matching else None})
    out={'method':'Independent Python reference evaluation; actual Splunk results exported separately.',
         'event_counts':dict(Counter(e['event_type'] for e in events)),
         'incident_detection':f"{sum(r['detected'] for r in results[1:])}/3",
         'baseline_false_positive_alerts':results[0]['alert_events'],'cases':results,
         'limitations':'One deterministic run, not a statistical accuracy estimate. Delay is event-time rule eligibility, not SIEM scheduling latency.'}
    (folder/'reference-evaluation.json').write_text(json.dumps(out,indent=2))
    (folder/'reference-alerts.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in alerts))
    for capture in folder.glob('*.pcap'):
        base=['-d','tcp.port==18080,http']
        fields=['frame.number','frame.time_epoch','ip.src','ip.dst','tcp.stream','http.request.method','http.request.uri','http.response.code','http.file_data']
        cmd=base+['-Y','http','-T','fields','-E','header=y','-E','separator=/t','-E','quote=d']
        for field in fields:cmd+=['-e',field]
        capture.with_suffix('.http.tsv').write_text(tshark(capture,cmd))
        capture.with_suffix('.analysis.txt').write_text(tshark(capture,base+['-Y','http','-V']))
    print(json.dumps(out,indent=2))
    if not all(r['detected'] for r in results):raise SystemExit('Evaluation failed')
if __name__=='__main__':main()
