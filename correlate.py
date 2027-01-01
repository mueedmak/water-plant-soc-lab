"""Match JSON event IDs in small unfragmented lab HTTP responses to server logs.
This supplemental parser is deliberately limited; TShark remains the protocol analyzer.
"""
import argparse,json,struct,csv
from datetime import datetime,timezone
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument('run',type=Path);a=p.parse_args()
    logs={e['event_id']:e for e in (json.loads(x) for x in (a.run/'events.jsonl').read_text().splitlines())}
    records=[]
    for file in a.run.glob('*.pcap'):
        b=file.read_bytes();endian='<' if b[:4]==b'\xd4\xc3\xb2\xa1' else '>'
        header=struct.unpack(endian+'IHHIIII',b[:24])
        if header[-1]!=1:raise ValueError('This supplemental parser expects Ethernet-style loopback captures; use TShark for other link types.')
        offset=24;number=0
        while offset<len(b):
            sec,usec,size,_=struct.unpack(endian+'IIII',b[offset:offset+16]);pkt=b[offset+16:offset+16+size];offset+=16+size;number+=1
            if len(pkt)<54 or pkt[12:14]!=b'\x08\x00' or pkt[23]!=6:continue
            tcp=14+(pkt[14]&15)*4;payload=pkt[tcp+(pkt[tcp+12]>>4)*4:]
            begin=payload.find(b'{')
            if begin<0:continue
            try:event=json.loads(payload[begin:])
            except (ValueError,UnicodeDecodeError):continue
            if not isinstance(event,dict) or event.get('event_id') not in logs:continue
            expected=logs[event['event_id']]
            if event!=expected:raise ValueError('Packet JSON and audit log differ: '+event['event_id'])
            records.append({'capture':file.name,'frame':number,'event_id':event['event_id'],
                            'event_type':event['event_type'],'packet_time_utc':datetime.fromtimestamp(sec+usec/1e6,timezone.utc).isoformat(),
                            'log_time_utc':event['timestamp'],'exact_json_match':True,'ph':event.get('ph','')})
    with (a.run/'packet-log-correlation.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(records[0]));writer.writeheader();writer.writerows(records)
    result={'exact_response_log_matches':len(records),'captures':{name:sum(r['capture']==name for r in records) for name in sorted({r['capture'] for r in records})},
            'method':'Exact JSON object and event_id match between response packet and server log; packet frame numbers retained.'}
    (a.run/'packet-log-correlation.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
if __name__=='__main__':main()
