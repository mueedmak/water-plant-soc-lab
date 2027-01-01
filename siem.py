"""Configure EXISTING Splunk, import one lab run, and export real search evidence.
No Splunk installation, restart, license change, or password change is performed.
Native: python3 siem.py --run evidence/RUN_ID
Docker: python3 siem.py --docker CONTAINER --run evidence/RUN_ID
"""
import argparse,base64,getpass,json,re,ssl,subprocess,time,urllib.error,urllib.parse,urllib.request
from pathlib import Path
from datetime import datetime
from configure_splunk import QUERIES,dashboard

REMOTE=r'''
import sys,json,ssl,urllib.request,urllib.error,base64
p=json.load(sys.stdin)
r=urllib.request.Request('https://127.0.0.1:8089'+p['path'],data=base64.b64decode(p['body']) if p['body'] is not None else None,headers=p['headers'],method=p['method'])
try:
 with urllib.request.urlopen(r,context=ssl._create_unverified_context(),timeout=120) as x: print(json.dumps({'status':x.status,'body':x.read().decode()}))
except urllib.error.HTTPError as x: print(json.dumps({'status':x.code,'body':x.read().decode()}))
'''
class API:
    def __init__(self,user,password,url,container):
        self.auth='Basic '+base64.b64encode((user+':'+password).encode()).decode();self.url=url.rstrip('/');self.container=container
        if not container and urllib.parse.urlparse(url).hostname not in ('127.0.0.1','localhost','::1'):
            raise ValueError('This lab client permits local Splunk API endpoints only.')
    def call(self,path,fields=None,raw=None,allow_missing=False):
        method='POST' if fields is not None or raw is not None else 'GET'
        body=raw if raw is not None else urllib.parse.urlencode(fields).encode() if fields is not None else None
        headers={'Authorization':self.auth,'Content-Type':'text/plain' if raw is not None else 'application/x-www-form-urlencoded'}
        if self.container:
            payload={'path':path,'method':method,'body':base64.b64encode(body).decode() if body is not None else None,'headers':headers}
            p=subprocess.run(['docker','exec','-i',self.container,'env','LD_LIBRARY_PATH=/opt/splunk/lib','/opt/splunk/bin/python3','-c',REMOTE],input=json.dumps(payload),capture_output=True,text=True,timeout=150)
            if p.returncode:raise RuntimeError('Docker Splunk API proxy failed: '+p.stderr[:500])
            result=json.loads(p.stdout);status=result['status'];text=result['body']
        else:
            request=urllib.request.Request(self.url+path,data=body,headers=headers,method=method)
            try:
                with urllib.request.urlopen(request,context=ssl._create_unverified_context(),timeout=120) as response:status=response.status;text=response.read().decode()
            except urllib.error.HTTPError as response:status=response.code;text=response.read().decode()
        if status==404 and allow_missing:return None
        if status>=400:raise RuntimeError(f'Splunk HTTP {status} for {path}: {text[:1000]}')
        return text
    def ensure(self,collection,name,fields):
        target=collection+'/'+urllib.parse.quote(name,safe='')
        if self.call(target+'?output_mode=json',allow_missing=True) is None:
            return self.call(collection,{'name':name,**fields})
        return self.call(target,fields) if fields else None
    def search(self,query,earliest='0',latest='now'):
        text=self.call('/services/search/jobs/export',{'search':'search '+query,'output_mode':'json','earliest_time':earliest,'latest_time':latest})
        objects=[json.loads(line) for line in text.splitlines() if line.strip()]
        errors=[o for o in objects if o.get('messages') and any(m.get('type') in ('ERROR','FATAL') for m in o['messages'])]
        if errors:raise RuntimeError('Splunk search failed: '+json.dumps(errors))
        return [o['result'] for o in objects if 'result' in o and not o.get('preview',False)]

def configure(api,user):
    api.ensure('/services/apps/local','water_soc',{'label':'Water Treatment SOC','visible':'1'})
    if api.call('/services/data/indexes/water_soc?output_mode=json',allow_missing=True) is None:
        api.call('/services/data/indexes',{'name':'water_soc','maxTotalDataSizeMB':'100','maxDataSize':'10','frozenTimePeriodInSecs':'2592000'})
    # Preserve an existing index's retention settings and all unrelated apps.
    api.ensure('/servicesNS/nobody/water_soc/configs/conf-props','water:soc',{
        'SHOULD_LINEMERGE':'false','LINE_BREAKER':'([\\r\\n]+)','TIME_PREFIX':'"timestamp":\\s*"',
        'TIME_FORMAT':'%Y-%m-%dT%H:%M:%S.%3N%:z','MAX_TIMESTAMP_LOOKAHEAD':'35','KV_MODE':'json','TZ':'UTC'})
    namespace='/servicesNS/'+urllib.parse.quote(user,safe='')+'/water_soc'
    api.ensure(namespace+'/data/ui/views','water_treatment_soc',{'eai:data':dashboard()})
    for name,query in QUERIES.items():
        api.ensure(namespace+'/saved/searches',name,{'search':'index=water_soc sourcetype=water:soc '+query,
            'is_scheduled':'1','cron_schedule':'* * * * *','dispatch.earliest_time':'-2m','dispatch.latest_time':'now',
            'alert_type':'number of events','alert_comparator':'greater than','alert_threshold':'0','alert.track':'1',
            'alert.digest_mode':'1','alert.expires':'7d','disabled':'0'})

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--docker',help='Existing Splunk container name')
    p.add_argument('--api',default='https://127.0.0.1:8089');p.add_argument('--user',default='admin')
    p.add_argument('--run',required=True,type=Path);p.add_argument('--skip-config',action='store_true')
    p.add_argument('--wait-alerts',action='store_true',help='Wait up to 75 seconds and export triggered-alert evidence')
    a=p.parse_args();folder=a.run.resolve();events=[json.loads(l) for l in (folder/'events.jsonl').read_text().splitlines() if l.strip()]
    ids={e['run_id'] for e in events}
    if len(ids)!=1:raise ValueError('Expected exactly one run')
    run=next(iter(ids))
    if not re.fullmatch(r'[A-Za-z0-9_-]+',run):raise ValueError('Invalid run ID')
    api=API(a.user,getpass.getpass('Existing Splunk admin password: '),a.api,a.docker)
    api.call('/services/server/info?output_mode=json')
    if not a.skip_config:configure(api,a.user)
    prefix=f'index=water_soc sourcetype=water:soc run_id="{run}" '
    count=int(api.search(prefix+'| stats count')[0]['count'])
    if count==0:
        path='/services/receivers/simple?'+urllib.parse.urlencode({'index':'water_soc','sourcetype':'water:soc','source':'water-soc/'+run,'host':'water-soc-lab'})
        api.call(path,raw=(folder/'events.jsonl').read_bytes())
    elif count!=len(events):raise RuntimeError(f'Existing partial/duplicate import: {count} indexed versus {len(events)} source records. Inspect before retrying.')
    for _ in range(30):
        count=int(api.search(prefix+'| stats count')[0]['count'])
        if count==len(events):break
        time.sleep(2)
    if count!=len(events):raise RuntimeError('Indexing count did not reach expected total; rerun later without re-importing.')
    out=folder/'splunk';out.mkdir(exist_ok=True)
    results={name:api.search(prefix+query) for name,query in QUERIES.items()}
    results['indexed']=api.search(prefix+'| stats count dc(event_id) as unique_events min(_time) as first_event max(_time) as last_event by run_id')
    results['event-types']=api.search(prefix+'| stats count by event_type')
    baseline=next(x for x in json.loads((folder/'ground-truth.json').read_text()) if not x['expected']['attack'])
    results['baseline']={name:api.search(prefix+query,str(datetime.fromisoformat(baseline['start']).timestamp()),str(datetime.fromisoformat(baseline['end']).timestamp())) for name,query in QUERIES.items()}
    for name,data in results.items():(out/(re.sub(r'[^a-z0-9]+','-',name.lower()).strip('-')+'.json')).write_text(json.dumps(data,indent=2))
    summary={'run_id':run,'source_events':len(events),'indexed_events':count,'rules':{name:len(results[name]) for name in QUERIES},
             'baseline_false_positive_rows':sum(len(v) for v in results['baseline'].values()),'verified_in':'Splunk REST search jobs/export',
             'all_primary_rules_returned_results':all(results[name] for name in QUERIES)}
    (out/'verification.json').write_text(json.dumps(summary,indent=2));print(json.dumps(summary,indent=2))
    if a.wait_alerts:
        time.sleep(75)
        alerts=api.call('/servicesNS/'+urllib.parse.quote(a.user,safe='')+'/water_soc/alerts/fired_alerts?output_mode=json&count=0')
        (out/'triggered-alerts.json').write_text(alerts)
        print('Triggered-alert API response exported. Inspect timestamps/counts; an empty collection is not proof of a fired alert.')
    print('Open your existing Splunk Web address followed by /en-US/app/water_soc/water_treatment_soc')
    if not summary['all_primary_rules_returned_results'] or summary['baseline_false_positive_rows']:
        raise SystemExit('Detection verification needs investigation; see exported results.')
if __name__=='__main__':main()

