"""Finite, reproducible attack exercise against this project's loopback plant only.
Run on Linux: sudo python3 run_lab.py . All captures are bounded and processes cleaned up.
"""
import argparse, hashlib, http.client, json, os, shutil, signal, subprocess, sys, threading, time
from datetime import datetime,timezone
from pathlib import Path

ROOT=Path(__file__).resolve().parent
PORT=18080
from plant import utc
def request(path,body=None,token=None,source='127.0.0.2'):
    conn=http.client.HTTPConnection('127.0.0.1',PORT,timeout=5,source_address=(source,0))
    headers={'Content-Type':'application/json'}
    if token:headers['Authorization']='Bearer '+token
    conn.request('POST' if body is not None else 'GET',path,json.dumps(body) if body is not None else None,headers)
    resp=conn.getresponse();status=resp.status;data=json.loads(resp.read());conn.close();return status,data
def login(actor,source='127.0.0.2'):
    status,data=request('/login',{'username':actor,'password':actor.title()+'-Lab-2026!'},source=source)
    if status!=200:raise RuntimeError('Lab login failed')
    return data['token']
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('output',nargs='?',default='.')
    args=parser.parse_args()
    if os.name!='posix' or os.geteuid()!=0:raise SystemExit('Packet capture needs Linux and root: sudo python3 run_lab.py')
    if not shutil.which('tcpdump'):raise SystemExit('tcpdump required')
    run_id=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    folder=Path(args.output).resolve()/'evidence'/run_id;folder.mkdir(parents=True,exist_ok=False)
    processes=[];stop=threading.Event();failures=[];ground=[]
    with (folder/'runtime.log').open('w') as runtime:
        proc=subprocess.Popen([sys.executable,str(ROOT/'plant.py'),'--evidence',str(folder),'--run-id',run_id,'--vulnerable-lab'],stdout=runtime,stderr=runtime);processes.append(proc)
        try:
            for _ in range(50):
                if proc.poll() is not None:raise RuntimeError('Plant did not start; port may already be in use')
                try:
                    status,health=request('/health')
                    if health.get('run_id')==run_id:break
                except OSError:time.sleep(.1)
            else:raise RuntimeError('Plant startup timeout')
            def poll():
                with (folder/'scada.jsonl').open('a') as log:
                    while not stop.is_set():
                        try:
                            _,data=request('/telemetry');data['scada_received_at']=utc();log.write(json.dumps(data)+'\n');log.flush()
                        except Exception as error:failures.append(str(error))
                        stop.wait(1)
            worker=threading.Thread(target=poll);worker.start()
            def capture(name,action):
                caplog=(folder/(name+'-capture.log')).open('w')
                cap=subprocess.Popen(['tcpdump','-i','lo','-nn','-U','-s','0','-c','2000','-w',str(folder/(name+'.pcap')),'tcp','port',str(PORT)],stdout=caplog,stderr=caplog);processes.append(cap)
                time.sleep(.6)
                if cap.poll() is not None:raise RuntimeError('Capture failed')
                start=utc();result=action();time.sleep(2);end=utc()
                cap.send_signal(signal.SIGINT);cap.wait(timeout=10);caplog.close()
                ground.append({'run_id':run_id,'scenario':name,'start':start,'end':end,'expected':result})
            tokens={}
            def baseline():
                tokens['operator']=login('operator');tokens['viewer']=login('viewer');tokens['maintenance']=login('maintenance')
                status,_=request('/control/setpoint',{'value':7.25},tokens['operator']);assert status==200
                time.sleep(6)
                request('/maintenance/reset',{},tokens['maintenance'])
                return {'attack':False,'expected_alerts':0,'normal_actions':'successful approved-source logins and authorized small setpoint change'}
            capture('01-baseline',baseline)
            def remote():
                for password in ('wrong-1','wrong-2','wrong-3','wrong-4'):
                    status,_=request('/login',{'username':'operator','password':password},source='127.0.0.3');assert status==401;time.sleep(.5)
                login('operator','127.0.0.3')
                return {'attack':True,'rule':'SOC-01','failures':4,'unapproved_source_successes':1,'source_ip':'127.0.0.3'}
            capture('02-remote-access',remote)
            def setpoint():
                status,event=request('/control/setpoint',{'value':9.5},tokens['viewer'],source='127.0.0.3')
                assert status==200 and event['allowed_by_policy'] is False
                time.sleep(7)
                return {'attack':True,'rule':'SOC-02','unauthorized_changes':1,'old_value':7.2,'new_value':9.5,'actor':'viewer'}
            capture('03-setpoint-change',setpoint)
            request('/maintenance/reset',{},tokens['maintenance']);time.sleep(2)
            def sensor():
                status,event=request('/sensor/calibration',{'reported_ph':9.8},tokens['operator'],source='127.0.0.3')
                assert status==200 and event['allowed_by_policy'] is False
                time.sleep(6)
                return {'attack':True,'rule':'SOC-03','reported_ph':9.8,'reference_ph':7.2,'unauthorized_sensor_changes':1}
            capture('04-sensor-tampering',sensor)
            request('/maintenance/reset',{},tokens['maintenance']);time.sleep(2)
            if failures:raise RuntimeError('SCADA polling failures: '+str(failures))
        finally:
            stop.set()
            if 'worker' in locals():worker.join(timeout=5)
            for p in reversed(processes):
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
    (folder/'ground-truth.json').write_text(json.dumps(ground,indent=2))
    manifest={'run_id':run_id,'completed_at':utc(),'network':'IPv4 loopback only',
              'files':{p.name:{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in folder.iterdir() if p.is_file()}}
    (folder/'manifest.json').write_text(json.dumps(manifest,indent=2));(ROOT/'latest-run.txt').write_text(run_id+'\n')
    print(json.dumps({'run_id':run_id,'folder':str(folder),'status':'complete'}))
if __name__=='__main__':main()
