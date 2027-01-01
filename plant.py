"""Loopback-only teaching plant. HTTP/JSON is a simulated control protocol, not Modbus.
Intentional authorization flaws require --vulnerable-lab. Never bind to a LAN.
"""
import argparse, hashlib, hmac, json, math, secrets, threading, time, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

USERS = {'operator': ('Operator-Lab-2026!', 'operator'),
         'viewer': ('Viewer-Lab-2026!', 'viewer'),
         'maintenance': ('Maintenance-Lab-2026!', 'maintenance')}

def utc():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')

class Plant:
    def __init__(self, folder, run_id, vulnerable=False):
        self.folder=Path(folder); self.folder.mkdir(parents=True,exist_ok=True)
        self.run_id=run_id; self.vulnerable=vulnerable; self.lock=threading.RLock()
        self.sessions={}; self.setpoint=7.2; self.true_ph=7.2; self.sensor_override=None
        self.started=time.monotonic(); self.updated=time.monotonic(); self.seq=0
    def log(self,event_type,**fields):
        with self.lock:
            self.seq+=1
            event={'timestamp':utc(),'event_id':f'{self.run_id}-{self.seq:06d}',
                   'run_id':self.run_id,'dataset':'water_soc_live','synthetic':True,
                   'asset':'plc-01','service':'plant','event_type':event_type,**fields}
            with (self.folder/'events.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(event)+'\n')
            return event
    def readings(self):
        with self.lock:
            now=time.monotonic(); elapsed=now-self.updated; self.updated=now
            self.true_ph+=(self.setpoint-self.true_ph)*(1-math.exp(-elapsed/4))
            phase=(now-self.started)/12
            return {'ph':round(self.sensor_override if self.sensor_override is not None else self.true_ph+.02*math.sin(phase),3),
                    'reference_ph':round(self.true_ph,3),'ph_setpoint':self.setpoint,
                    'tank_level_pct':round(65+2*math.sin(phase),2),
                    'flow_l_min':round(120+3*math.cos(phase),2)}

class Handler(BaseHTTPRequestHandler):
    server_version='WaterSOC-Lab/1.0'
    def log_message(self,*args):pass
    @property
    def plant(self):return self.server.plant
    def reply(self,status,payload):
        data=json.dumps(payload).encode(); self.send_response(status)
        self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)))
        self.end_headers();self.wfile.write(data)
    def identity(self):
        token=self.headers.get('Authorization','').removeprefix('Bearer ')
        return self.plant.sessions.get(token)
    def do_GET(self):
        if self.path=='/health':return self.reply(200,{'status':'ok','run_id':self.plant.run_id,'vulnerable_lab':self.plant.vulnerable})
        if self.path!='/telemetry':return self.reply(404,{'error':'not_found'})
        data=self.plant.readings()
        event=self.plant.log('telemetry',protocol='HTTP',source_ip=self.client_address[0],**data)
        self.reply(200,event)
    def do_POST(self):
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=4096:raise ValueError()
            body=json.loads(self.rfile.read(length))
            if not isinstance(body,dict):raise ValueError()
        except (ValueError,json.JSONDecodeError):return self.reply(400,{'error':'invalid_json'})
        ip=self.client_address[0]
        if self.path=='/login':
            actor=str(body.get('username',''))[:64]; user=USERS.get(actor)
            success=bool(user and hmac.compare_digest(str(body.get('password','')),user[0]))
            self.plant.log('authentication',actor=actor,source_ip=ip,access='remote',
                           outcome='success' if success else 'failure',approved_source=ip=='127.0.0.2')
            if not success:return self.reply(401,{'error':'invalid_credentials'})
            token=secrets.token_hex(24);self.plant.sessions[token]=(actor,user[1])
            return self.reply(200,{'token':token,'role':user[1]})
        identity=self.identity()
        if not identity:return self.reply(401,{'error':'authentication_required'})
        actor,role=identity
        with self.plant.lock:
            if self.path=='/control/setpoint':
                try:value=float(body['value'])
                except (KeyError,TypeError,ValueError):return self.reply(400,{'error':'numeric_value_required'})
                if not math.isfinite(value) or not 0<=value<=14:return self.reply(400,{'error':'outside_simulated_range'})
                allowed=role in ('operator','maintenance'); applied=allowed or self.plant.vulnerable
                before=self.plant.setpoint
                if applied:self.plant.setpoint=value
                event=self.plant.log('operator_action',action='setpoint_change',actor=actor,role=role,source_ip=ip,
                                    allowed_by_policy=allowed,outcome='applied' if applied else 'denied',
                                    old_value=before,new_value=value,delta=round(value-before,3))
                return self.reply(200 if applied else 403,event)
            if self.path=='/sensor/calibration':
                value=body.get('reported_ph')
                if value is not None:
                    try:value=float(value)
                    except (TypeError,ValueError):return self.reply(400,{'error':'numeric_value_required'})
                    if not math.isfinite(value) or not 0<=value<=14:return self.reply(400,{'error':'outside_simulated_range'})
                allowed=role=='maintenance';applied=allowed or self.plant.vulnerable
                before=self.plant.sensor_override
                if applied:self.plant.sensor_override=value
                event=self.plant.log('sensor_configuration',action='sensor_override',actor=actor,role=role,source_ip=ip,
                                    allowed_by_policy=allowed,outcome='applied' if applied else 'denied',
                                    old_value=before,new_value=value)
                return self.reply(200 if applied else 403,event)
            if self.path=='/maintenance/reset' and role=='maintenance':
                self.plant.setpoint=7.2;self.plant.true_ph=7.2;self.plant.sensor_override=None
                self.plant.log('maintenance',action='reset',actor=actor,source_ip=ip,outcome='success')
                return self.reply(200,{'status':'reset'})
        self.reply(404,{'error':'not_found'})

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--evidence',required=True)
    parser.add_argument('--run-id',required=True);parser.add_argument('--port',type=int,default=18080)
    parser.add_argument('--vulnerable-lab',action='store_true');args=parser.parse_args()
    server=ThreadingHTTPServer(('127.0.0.1',args.port),Handler)
    server.plant=Plant(args.evidence,args.run_id,args.vulnerable_lab)
    print('Loopback-only plant ready',flush=True);server.serve_forever()
if __name__=='__main__':main()
