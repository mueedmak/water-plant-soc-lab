"""Meaningful checks: authentication, safe default, deliberate flaw, and detector negatives."""
import json,threading,unittest,tempfile,http.client
from plant import Plant,Handler,ThreadingHTTPServer
from evaluate import detect
class Controls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.server.plant=Plant(self.tmp.name,'test');self.worker=threading.Thread(target=self.server.serve_forever);self.worker.start()
    def tearDown(self):self.server.shutdown();self.worker.join();self.server.server_close();self.tmp.cleanup()
    def post(self,path,body,token=''):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port)
        c.request('POST',path,json.dumps(body),{'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        r=c.getresponse();status=r.status;data=json.loads(r.read());c.close();return status,data
    def token(self,actor):return self.post('/login',{'username':actor,'password':actor.title()+'-Lab-2026!'})[1]['token']
    def test_auth_required(self):self.assertEqual(self.post('/control/setpoint',{'value':9.5})[0],401)
    def test_safe_default_denies_viewer(self):
        self.assertEqual(self.post('/control/setpoint',{'value':9.5},self.token('viewer'))[0],403)
        self.assertEqual(self.server.plant.setpoint,7.2)
    def test_explicit_flaw_changes_state_and_logs(self):
        self.server.plant.vulnerable=True
        status,event=self.post('/control/setpoint',{'value':9.5},self.token('viewer'))
        self.assertEqual(status,200);self.assertFalse(event['allowed_by_policy']);self.assertEqual(self.server.plant.setpoint,9.5)
    def test_operator_cannot_calibrate_in_safe_mode(self):
        self.assertEqual(self.post('/sensor/calibration',{'reported_ph':9.8},self.token('operator'))[0],403)
    def test_bad_values_rejected(self):self.assertEqual(self.post('/control/setpoint',{'value':99},self.token('operator'))[0],400)
    def test_sensor_tampering_preserves_reference(self):
        self.server.plant.vulnerable=True;self.post('/sensor/calibration',{'reported_ph':9.8},self.token('operator'))
        r=self.server.plant.readings();self.assertEqual(r['ph'],9.8);self.assertAlmostEqual(r['reference_ph'],7.2)
    def test_login_window_and_baseline(self):
        def event(seconds):return {'timestamp':f'2026-11-14T10:{seconds//60:02d}:{seconds%60:02d}+00:00','event_id':str(seconds),'event_type':'authentication','outcome':'failure','actor':'operator','source_ip':'127.0.0.3'}
        self.assertFalse(detect([event(0),event(70),event(140)]))
        self.assertEqual(len(detect([event(0),event(1),event(2)])),1)
if __name__=='__main__':unittest.main()
