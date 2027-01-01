"""SOC-02: viewer attempts a control action; safe mode rejects, lab flaw permits."""
import json
from run_lab import login,request
if __name__=='__main__':
    token=login('viewer','127.0.0.3')
    status,event=request('/control/setpoint',{'value':9.5},token,source='127.0.0.3')
    print('HTTP status:',status);print(json.dumps(event,indent=2))
