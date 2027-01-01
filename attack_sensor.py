"""SOC-03: non-maintenance operator attempts to override the simulated sensor."""
import json
from run_lab import login,request
if __name__=='__main__':
    token=login('operator','127.0.0.3')
    status,event=request('/sensor/calibration',{'reported_ph':9.8},token,source='127.0.0.3')
    print('HTTP status:',status);print(json.dumps(event,indent=2))
