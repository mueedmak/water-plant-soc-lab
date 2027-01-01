"""SOC-01: bounded password guessing against the project's loopback lab ONLY."""
import time
from run_lab import request,login
if __name__=='__main__':
    for password in ('wrong-1','wrong-2','wrong-3','wrong-4'):
        status,_=request('/login',{'username':'operator','password':password},source='127.0.0.3')
        print('Authentication response:',status)
        time.sleep(.5)
    login('operator','127.0.0.3')
    print('Known LAB credential succeeded from the unapproved simulated source. Check authentication logs.')
