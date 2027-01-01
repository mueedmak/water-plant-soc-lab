"""Install a bounded local Splunk app. Run as Kali after installing Splunk.
Creates only this lab's app and dedicated local server configuration.
"""
import argparse,json,secrets,os
from pathlib import Path
from xml.sax.saxutils import escape

QUERIES={
 'SOC-01 Remote login failures': 'event_type=authentication outcome=failure | sort 0 _time | streamstats time_window=60s count as failures by run_id actor source_ip | where failures>=3 | stats max(failures) as failures earliest(_time) as first_detection by run_id actor source_ip',
 'SOC-02 Unexpected setpoint change': 'event_type=operator_action action=setpoint_change outcome=applied | where (role!="operator" AND role!="maintenance") OR abs(delta)>1 | table _time run_id actor role source_ip old_value new_value delta outcome',
 'SOC-03 Sensor integrity mismatch': 'event_type=telemetry | eval discrepancy=abs(ph-reference_ph) | where discrepancy>0.5 | table _time run_id asset ph reference_ph discrepancy',
}
def write(path,text):path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text,encoding='utf-8')
def dashboard():
    panels=[('Observed telemetry events','single','event_type=telemetry | stats count'),
            ('Authentication outcomes','table','event_type=authentication | stats count by actor source_ip outcome approved_source'),
            ('pH: reported, reference and target','chart','event_type=telemetry | timechart span=1s max(ph) as Reported_pH max(reference_ph) as Reference_pH max(ph_setpoint) as Target_pH'),
            ('Tank level and flow','chart','event_type=telemetry | timechart span=1s avg(tank_level_pct) as Tank_level_pct avg(flow_l_min) as Flow_L_min'),
            *[(name,'table',query) for name,query in QUERIES.items()],
            ('Successful access from unapproved source','table','event_type=authentication outcome=success approved_source=false | table _time actor source_ip outcome'),
            ('Out-of-range process values (6.5–8.5 lab limits)','table','event_type=telemetry | where ph<6.5 OR ph>8.5 | table _time asset ph reference_ph ph_setpoint'),
            ('Audit trail: operator and sensor actions','table','event_type=operator_action OR event_type=sensor_configuration | table _time actor role action old_value new_value allowed_by_policy outcome')]
    result=['<form version="1.1" theme="dark"><label>Water Treatment Plant SOC</label><description>Controlled Kali VM laboratory • synthetic plant • real HTTP exchanges, audit logs and packet captures. Reference pH is a simulation oracle, not an independently calibrated physical sensor.</description>',
            '<fieldset submitButton="false"><input type="time" token="window"><label>Evidence time</label><default><earliest>0</earliest><latest>now</latest></default></input><input type="text" token="run"><label>Run ID (* = all)</label><default>*</default></input></fieldset>']
    for name,kind,query in panels:
        result.append('<row><panel><title>'+escape(name)+'</title><'+kind+'><search><query>'+escape('index=water_soc sourcetype=water:soc run_id="$run$" '+query)+'</query><earliest>$window.earliest$</earliest><latest>$window.latest$</latest></search>')
        if kind=='chart':result.append('<option name="charting.chart">line</option><option name="charting.legend.placement">bottom</option>')
        if kind=='table':result.append('<option name="count">10</option>')
        result.append('</'+kind+'></panel></row>')
    result.append('</form>');return '\n'.join(result)
def main():
    p=argparse.ArgumentParser();p.add_argument('--splunk-home',default='/opt/splunk');p.add_argument('--project',default=str(Path(__file__).resolve().parent));p.add_argument('--export-only',action='store_true');p.add_argument('--new-instance',action='store_true');a=p.parse_args()
    if not a.export_only and not a.new_instance:raise SystemExit('For existing Splunk use siem.py. This installer requires --new-instance because it sets new-instance server configuration. Use --export-only to generate portable app files safely.')
    project=Path(a.project).resolve()
    if a.export_only:
        dest=project/'splunk-app'
    else:dest=Path(a.splunk_home)/'etc/apps/water_soc'
    write(dest/'default/app.conf','[install]\nis_configured = 1\n[ui]\nis_visible = 1\nlabel = Water Treatment SOC\n[launcher]\nauthor = SOC project team\ndescription = Isolated water treatment SOC teaching lab\nversion = 1.0.0\n')
    write(dest/'local/indexes.conf','[water_soc]\nhomePath = $SPLUNK_DB/water_soc/db\ncoldPath = $SPLUNK_DB/water_soc/colddb\nthawedPath = $SPLUNK_DB/water_soc/thaweddb\nmaxTotalDataSizeMB = 100\nmaxDataSize = 10\nfrozenTimePeriodInSecs = 2592000\n')
    write(dest/'local/inputs.conf',f'[monitor://{project}/evidence/*/events.jsonl]\ndisabled = 0\nindex = water_soc\nsourcetype = water:soc\ncrcSalt = <SOURCE>\n')
    write(dest/'local/props.conf','[water:soc]\nSHOULD_LINEMERGE = false\nLINE_BREAKER = ([\\r\\n]+)\nTIME_PREFIX = "timestamp":\\s*"\nTIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3N%:z\nMAX_TIMESTAMP_LOOKAHEAD = 35\nTZ = UTC\nKV_MODE = json\nTRUNCATE = 20000\n')
    saved=[]
    for title,query in QUERIES.items():
        saved.append(f'[{title}]\nsearch = index=water_soc sourcetype=water:soc {query}\nis_scheduled = 1\ncron_schedule = * * * * *\ndispatch.earliest_time = -2m\ndispatch.latest_time = now\nalert_type = number of events\nalert_comparator = greater than\nalert_threshold = 0\nalert.digest_mode = 1\nalert.track = 1\nalert.expires = 7d\ncounttype = number of events\nquantity = 0\nrelation = greater than\n')
    write(dest/'local/savedsearches.conf','\n'.join(saved))
    write(dest/'default/data/ui/views/water_treatment_soc.xml',dashboard())
    write(dest/'default/data/ui/nav/default.xml','<nav search_view="search"><view name="water_treatment_soc" default="true"/><view name="search"/></nav>')
    write(dest/'metadata/local.meta','[]\naccess = read : [ * ], write : [ admin ]\nexport = system\n')
    write(project/'queries.json',json.dumps(QUERIES,indent=2));write(project/'splunk-dashboard.xml',dashboard())
    if a.export_only:return
    home=Path(a.splunk_home)
    write(home/'etc/system/local/web.conf','[settings]\nhttpport = 18000\nserver.socket_host = 127.0.0.1\nstartwebserver = 1\n')
    write(home/'etc/system/local/server.conf','[general]\nserverName = water-soc-kali\n[diskUsage]\nminFreeSpace = 3000\n')
    write(home/'etc/system/local/indexes.conf','[_internal]\nmaxTotalDataSizeMB = 100\n[_audit]\nmaxTotalDataSizeMB = 50\n[_introspection]\nmaxTotalDataSizeMB = 50\n[_telemetry]\nmaxTotalDataSizeMB = 50\n')
    secret=Path.home()/'.water-soc-admin'
    if not secret.exists():
        secret.write_text('Soc!'+secrets.token_urlsafe(18));secret.chmod(0o600)
        write(home/'etc/system/local/user-seed.conf','[user_info]\nUSERNAME = admin\nPASSWORD = '+secret.read_text()+'\n')
        (home/'etc/system/local/user-seed.conf').chmod(0o600)
    print('Lab app configured; admin password saved locally in ~/.water-soc-admin (not printed).')
if __name__=='__main__':main()
