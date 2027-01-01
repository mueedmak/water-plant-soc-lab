# Water Plant SOC Lab

A small simulated water treatment plant that gets attacked three ways, and the Splunk rules that catch each attack. One run takes about 40 seconds and records both the packets and the plant's logs.

A two-person project for the Security Operations course at FAST-NUCES Islamabad.

![pH during one run](docs/ph-timeline.png)

In the last attack, the sensor reports 9.8 while the water stays at 7.2. An operator who only watches the sensor would react to a problem that isn't there.

## The attacks and the rules

| Attack | What happens | Splunk rule | Rows found |
|---|---|---|---:|
| Password guessing | Four wrong passwords from an unapproved address, then a correct one | SOC-01: three or more failed logins in 60 seconds | 1 |
| Setpoint change | A view-only user sets the target pH to 9.5 | SOC-02: a change by the wrong role, or a jump of more than 1 pH | 1 |
| Fake sensor reading | An operator forces the sensor to report 9.8 | SOC-03: reported and real pH differ by more than 0.5 | 8 |

The same rules found nothing in the normal period before the attacks. SOC-03 has eight rows because it matches every reading taken while the sensor was lying.

These numbers come from the run saved in [`sample-run`](sample-run), which has 50 log events. The full searches are in [`queries.json`](queries.json).

## How it fits together

![Architecture](docs/architecture.svg)

- `plant.py` plays the part of the plant controller. It has logins, three roles, a pH process and an event log.
- `run_lab.py` runs the normal period and the attacks, and records traffic with tcpdump.
- `evaluate.py` applies the same rules in Python, as a check that doesn't depend on Splunk.
- `correlate.py` matches packets to log entries. In the saved run, 32 responses matched their log entry exactly.
- `siem.py` loads a run into Splunk and sets up the dashboard and three alerts.

## What it looks like in Wireshark

The password guessing: four 401 responses, then a 200.

![Login attempts](docs/wireshark-logins.png)

The setpoint change. The plant logs `allowed_by_policy: false` but applies it anyway, because the lab switches off that role check on purpose.

![Setpoint request](docs/wireshark-setpoint.png)

Open any `.pcap` in `sample-run` and decode TCP port 18080 as HTTP to see these yourself.

## Run it

The attacks need Linux, Python 3.11 or newer, tcpdump and tshark:

```bash
sudo apt install tcpdump tshark
git clone https://github.com/mueedmak/water-plant-soc-lab.git
cd water-plant-soc-lab
sudo python3 run_lab.py .
sudo chown -R "$(id -u)" evidence
python3 evaluate.py "evidence/$(cat latest-run.txt)"
python3 correlate.py "evidence/$(cat latest-run.txt)"
```

To load that run into a local Splunk (it asks for your Splunk admin password and doesn't save it):

```bash
python3 siem.py --run "evidence/$(cat latest-run.txt)"
```

Add `--docker CONTAINER_NAME` if Splunk runs in Docker. The seven control tests run on any system with `python3 -m unittest test_controls`. GitHub runs those tests and the whole lab on every push, but not the Splunk step.

## Limits

- It is a teaching model. The plant speaks HTTP and JSON, not an industrial protocol such as Modbus.
- Everything runs on one machine and only listens on 127.0.0.1. The "attacker" is a second loopback address.
- We wrote both the attacks and the rules, so catching all three does not show how the rules would do on a real network.
- SOC-03 compares the sensor with the simulator's real value. A real plant would need a second sensor for that.
- The accounts and passwords in the code are made up for this lab.

## Team

Nameer Khan and Abdul Mueed Malik.
