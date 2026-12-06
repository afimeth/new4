#!/usr/bin/env python3
"""Install only the dedicated native adapter's user service; preserve other services."""
import os,pathlib,shutil,subprocess,sys,json
root=pathlib.Path(__file__).resolve().parents[1]
node=shutil.which('node')
if not node: raise SystemExit('Node runtime is required')
unit=pathlib.Path.home()/'.config/systemd/user/new4-realmdoor.service'
unit.parent.mkdir(parents=True,exist_ok=True)
if unit.exists() and str(root) not in unit.read_text(): raise SystemExit('A different service already exists; not overwritten')
unit.write_text(f'''[Unit]
Description=New4 per-node Realmdoor (not canon writer)
[Service]
Type=simple
Environment=NEW4_GATE_ROOT={root}
ExecStart={node} {root}/src/realmdoor.mjs --serve
WorkingDirectory={root}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
UMask=0077
MemoryMax=384M
TasksMax=128
[Install]
WantedBy=default.target
''')
env=dict(os.environ);env['XDG_RUNTIME_DIR']=f'/run/user/{os.getuid()}';env['DBUS_SESSION_BUS_ADDRESS']='unix:path='+env['XDG_RUNTIME_DIR']+'/bus'
subprocess.run(['systemctl','--user','daemon-reload'],env=env,check=True)
subprocess.run(['systemctl','--user','enable','--now','new4-realmdoor.service'],env=env,check=True)
bin=pathlib.Path.home()/'.local/bin/new4-gate';bin.parent.mkdir(parents=True,exist_ok=True)
content=f'#!/bin/sh\nexec "{node}" "{root}/src/realmdoor.mjs" "$@"\n'
if bin.exists() and str(root) not in bin.read_text():raise SystemExit('Existing new4-gate launcher was preserved')
bin.write_text(content);bin.chmod(0o700)
print(json.dumps({'installed':True,'service':str(unit),'launcher':str(bin)}))
