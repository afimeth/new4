#!/usr/bin/env python3
"""Same-user KWin cursor telemetry; no journal reads.

Receives org.new4.Cursor.Report from KWin scripts and writes the latest sample to
$XDG_RUNTIME_DIR/new4-kwin-pointer.json. Besides the one-shot per-query scripts used
by new4-pointer, it keeps one persistent KWin script ("new4cursor_live") loaded that
reports on every cursorPosChanged, so position reads need no KWin round trip.
A heartbeat (alive_at) every 2 s tells readers the live script is still loaded.
"""
import json, os, pathlib, time
import gi
gi.require_version('Gio', '2.0')
from gi.repository import Gio, GLib

RUNTIME = pathlib.Path(os.environ.get('XDG_RUNTIME_DIR') or f'/run/user/{os.getuid()}')
OUT = RUNTIME / 'new4-kwin-pointer.json'
LIVE_NAME = 'new4cursor_live'
LIVE_JS = RUNTIME / (LIVE_NAME + '.js')
LIVE_SRC = ('function new4Report(){callDBus("org.new4.Cursor","/org/new4/Cursor","org.new4.Cursor","Report",'
            'JSON.stringify({x:workspace.cursorPos.x,y:workspace.cursorPos.y,tag:"live"}));}'
            'workspace.cursorPosChanged.connect(new4Report);new4Report();')
XML = '<node><interface name="org.new4.Cursor"><method name="Report"><arg type="s" name="payload" direction="in"/></method></interface></node>'
INFO = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
MIN_WRITE = 0.008  # coalesce bursts of cursor events to at most ~125 writes/s

state = {'sample': None, 'last_write': 0.0, 'pending': False, 'alive_at': 0.0, 'bus': None}


def write():
    state['pending'] = False
    s = state['sample']
    if s is None:
        return False
    value = dict(s, alive_at=state['alive_at'])
    tmp = OUT.with_suffix('.tmp')
    tmp.write_text(json.dumps(value))
    tmp.chmod(0o600)
    os.replace(tmp, OUT)
    state['last_write'] = time.monotonic()
    return False


def method(connection, sender, object_path, interface, name, params, invocation):
    try:
        value = json.loads(params.unpack()[0])
        if not all(isinstance(value.get(k), int) for k in ('x', 'y')) or not isinstance(value.get('tag'), str):
            raise ValueError('invalid cursor sample')
        value = {'x': value['x'], 'y': value['y'], 'tag': value['tag'], 'time': time.time()}
        state['sample'] = value
        if value['tag'] != 'live':
            write()  # one-shot query: its reader waits for exactly this tag
        elif not state['pending']:
            wait = MIN_WRITE - (time.monotonic() - state['last_write'])
            if wait <= 0:
                write()
            else:
                state['pending'] = True
                GLib.timeout_add(max(1, int(wait * 1000)), write)
        invocation.return_value(None)
    except Exception:
        invocation.return_dbus_error('org.new4.Cursor.Invalid', 'Invalid sample')


def kwin(method_name, args, sig, path='/Scripting', iface='org.kde.kwin.Scripting'):
    return state['bus'].call_sync('org.kde.KWin', path, iface, method_name,
                                  GLib.Variant(sig, args) if sig else None, None, Gio.DBusCallFlags.NONE, 2000, None)


def ensure_live():
    """Heartbeat: keep the persistent KWin script loaded; mark liveness for readers."""
    try:
        loaded = kwin('isScriptLoaded', (LIVE_NAME,), '(s)').unpack()[0]
        if not loaded:
            LIVE_JS.write_text(LIVE_SRC)
            sid = kwin('loadScript', (str(LIVE_JS), LIVE_NAME), '(ss)').unpack()[0]
            if sid < 0:
                raise RuntimeError('loadScript failed')
            kwin('run', None, None, path=f'/Scripting/Script{sid}', iface='org.kde.kwin.Script')
        state['alive_at'] = time.time()
    except Exception:
        state['alive_at'] = 0.0  # readers fall back to one-shot queries
    if state['sample'] is not None and state['sample'].get('tag') == 'live':
        write()
    return True


def bus_acquired(connection, name):
    connection.register_object('/org/new4/Cursor', INFO, method, None, None)


def name_acquired(connection, name):
    state['bus'] = connection
    ensure_live()
    GLib.timeout_add_seconds(2, ensure_live)


Gio.bus_own_name(Gio.BusType.SESSION, 'org.new4.Cursor', Gio.BusNameOwnerFlags.DO_NOT_QUEUE,
                 bus_acquired, name_acquired, lambda *a: None)
GLib.MainLoop().run()
