#!/usr/bin/env bash
# RedmiSlavePhone: one interactive, offline USB/Fastboot diagnostic workflow.
# Run as the ordinary Ubuntu live user: bash redmi-safe-diagnostics.sh
set -eu
case "$#:${1-}" in
  0:|1:--preflight-only) ;;
  *) printf '%s\n' 'Usage: bash redmi-safe-diagnostics.sh [--preflight-only]' >&2; exit 2 ;;
esac
export LC_ALL=C
if [ "$(id -u)" = 0 ] || [ ! -t 1 ]; then
  echo 'Run from a normal interactive Ubuntu Live terminal, not as root.'; exit 1
fi
exec python3 - "$@" <<'PY'
from collections import Counter
import datetime, json, os, pathlib, re, selectors, shlex, shutil, signal, subprocess, time, sys

EXPECT=('ff:42:03',)
reviewed_usb={}
SYS=pathlib.Path('/sys/bus/usb/devices')
TTY=None
TIMELINE=None
PRIVATE=None
REPORT=None
OUT=None
capture=None
approved=None
target=None
protocol_reply=False
monitors=[]
os.umask(0o077)

def clean(s):
    s=''.join(c if c in '\n\t' or 32<=ord(c)<127 else '?' for c in str(s))
    return s[:48000]
def log(s):
    s=clean(s); print(s,flush=True)
    if REPORT: REPORT.write(s+'\n'); REPORT.flush()
def event(message):
    if TIMELINE:
        TIMELINE.write(datetime.datetime.now(datetime.timezone.utc).isoformat() + ' ' + message + '\n')
        TIMELINE.flush()
    log(message)

def ask(s):
    print(s,end='',flush=True); a=TTY.readline()
    if not a: raise RuntimeError('No operator input.')
    return a.strip()
def yes(s): return ask(s+' [y/N] ').lower()=='y'
def require(s):
    if not yes(s): raise RuntimeError('Required confirmation declined: '+s)
def run(*cmd,limit=12,ok=True,stdin=None):
    try:
        p=subprocess.run(cmd,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',timeout=limit)
        if ok and p.returncode: raise RuntimeError(f'{cmd[-1] if len(cmd)==1 else cmd[0]} failed (exit {p.returncode})')
        return p.returncode,p.stdout.strip()
    except subprocess.TimeoutExpired as e:
        if ok: raise RuntimeError(f'{cmd[0]} timed out.') from e
        raw=e.stdout or b''; return 124,(raw.decode('utf-8','replace') if isinstance(raw,bytes) else raw)
def get(*cmd,**kw): return run(*cmd,**kw)[1]
def sudo(*cmd,**kw): return run('sudo','-n',*cmd,**kw)
def sget(*cmd,**kw): return sudo(*cmd,**kw)[1]
def filetext(p): return p.read_text(errors='replace').strip()
def elapsed(t): return f'T+{time.monotonic()-t:.1f}s'
def gate_disks():
    if get('findmnt','-n','-o','SOURCE,FSTYPE','/') .split()!=['/cow','overlay']: raise RuntimeError('Not the expected Ubuntu live overlay.')
    if get('swapon','--show','--noheadings'): raise RuntimeError('Active swap detected.')
    for p in ('/dev/nvme0n1','/dev/nvme1n1'):
        if not pathlib.Path(p).exists() or get('lsblk','-nr','-o','MOUNTPOINTS',p).strip(): raise RuntimeError('Expected unmounted internal SSD check failed: '+p)
    boot=get('findmnt','-n','-o','SOURCE,OPTIONS','/cdrom').split()
    if len(boot)!=2 or 'ro' not in boot[-1].split(','): raise RuntimeError('Boot media is not mounted read-only at /cdrom.')
    if 'usb' not in get('lsblk','-n','-o','TRAN',str(pathlib.Path('/dev')/get('lsblk','-n','-o','PKNAME',boot[0]).strip())).split(): raise RuntimeError('Boot source is not a USB disk.')
    if get('findmnt','-n','-o','FSTYPE','-T','/cow/upper')!='tmpfs' or 'persistent' in filetext(pathlib.Path('/proc/cmdline')).split():
        raise RuntimeError('Live overlay is not backed by tmpfs.')
    if shutil.disk_usage('/cow/upper').free < 256 * 1024**2:
        raise RuntimeError('Less than 256 MiB available in the live overlay.')
def parse_guard(text, *, policy=False):
    result={}
    for line in text.splitlines():
        if not line.strip(): continue
        a=shlex.split(line)
        if policy and len(a)==2 and re.fullmatch(r'\d+:',a[0]) and a[1] in ('block','reject'):
            result[int(a[0][:-1])]=(a[1],None,{})
            continue
        if len(a)<4 or not re.fullmatch(r'\d+:',a[0]) or a[1] not in ('allow','block','reject') or a[2]!='id' or not re.fullmatch(r'[0-9a-fA-F]{4}:[0-9a-fA-F]{4}',a[3]): raise RuntimeError('Unrecognized USBGuard entry.')
        # Parse attributes as tokens, not substrings inside untrusted names.
        attrs={}; i=4
        while i<len(a):
            k=a[i]; i+=1
            if k not in ('serial','name','hash','parent-hash','via-port','with-interface','with-connect-type') or k in attrs or i>=len(a): raise RuntimeError('Unrecognized or duplicate USBGuard attribute.')
            v=a[i]; i+=1
            if k=='with-interface':
                if v=='equals':
                    if i>=len(a): raise RuntimeError('Missing interface set.')
                    v=a[i]; i+=1
                if v=='{':
                    vv=[]
                    while i<len(a) and a[i]!='}': vv.append(a[i]); i+=1
                    if i>=len(a): raise RuntimeError('Malformed interface set.')
                    i+=1
                else: vv=[v]
                if any(not re.fullmatch(r'[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}',x) for x in vv): raise RuntimeError('Unexpected interface syntax.')
                attrs[k]=tuple(x.lower() for x in vv)
            else: attrs[k]=v
        ident=int(a[0][:-1])
        if ident in result:
            raise RuntimeError('Duplicate USBGuard device or rule ID.')
        result[ident]=(a[1],a[3].lower(),attrs)
    return result

def devices(): return parse_guard(sget('usbguard','list-devices'))
def summary(k,v):
    state,vid,a=v
    return f'ID {k}: {state} {vid} interfaces={",".join(a.get("with-interface",()))}'
GUARD_CONFIG='/etc/usbguard/usbguard-daemon.conf'
GUARD_RULES='/etc/usbguard/rules.conf'
GUARD_SETTINGS={
    'ImplicitPolicyTarget':'block',
    'PresentDevicePolicy':'apply-policy',
    'InsertedDevicePolicy':'apply-policy',
    'AuthorizedDefault':'none',
    'RestoreControllerDeviceState':'false',
}

def usb_snapshot():
    inventory={}
    for entry in SYS.iterdir():
        if (entry/'idVendor').exists() and (entry/'idProduct').exists():
            vid=filetext(entry/'idVendor')+':'+filetext(entry/'idProduct')
            if not re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{4}',vid) or not re.fullmatch(r'usb[0-9]+|[0-9]+-[0-9]+(?:\.[0-9]+)*',entry.name):
                raise RuntimeError('Unexpected USB inventory format.')
            inventory[entry.name]=(vid,filetext(entry/'devnum'))
    if not inventory:
        raise RuntimeError('USB inventory is empty.')
    return inventory

def review_usb_inventory():
    snapshot=usb_snapshot()
    for port,(vid,_) in sorted(snapshot.items()):
        log(f'Attached USB device: {vid} at {port}')
    require('Every listed USB device is trusted and the target phone is physically unplugged?')
    if usb_snapshot()!=snapshot:
        raise RuntimeError('The USB inventory changed during review.')
    return snapshot

def repair_config(original):
    folder='/etc/usbguard/rules.d'
    values={}
    for line in original.splitlines():
        item=re.fullmatch(r'\s*(\w+)\s*=\s*(.*?)\s*',line)
        if item:
            values.setdefault(item[1],[]).append(item[2])
    rule_files=values.get('RuleFile',[GUARD_RULES])
    rule_folders=[value.rstrip('/') for value in values.get('RuleFolder',[folder])]
    if rule_files not in ([GUARD_RULES],['']) or rule_folders not in ([folder],['']):
        raise RuntimeError('Custom USBGuard policy paths require manual review.')
    rc,_=sudo('test','-e',folder,ok=False)
    if rc==0 and sget('find',folder,'-mindepth','1','-maxdepth','1','-print','-quit'):
        raise RuntimeError('USBGuard rule folder is populated. Review its policy manually.')
    if any(sudo('test','-L',path,ok=False)[0]==0 for path in (folder,GUARD_CONFIG,GUARD_RULES)):
        raise RuntimeError('USBGuard policy paths contain a symlink. Review them manually.')
    updates={'RuleFile':GUARD_RULES,**GUARD_SETTINGS}
    pattern=r'^\s*(?:'+ '|'.join(updates)+r')\s*='
    retained=[line for line in original.splitlines() if not re.match(pattern,line)]
    return '\n'.join([*retained,*(f'{key}={value}' for key,value in updates.items()),''])

def reviewed_rules(generated, inventory):
    rules=[line for line in generated.splitlines() if line.strip()]
    parsed=parse_guard('\n'.join(f'{n}: {line}' for n,line in enumerate(rules,1)),policy=True)
    expected=Counter(vid for vid,_ in inventory.values())
    if Counter(vid for _,vid,_ in parsed.values())!=expected:
        raise RuntimeError('Generated policy differs from the current USB inventory.')
    for state,vid,attrs in parsed.values():
        port=attrs.get('via-port','')
        if (state!='allow' or not attrs.get('hash') or not attrs.get('with-interface')
                or EXPECT[0] in attrs.get('with-interface',())
                or port not in inventory or inventory[port][0]!=vid):
            raise RuntimeError('Generated policy contains an unexpected or insufficiently scoped rule.')
    if {attrs['via-port'] for _,_,attrs in parsed.values()}!=set(inventory):
        raise RuntimeError('Generated policy does not cover each attached USB instance exactly once.')
    return rules,parsed

def setup_guard():
    try:
        gate_guard()
        inventory_before()
    except RuntimeError as error:
        event('USBGuard review required: '+str(error))
    else:
        event('Existing USBGuard policy passed review. No changes needed.')
        return
    gate_disks()
    gate_net()
    snapshot=usb_snapshot()
    if snapshot!=reviewed_usb:
        raise RuntimeError('USB inventory changed after baseline review.')
    original=sget('cat',GUARD_CONFIG)
    revised=repair_config(original)
    generated=sget('usbguard','generate-policy','--with-ports')
    rules,parsed=reviewed_rules(generated,snapshot)
    for _,vid,attrs in parsed.values():
        log(f"Proposed allow: {vid} port {attrs['via-port']} interfaces {','.join(attrs['with-interface'])}")
    require('All listed devices are trusted, including the boot media and input devices, and the Redmi remains unplugged. Apply this default-deny USBGuard policy?')
    if usb_snapshot()!=snapshot or sget('cat',GUARD_CONFIG)!=original or repair_config(original)!=revised:
        raise RuntimeError('USB inventory or policy layout changed during review.')
    if reviewed_rules(sget('usbguard','generate-policy','--with-ports'),snapshot)[1]!=parsed:
        raise RuntimeError('USB identity changed during review.')
    gate_net()
    (PRIVATE/'usbguard-daemon.before.conf').write_text(original+'\n')
    if sudo('test','-f',GUARD_RULES,ok=False)[0]==0:
        (PRIVATE/'usbguard-rules.before.conf').write_text(sget('cat',GUARD_RULES)+'\n')
    for target_path, content in ((GUARD_RULES,'\n'.join([*rules,'block',''])),(GUARD_CONFIG,revised)):
        source=PRIVATE/pathlib.Path(target_path).name
        source.write_text(content)
        stage=sget('mktemp','/etc/usbguard/.redmi-policy.XXXXXXXX')
        sudo('install','-m','0600',str(source),stage)
        sudo('mv','-T',stage,target_path)
    sudo('systemctl','restart','usbguard',limit=25)
    gate_guard()
    inventory_before()
    event('Reviewed USBGuard policy installed and default-deny verified.')

def gate_guard():
    if get('systemctl','is-active','usbguard')!='active': raise RuntimeError('USBGuard not active.')
    conf=sget('cat',GUARD_CONFIG).splitlines()
    for k,v in GUARD_SETTINGS.items():
        vals=[x.split('=',1)[1].strip() for x in conf if x.strip().startswith(k+'=')]
        if vals!=[v]: raise RuntimeError('USBGuard configuration mismatch: '+k)
    for k,v in [('ImplicitPolicyTarget','block'),('InsertedDevicePolicy','apply-policy')]:
        if sget('usbguard','get-parameter',k)!=v: raise RuntimeError('USBGuard runtime parameter mismatch: '+k)
    roots=list(SYS.glob('usb*/authorized_default'))
    if not roots or any(filetext(x)!='0' for x in roots): raise RuntimeError('USB controller default authorization not zero.')
    rules=parse_guard(sget('usbguard','list-rules'),policy=True)
    allows=[(vid,a) for state,vid,a in rules.values() if state=='allow']
    reviewed_ids={vid for vid,_ in reviewed_usb.values()}
    if not allows or any(vid not in reviewed_ids or not a.get('hash') or not a.get('with-interface')
                         or EXPECT[0] in a['with-interface'] for vid,a in allows):
        raise RuntimeError('Active rules differ from the reviewed USB baseline.')
def gate_net():
    if get('nmcli','networking')!='disabled': raise RuntimeError('Networking enabled.')
    if any(x['ifname']!='lo' and 'UP' in x.get('flags',[]) for x in json.loads(get('ip','-j','link','show'))): raise RuntimeError('Non-loopback interface UP.')
    for fam in ('-4','-6'):
        if any(x.startswith('default ') for x in get('ip',fam,'route','show','table','all').splitlines()): raise RuntimeError('Default route exists.')
    r=get('rfkill','list'); pairs=re.findall(r'Soft blocked:\s*(yes|no)\s*\n\s*Hard blocked:\s*(yes|no)',r)
    if not pairs or any(a==b=='no' for a,b in pairs): raise RuntimeError('Radio blocking not verified.')
def network_names():
    return frozenset(x['ifindex'] for x in json.loads(get('ip','-j','link','show')))

def gate_full():
    gate_disks(); gate_guard(); gate_net()
    for k,v in [('automount','false'),('automount-open','false'),('autorun-never','true')]:
        if get('gsettings','get','org.gnome.desktop.media-handling',k)!=v: raise RuntimeError('Desktop setting failed: '+k)
def inventory_before():
    d=devices()
    observed=Counter((v[2].get('via-port'),v[1]) for v in d.values())
    expected=Counter((port,vid) for port,(vid,_) in reviewed_usb.items())
    if (not d or observed!=expected or usb_snapshot()!=reviewed_usb
            or any(v[0]!='allow' or EXPECT[0] in v[2].get('with-interface',()) for v in d.values())):
        raise RuntimeError('Unexpected, Fastboot, or blocked device in the reviewed baseline.')
    return d
def parse_desc(raw):
    if not 18 <= len(raw) <= 8192 or raw[:2]!=b'\x12\x01' or raw[17]!=1:
        raise RuntimeError('Unexpected USB device descriptor or configuration count.')
    if len(raw)<27 or raw[18:20]!=b'\x09\x02' or int.from_bytes(raw[20:22],'little')!=len(raw)-18 or raw[22]!=1:
        raise RuntimeError('Unexpected USB configuration layout.')
    i=0; codes=[]; endpoints=[]; configs=0
    while i<len(raw):
        if i+2>len(raw) or raw[i]<2 or i+raw[i]>len(raw): raise RuntimeError('Malformed raw USB descriptor.')
        d=raw[i:i+raw[i]]; t=d[1]
        if t==2: configs+=1
        if t==4:
            if len(d)<9: raise RuntimeError('Short interface descriptor.')
            if d[3]!=0 or d[4]!=2:
                raise RuntimeError('Unexpected alternate setting or endpoint count.')
            codes.append(':'.join(f'{n:02x}' for n in d[5:8]))
        if t==5:
            if len(d)<7: raise RuntimeError('Short endpoint descriptor.')
            endpoints.append((d[2],d[3]&3))
        i+=len(d)
    if configs!=1 or tuple(codes)!=EXPECT or len(endpoints)!=2 or {t for _,t in endpoints}!={2} or {e&0x80 for e,_ in endpoints}!={0,128} or any(not (1<=e&0x7f<=15) for e,_ in endpoints): raise RuntimeError('Descriptor is not exactly one Fastboot interface with bulk IN/OUT endpoints.')
    return codes,endpoints
def phone_sys(v):
    port=v[2].get('via-port','')
    if not re.fullmatch(r'\d+-\d+(?:\.\d+)*',port): raise RuntimeError('Unrecognized physical USB port.')
    p=SYS/port
    if filetext(p/'idVendor')+':'+filetext(p/'idProduct')!=v[1]: raise RuntimeError('Sysfs VID/PID mismatch.')
    b=int(filetext(p/'busnum')); d=int(filetext(p/'devnum'))
    with (p/'descriptors').open('rb') as descriptors:
        raw=descriptors.read(8193)
    vendor,product=(int(value,16) for value in v[1].split(':'))
    if raw[8:12]!=vendor.to_bytes(2,'little')+product.to_bytes(2,'little'):
        raise RuntimeError('Raw descriptor VID/PID mismatch.')
    return port,p,b,d,raw
def check_target(expected,base,state):
    gate_net(); gate_guard()
    if network_names()!=net_base:
        raise RuntimeError('Host network interface inventory changed. Unplug now.')
    now=devices()
    # All original devices must be unchanged; any other new device is a stop.
    if any(now.get(k)!=v for k,v in base.items()): raise RuntimeError('Baseline USB devices changed.')
    extra={k:v for k,v in now.items() if k not in base}
    if not extra: return None
    if set(extra)!={expected}:
        for ident,entry in extra.items():
            event('New USB instance: '+summary(ident,entry))
        raise RuntimeError('USB inventory changed or phone re-enumerated. Unplug now.')
    v=extra[expected]
    if v[0]!=state or v[2].get('with-interface')!=EXPECT: raise RuntimeError('Phone authorization or interface changed. Unplug now.')
    port,p,b,d,raw=phone_sys(v)
    if (port,b,d,raw)!=(target[0],target[2],target[3],target[4]): raise RuntimeError('Phone USB identity/descriptor changed. Unplug now.')
    if filetext(p/'authorized')!=('1' if state=='allow' else '0'): raise RuntimeError('Kernel device authorization mismatch.')
    return v

def stop_capture():
    global capture
    if capture is not None:
        if capture.poll() is None:
            # Signal sudo's process; sudo forwards INT to dumpcap.
            sudo('kill','-INT',str(capture.pid),ok=False)
            try: capture.wait(timeout=8)
            except subprocess.TimeoutExpired:
                sudo('kill','-TERM',str(capture.pid),ok=False)
                try: capture.wait(timeout=5)
                except subprocess.TimeoutExpired: raise RuntimeError('Capture process did not stop; keep offline.')
        capture=None

def start_monitor(name, *args):
    with (PRIVATE/name).open('wb') as stream, (PRIVATE/(name+'.stderr')).open('wb') as errors:
        process=subprocess.Popen(['timeout','-k','2s','25m',*args],stdout=stream,stderr=errors)
    monitors.append(process)

def check_monitors():
    if any(p.poll() is not None for p in monitors):
        raise RuntimeError('A required event monitor stopped.')

def close_monitors():
    for process in monitors:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

def record_fastboot(label, *args):
    started=time.monotonic()
    command=['sudo','-n','timeout','-k','1s','4s','fastboot',*args]
    try:
        result=subprocess.run(command,capture_output=True,timeout=8)
    except subprocess.TimeoutExpired as error:
        result=subprocess.CompletedProcess(command,124,error.stdout or b'',error.stderr or b'')
    for suffix,data in [('stdout',result.stdout),('stderr',result.stderr)]:
        (PRIVATE/f'{label}.{suffix}').write_bytes(data)
    duration=time.monotonic()-started
    event(f'{label}: exit {result.returncode}, duration {duration:.3f}s')
    if label.startswith('getvar-'):
        with (PRIVATE/'fastboot-escaped.txt').open('a') as preview:
            preview.write(f'{label}\n  stdout {result.stdout[:4096]!r}\n  stderr {result.stderr[:4096]!r}\n')
    return result

def record_baseline():
    for name,command in {
        'usb-inventory': ('lsusb','-t'),
        'usbguard-devices': ('sudo','-n','usbguard','list-devices'),
        'usbguard-rules': ('sudo','-n','usbguard','list-rules'),
        'kernel-baseline': ('sudo','-n','journalctl','-k','-n','100','-o','short-monotonic'),
        'usbguard-baseline': ('sudo','-n','journalctl','-u','usbguard','-n','50','-o','short-monotonic'),
    }.items():
        result=subprocess.run(command,capture_output=True,timeout=12)
        (PRIVATE/f'{name}.stdout').write_bytes(result.stdout)
        (PRIVATE/f'{name}.stderr').write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError(f'{name} baseline failed. Review the private logs.')

def revoke_authorization(ident, expected):
    candidate=devices().get(ident)
    if candidate is None:
        return 'Approved USB instance is no longer present.'
    if candidate[1:]!=expected[1:]:
        raise RuntimeError('Approved USBGuard ID no longer matches the reviewed instance.')
    if candidate[0]!='block':
        sudo('usbguard','block-device',str(ident))
    candidate=devices().get(ident)
    if candidate is None:
        return 'Approved USB instance disconnected during cleanup.'
    if candidate!=('block',expected[1],expected[2]) or filetext(target[1]/'authorized')!='0':
        raise RuntimeError('Temporary authorization could not be verified as revoked.')
    return 'Temporary authorization revoked in USBGuard and verified in the kernel.'

def reply_kind(result):
    output=result.stdout + b'\n' + result.stderr
    if result.returncode==0:
        return 'success'
    if result.returncode==1 and re.search(rb"(?m)^FAILED \(remote: ",output):
        return 'remote failure'
    return 'communication or host failure'

def screen_exit(started, label):
    duration=time.monotonic()-started
    event(f'{label}: operator marked FASTBOOT exit at {duration:.1f}s.')
    if yes('Did the screen show Xiaomi HyperOS?'):
        event(f'{label}: operator reported Xiaomi HyperOS.')
    return duration

def summarize_events(port):
    kernel=(PRIVATE/'kernel-journal.txt').read_text(errors='replace')
    transitions=('new ','reset ','USB disconnect')
    for line in kernel.splitlines():
        match=re.search(r'^\[\s*(\d+\.\d+)\].*?kernel: usb '+re.escape(port)+r': (.*)$',line)
        if match:
            kind=next((kind for kind in transitions if match[2].startswith(kind)),None)
            if kind:
                event(f'Kernel monotonic {match[1]}s, port {port}: {kind.strip()}.')
    # tcpdump writes packet summaries to stdout and status messages to stderr.
    packets=(PRIVATE/'host-packet-metadata.txt').read_text(errors='replace').splitlines()
    log(f'Host IP packet summaries observed on any interface: {len(packets)}. This includes local traffic.')

def report_capture(rawfile,b,d,started,cutoff):
    if not rawfile.exists(): log('No capture file created.'); return
    # Parse capture as non-root. Retain the full capture privately.
    filt=f'usb.bus_id == {b} && usb.device_address == {d} && frame.time_epoch >= {started:.6f} && frame.time_epoch <= {cutoff:.6f}'
    filtered=OUT/'phone-usb.pcapng'
    code,o=run('tshark','-n','-r',str(rawfile),'-Y',filt,'-w',str(filtered),limit=45,ok=False)
    if code: log('Packet filtering failed; no raw bus capture exported.'); filtered.unlink(missing_ok=True); return
    code,o=run('tshark','-n','-r',str(filtered),'-T','fields','-e','frame.number','-e','frame.time_relative','-e','usb.endpoint_address','-e','usb.urb_type','-e','usb.urb_status','-e','usb.capdata','-e','usb.data_fragment',limit=45,ok=False)
    if code: log('Packet summary decoding failed.')
    else:
        lines=o.splitlines(); log(f'Captured target packets: {len(lines)} (may be zero if blocked/idle).')
        (PRIVATE/'packet-hex.txt').write_text(
            'frame | time | endpoint | URB type | status | captured data | fragment data\n'+o+'\n')
        requests,replies=packet_markers(lines)
        log(f'Bulk payload markers: {requests} getvar requests followed by {replies} terminal response markers. Confirm correlation using URB timing.')
        if protocol_reply and not replies:
            log('Client reply and capture markers differ. Check truncation, dissection and URB timing locally.')
    log('Private local capture: phone-usb.pcapng. Do NOT transfer raw capture to Windows or upload it.')

def packet_markers(lines):
    requests=replies=0
    outstanding=False
    for line in lines:
        fields=line.split('\t')
        if len(fields)<7 or not re.fullmatch(r'0x[0-9a-fA-F]{2}',fields[2]):
            continue
        endpoint=int(fields[2],16)
        if not endpoint&15:
            continue
        payload=(fields[5] or fields[6]).replace(':','').lower()
        if not re.fullmatch(r'(?:[0-9a-f]{2})+',payload):
            continue
        if not endpoint&128 and payload.startswith(b'getvar:'.hex()):
            requests+=1
            outstanding=True
        elif endpoint&128 and outstanding and payload[:8] in (b'OKAY'.hex(),b'FAIL'.hex()):
            replies+=1
            outstanding=False
    return requests,replies

def stop_signal(signum, _frame):
    raise KeyboardInterrupt(f'Signal {signum}')

def main():
    global TTY, REPORT, TIMELINE, OUT, PRIVATE, capture, approved, target, net_base
    global protocol_reply, reviewed_usb
    preflight_only=sys.argv[1:]==['--preflight-only']
    TTY=open('/dev/tty','r',buffering=1)
    signal.signal(signal.SIGTERM,stop_signal)
    signal.signal(signal.SIGHUP,stop_signal)
    try:
        print('REDMI SAFE DIAGNOSTICS — no unlock, flash, erase, reboot or USB debugging.')
        require('Target Redmi unplugged, SIM/microSD removed, fresh live Ubuntu NEVER exposed to target and no account logins, keys or personal files in this session?')
        require('Accept the residual risk of physically accessible internal SSDs, and have a separate trusted device for instructions?')
        sudo('true')
        gate_disks()
        osrelease=filetext(pathlib.Path('/etc/os-release'))
        if not re.search(r'^ID=ubuntu$',osrelease,re.M): raise RuntimeError('Not Ubuntu.')
        desktop=pathlib.Path.home()/'Desktop'
        if desktop.is_symlink(): raise RuntimeError('Desktop is a symlink; refusing to write.')
        desktop.mkdir(exist_ok=True)
        if get('findmnt','-n','-o','FSTYPE','-T',str(desktop))!='overlay': raise RuntimeError('Desktop not on live overlay.')
        OUT=desktop/('Redmi-Diagnostics-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
        OUT.mkdir(mode=0o700); REPORT=(OUT/'REPORT.txt').open('w',encoding='utf-8')
        PRIVATE=OUT/'private-raw-logs'
        PRIVATE.mkdir()
        TIMELINE=(OUT/'TIMELINE.txt').open('w',encoding='utf-8')
        log('Redmi diagnostic report. UTC: '+datetime.datetime.now(datetime.timezone.utc).isoformat())
        log('Output is temporary live-session data. Photograph only sanitized text; raw data stays offline.')
        reviewed_usb=review_usb_inventory()
        # Install packages only while clean and unplugged. Never upgrade the whole system.
        packages=['usbguard','fastboot','usbutils','tshark','rfkill','tcpdump']
        missing=[p for p in packages if run('dpkg-query','-W','-f=${Status}',p,ok=False)[1]!='install ok installed']
        if missing:
            require('Internet available for official Ubuntu packages; Redmi is still disconnected?')
            require('APT sources reviewed and restricted to trusted Ubuntu repositories with signature verification enabled?')
            log('Installing missing official packages: '+', '.join(missing))
            subprocess.run(['sudo','-n','apt','update'],check=True)
            sudo('debconf-set-selections',stdin='wireshark-common wireshark-common/install-setuid boolean false\n')
            subprocess.run(['sudo','-n','env','DEBIAN_FRONTEND=noninteractive','apt','install','-y',*missing],check=True)
        for exe in ('fastboot','dumpcap','tshark','usbguard','udevadm','tcpdump','journalctl'):
            if not shutil.which(exe): raise RuntimeError('Missing required executable: '+exe)
        log(get('fastboot','--version')); log(get('tshark','--version').splitlines()[0])
        sudo('modprobe','usbmon')
        log('USB monitor available: '+str(bool(list(pathlib.Path('/dev').glob('usbmon*')))))
        for k,v in [('automount','false'),('automount-open','false'),('autorun-never','true')]: run('gsettings','set','org.gnome.desktop.media-handling',k,v)
        require('Ethernet physically unplugged, only trusted USB peripherals connected, laptop and phone charged, and data cable ready?')
        sudo('nmcli','radio','all','off'); sudo('nmcli','networking','off'); sudo('rfkill','block','all')
        if usb_snapshot()!=reviewed_usb:
            raise RuntimeError('USB inventory changed during workstation setup.')
        setup_guard()
        gate_full(); base=inventory_before()
        log('Preflight PASS: offline, default-deny, unmounted NVMe, no swap, live overlay. SSDs remain writable.')
        for k,v in base.items(): log(summary(k,v))
        net_base=network_names()
        memory=re.search(r'(?m)^MemAvailable:\s+(\d+) kB$',filetext(pathlib.Path('/proc/meminfo')))
        if memory is None:
            raise RuntimeError('Available RAM could not be verified.')
        log(f'Available RAM: {int(memory[1])//1024} MiB. Live overlay free: {shutil.disk_usage("/cow/upper").free//1024**2} MiB.')
        record_baseline()
        baseline=record_fastboot('fastboot-unplugged','devices','-l')
        baseline_clean=baseline.returncode==0 and not (baseline.stdout.strip() or baseline.stderr.strip())
        event('Fastboot baseline empty and successful.' if baseline_clean else
              'Fastboot baseline anomalous. Passive USB observation only.')
        if not re.search(r'(?m)^\d+\. usbmon0(?:\s|$)',sget('dumpcap','-D')):
            raise RuntimeError('All-bus USB monitor unavailable.')
        # Check field compatibility before the phone is connected.
        fields=get('tshark','-G','fields',limit=20)
        available={row.split('\t',3)[2] for row in fields.splitlines() if row.startswith('F\t')}
        if not {'usb.bus_id','usb.device_address','usb.endpoint_address','usb.urb_type',
                'usb.urb_status','usb.capdata','usb.data_fragment','frame.time_epoch'} <= available:
            raise RuntimeError('TShark is missing required USB fields.')
        # Exercise the actual privileged capture path with the target absent.
        smoke=PRIVATE/'usbmon-smoke.pcapng'
        with smoke.open('wb') as stream, (PRIVATE/'usbmon-smoke.stderr').open('wb') as errors:
            probe=subprocess.run(
                ['sudo','-n','timeout','-k','1s','6s','dumpcap','-q',
                 '-i','usbmon0','-s','512','-a','duration:1','-w','-'],
                stdout=stream,stderr=errors,timeout=9)
        if probe.returncode or smoke.stat().st_size<28:
            raise RuntimeError('Unplugged usbmon capture check failed. See private usbmon-smoke.stderr.')
        run('tshark','-n','-r',str(smoke),'-c','1')
        event('Unplugged USB capture opened and TShark read the file successfully.')
        if preflight_only:
            gate_full()
            if devices()!=base or network_names()!=net_base:
                raise RuntimeError('Baseline changed during preflight.')
            if not baseline_clean:
                raise RuntimeError('Unplugged Fastboot baseline is anomalous.')
            event('PREFLIGHT PASSED. Phone remains unplugged. This mode ends before connection.')
            return
        secs=ask('Observation seconds per trial [120; 30-900]: ') or '120'
        if not secs.isdigit() or not 30<=int(secs)<=900: raise RuntimeError('Invalid observation duration.')
        secs=int(secs)
        unplugged_exits=[]
        for trial in range(1,3):
            if not yes(f'Run unplugged Fastboot timing trial {trial} of 2?'):
                break
            ask('Enter Fastboot on unplugged Redmi. Press Enter here when FASTBOOT appears: '); t=time.monotonic()
            log('Unplugged timer started; press Enter when screen leaves Fastboot. No USB connection.')
            sel=selectors.DefaultSelector(); sel.register(TTY,selectors.EVENT_READ)
            if sel.select(timeout=secs):
                TTY.readline()
                unplugged_exits.append(screen_exit(t,f'Unplugged trial {trial}'))
            else: event(f'Unplugged trial {trial}: screen exit not marked within {secs}s.')
            sel.close()
        if len(unplugged_exits)==2:
            log(f'Unplugged screen exit time spread: {abs(unplugged_exits[0]-unplugged_exits[1]):.1f}s.')
        gate_full()
        if devices()!=base or network_names()!=net_base:
            raise RuntimeError('Baseline changed before connection.')
        start_monitor('usb-kernel.txt','stdbuf','-oL','udevadm','monitor','--kernel','--subsystem-match=usb')
        start_monitor('kernel-journal.txt','sudo','-n','journalctl','-k','-f','-n','0','-o','short-monotonic')
        start_monitor('usbguard-events.txt','sudo','-n','stdbuf','-oL','usbguard','watch')
        start_monitor('usbguard-journal.txt','sudo','-n','journalctl','-u','usbguard','-f','-n','0','-o','short-monotonic')
        start_monitor('host-network-events.txt','ip','-ts','monitor','link','address','route')
        start_monitor('host-packet-metadata.txt','sudo','-n','tcpdump','-l','-n','-q','-i','any','-c','1000','ip or ip6')
        ask('Enter Fastboot on UNPLUGGED phone. Press Enter when screen shows FASTBOOT: ')
        t=time.monotonic()
        connected_epoch=time.time()
        rawfile=PRIVATE/'bus-private.pcapng'
        with (PRIVATE/'capture-log.txt').open('wb') as stream, rawfile.open('wb') as capture_file:
            capture=subprocess.Popen(['sudo','-n','dumpcap','-q','-i','usbmon0','-s','512',
                                      '-a',f'duration:{secs+120}','-a','filesize:16384','-w','-'],
                                     stdout=capture_file,stderr=stream)
        time.sleep(.5)
        check_monitors()
        if capture.poll() is not None:
            raise RuntimeError('USB capture did not produce a PCAPNG header.')
        gate_full()
        if devices()!=base or network_names()!=net_base:
            raise RuntimeError('Baseline changed before connection.')
        event('Connected trial: Connect Redmi to an unused port NOW. Do not move other USB devices.')
        while time.monotonic()-t<30:
            check_monitors()
            if capture.poll() is not None: raise RuntimeError('USB capture ended before target validation.')
            gate_net(); gate_guard()
            if network_names()!=net_base: raise RuntimeError('Host network interface inventory changed.')
            now=devices()
            if any(now.get(k)!=v for k,v in base.items()): raise RuntimeError('Baseline USB device changed.')
            extra={k:v for k,v in now.items() if k not in base}
            if extra:
                if len(extra)!=1: raise RuntimeError('Multiple new USB devices.')
                ident,v=next(iter(extra.items()))
                if v[0]!='block' or v[2].get('with-interface')!=EXPECT:
                    codes=v[2].get('with-interface',())
                    hints=[hint for cls,hint in [('03','HID'),('08','mass storage'),('02','communications'),('0a','CDC data'),('e0','wireless/networking')] if any(code.startswith(cls+':') for code in codes)]
                    event(f'Unexpected device {v[1]}, state {v[0]}, interfaces {",".join(codes)}; possible functions: {", ".join(hints) or "unknown"}.')
                    raise RuntimeError('Expected blocked Fastboot-only device was not found.')
                target=phone_sys(v)
                port,p,b,d,raw=target
                (OUT/'usb-descriptors.hex.txt').write_text(
                    '\n'.join(f'{i:04x}: '+raw[i:i+16].hex(' ') for i in range(0,len(raw),16))+'\n')
                parse_desc(raw)
                if filetext(p/'authorized')!='0': raise RuntimeError('Phone is not kernel-blocked.')
                event(elapsed(t)+' '+summary(ident,v))
                log(f'Physical port {port}; USB bus {b}, device address {d}; single Fastboot interface with bulk IN/OUT.')
                log('Raw descriptor hex saved (cached kernel data; no firmware read).'); break
            time.sleep(.3)
        else: raise RuntimeError('No expected blocked device within 30 seconds.')
        # Explicit local authorization gate, never permanent. No authorization for passive test.
        active=False
        if baseline_clean:
            print('Authorize only the observed blocked USBGuard ID for read-only getvar queries? [y/N, 20 seconds] ',end='',flush=True)
            with selectors.DefaultSelector() as approval:
                approval.register(TTY,selectors.EVENT_READ)
                active=bool(approval.select(20)) and TTY.readline().strip().lower()=='y'
        event('Active diagnostics approved.' if active else 'Passive blocked observation.')
        if check_target(ident,base,'block') is None:
            raise RuntimeError('Target disappeared before authorization.')
        state='block'
        approved_device=v
        if active:
            check_monitors()
            if capture.poll() is not None or check_target(ident,base,'block')!=approved_device:
                raise RuntimeError('Capture or verified device changed before authorization.')
            approved=ident
            sudo('usbguard','allow-device',str(ident))
            state='allow'
            expected_allowed=('allow',approved_device[1],approved_device[2])
            if check_target(ident,base,state)!=expected_allowed:
                raise RuntimeError('Temporary authorization could not be verified.')
            event(elapsed(t)+' temporary USBGuard and kernel authorization verified.')
            listing=record_fastboot('fastboot-authorized','devices','-l')
            pattern=rb'[^\s]+[ \t]+fastboot[ \t]+usb:'+re.escape(port.encode())
            if listing.returncode==0 and not listing.stderr.strip() and re.fullmatch(pattern,listing.stdout.strip()):
                for var in ('is-userspace','product','variant','hw-revision','version-bootloader','secure','unlocked','current-slot','slot-count'):
                    if time.monotonic()>=t+secs:
                        event('Observation limit reached before the next query.')
                        break
                    check_monitors()
                    if capture.poll() is not None or check_target(ident,base,state)!=expected_allowed:
                        raise RuntimeError('Target or capture changed during protocol checks.')
                    result=record_fastboot('getvar-'+var,'-s','usb:'+port,'getvar',var)
                    kind=reply_kind(result)
                    event(f'getvar {var}: {kind}.')
                    if kind=='communication or host failure':
                        break
                    protocol_reply=True
                    if var=='is-userspace' and re.search(rb'(?m)^is-userspace:[ \t]+yes[ \t]*$',result.stderr+result.stdout):
                        event('Target reports userspace fastbootd. Ending active queries.')
                        break
                    # Share only narrow enumerated results. All free-form claims stay private.
                    values={'is-userspace':rb'yes|no','secure':rb'yes|no','unlocked':rb'yes|no',
                            'current-slot':rb'a|b','slot-count':rb'[0-9]{1,2}'}
                    if kind=='success' and var in values:
                        match=re.search(rb'(?m)^'+var.encode()+rb':[ \t]+('+values[var]+rb')[ \t]*$',result.stderr+result.stdout)
                        if match: log(f'Device reports {var} = '+match[1].decode('ascii'))
            else:
                event('Fastboot listing did not identify exactly one device at the approved USB port. No queries sent.')
            event(elapsed(t)+' '+revoke_authorization(ident,approved_device))
            approved=None
            state='block'
        log('Watching for disconnect/mode change. Press Enter when FASTBOOT screen disappears; no further commands sent to phone.')
        sel=selectors.DefaultSelector(); sel.register(TTY,selectors.EVENT_READ)
        end=t+secs
        while time.monotonic()<end:
            check_monitors()
            if sel.select(timeout=.25):
                TTY.readline()
                duration=screen_exit(t,'Connected trial')
                if unplugged_exits:
                    differences=', '.join(f'{duration-other:+.1f}s' for other in unplugged_exits)
                    log('Connected minus observed unplugged exit times: '+differences+'.')
                break
            if check_target(ident,base,state) is None:
                event(elapsed(t)+' original USB address disappeared.')
                break
            if capture.poll() is not None: raise RuntimeError('USB capture ended before the observation completed.')
        else: log('Observation window ended without marked screen exit.')
        capture_cutoff=time.time()
        sel.close()
        require('Unplug Redmi NOW. Is it physically disconnected?')
        if devices()!=base: raise RuntimeError('USB inventory has not returned to baseline.')
        stop_capture()
        close_monitors()
        summarize_events(port)
        report_capture(rawfile,b,d,connected_epoch,capture_cutoff)
        gate_full()
    except (RuntimeError,OSError,ValueError,KeyboardInterrupt,subprocess.SubprocessError) as e:
        reason=str(e) if isinstance(e,RuntimeError) else type(e).__name__
        event('STOP: '+reason)
        log('Unplug Redmi now if connected. Keep offline if it was exposed.')
        sys.exitcode=1
    finally:
        if approved is not None:
            try:
                event(revoke_authorization(approved,approved_device))
            except Exception:
                log('Could not confirm deauthorization. Physically unplug immediately.')
                sys.exitcode=1
        for cleanup in (stop_capture,close_monitors):
            try:
                cleanup()
            except Exception:
                log('Monitor cleanup failed. Stay offline and shut down after disconnecting.')
                sys.exitcode=1
        if OUT:
            if preflight_only:
                result='Phone protocol was outside the scope of this unplugged preflight.'
            else:
                result=('Fastboot client reported a protocol reply during a targeted request.' if protocol_reply else
                        'A Fastboot protocol reply was not established.')
            log(result)
            log('Exact board, SoC, memory and storage remain unverified. No image selection or flash.')
            log('Timing differences may reflect enumeration, authorization or operator reaction. Repeat comparable trials before inferring a timeout mechanism.')
            log('Next: review USBGuard, kernel and filtered URB timing locally. Manually transcribe relevant board claims after redacting identifiers.')
            log('Capture and descriptor files are private, along with private-raw-logs/. Stay offline and shut down after disconnecting.')
            (OUT/'FINDINGS.md').write_text(
                '# Findings\n\n'+result+'\n\n'
                'USB IDs and enumerated variables are device claims. Exact hardware and timeout cause remain unknown.\n\n'
                'Review REPORT.txt and TIMELINE.txt before manually sharing any text. USB captures and raw logs stay local.\n')
            log('Report folder: '+str(OUT))
        if TIMELINE: TIMELINE.close()
        if REPORT: REPORT.close()
        if TTY: TTY.close()
    sys.exit(getattr(sys,'exitcode',0))

if __name__ == '__main__':
    main()
PY
