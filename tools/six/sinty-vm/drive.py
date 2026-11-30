# SPDX-License-Identifier: MPL-2.0
import json,os,socket,sys,time,zlib,struct
ID=sys.argv[1]; steps=sys.argv[2:]
sp=os.environ.get('Q') or f'/work/six/tmp/q-{ID}-positive.sock'; log=os.environ.get('SL') or f'/work/six/harness-sinty/run-{ID}/positive.session.log'
def wait(cond,t):
    e=time.time()+t
    while time.time()<e:
        if cond(): return True
        time.sleep(1)
    return False
wait(lambda:os.path.exists(log) and b'SIX_GREETER_UP' in open(log,'rb').read(),1400)
s=socket.socket(socket.AF_UNIX); s.connect(sp); f=s.makefile('rw')
f.readline()
def cmd(c,**a):
    f.write(json.dumps({'execute':c,'arguments':a})+'\n'); f.flush()
    while True:
        r=json.loads(f.readline())
        if 'event' not in r: return r
cmd('qmp_capabilities')
def shot(n):
    p=f'/work/six/tmp/{ID}-{n}.ppm'; print(cmd('screendump',filename=p)); time.sleep(1)
    d=open(p,'rb').read(); parts=d.split(b'\n',3); w,h=map(int,parts[1].split()); px=parts[3]
    raw=b''.join(b'\0'+px[y*w*3:(y+1)*w*3] for y in range(h))
    def ch(t,b): return struct.pack('>I',len(b))+t+b+struct.pack('>I',zlib.crc32(t+b))
    out=f'/work/six/logs/six-{ID}-{n}.png'
    open(out,'wb').write(b'\x89PNG\r\n\x1a\n'+ch(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+ch(b'IDAT',zlib.compress(raw,1))+ch(b'IEND',b''))
    os.remove(p); print('saved',out)
for st in steps:
    k,_,v=st.partition(':')
    if k=='sleep': time.sleep(int(v))
    elif k=='shot': shot(v)
    elif k=='keys':
        for x in v.split(','):
            cmd('send-key',keys=[{'type':'qcode','data':y} for y in x.split('+')]); time.sleep(0.3)
    elif k=='abs':
        x,y=map(int,v.split(','))
        cmd('input-send-event',events=[{'type':'abs','data':{'axis':'x','value':x*32767//1280}},{'type':'abs','data':{'axis':'y','value':y*32767//800}}])
    elif k=='click':
        for d in (True,False):
            cmd('input-send-event',events=[{'type':'btn','data':{'down':d,'button':'left'}}]); time.sleep(0.15)
    sys.stdout.flush()
