#!/usr/bin/python3 -I
import sys,json,os,socket,ssl,struct
from pathlib import Path
root=Path(__file__).parent
assert sys.argv[1]=='--socket='+str(root/'synthetic.sock')
assert 'GH_BROKER_APP' not in os.environ and 'GH_BROKER_CONFIG' not in os.environ
mode=(root/'mode').read_text()
if sys.argv[2:]==['status','--json']:
    tags={'untagged':[], 'extra':['tag:eks-worker','tag:other'],'wrong':['tag:other']}.get(mode,['tag:eks-worker'])
    print(json.dumps({'BackendState':'Running','Self':{'Online':True,'Tags':tags,'ExitNodeOption':mode=='exit'}}))
    sys.exit(0)
assert sys.argv[2]=='nc' and sys.argv[4:]==['18743']
host={'100.64.1.10':'mini','100.64.1.11':'air'}[sys.argv[3]]
def audit(s):
    with (root/'log').open('a') as f:f.write(host+' '+s+'\n')
audit('nc')
if mode=='air' and host=='mini':sys.exit(25)
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.minimum_version=ssl.TLSVersion.TLSv1_3
cert='air' if mode=='mismatch' and host=='mini' else host
c.load_cert_chain(root/(cert+'.crt'),root/(cert+'.key'))
with c.wrap_socket(socket.socket(fileno=0),server_side=True) as s:
    with s.makefile('rb') as f:
        n,o,e=struct.unpack('>III',f.read(12))
        assert 0<n<4096 and o==e==0
        r=json.loads(f.read(n))
    alias=r['app']
    assert alias in ('michiru','mare') and r['mapping']=='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    role='primary' if host==('air' if mode=='air' else 'mini') else 'standby'
    out=b''
    if r['operation']=={'tool':'group-probe'}: audit('probe '+alias)
    else:
        assert role=='primary' and r['operation']=={'tool':'gh','args':['api','repos/demo/project','--jq','.full_name'],'origin':''}
        audit('GET '+alias)
        if mode=='unknown':sys.exit(0)
        out=b'demo/project\n'
    h=json.dumps(dict(status=0,mime='',error='',role=role)).encode()
    s.sendall(struct.pack('>III',len(h),len(out),0)+h+out)
