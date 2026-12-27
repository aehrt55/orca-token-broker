"""Only offline synthetic TLS. Never use the real LocalAPI or dial a network."""
import sys,os,struct,json,hashlib,subprocess as sp,stat,tempfile,resource
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path as P
binary, parent = map(P, sys.argv[1:])
assert binary.is_absolute() and parent.is_absolute() and sys.flags.isolated and __debug__
here=P(__file__).resolve().parent
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.umask(0o077)
with tempfile.TemporaryDirectory(dir=parent,prefix='dial106-') as tmp:
    root=P(tmp)
    print('scratch',tmp,flush=True)
    fd=os.open(tmp,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        assert st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode) in (0o700,0o2700)
        os.fchmod(fd,0o700)
        assert os.path.samestat(st,root.lstat())
    finally:os.close(fd)
    os.chdir(root)
    env={'HOME':tmp,'TMPDIR':tmp,'PATH':'/usr/bin:/bin','GIT_CONFIG_NOSYSTEM':'1'}
    for name,src in {'gh-broker':binary,'worker':here.parent/'deploy/worker','fake_nc.py':here/'userspace_cli.py'}.items():
        P(name).write_bytes(src.read_bytes())
        P(name).chmod(0o500)
    P('bin').mkdir()
    for tool in ('gh','git'):P('bin',tool).symlink_to('../gh-broker')
    ca=root/'ca'
    hosts={'mini':'100.64.1.10','air':'100.64.1.11'}
    # Temporary self-signed lab fixtures, no external issuer or authentication.
    for name,ip in hosts.items():
        sp.run(['/usr/bin/openssl','req','-new','-x509','-nodes','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-days','1','-subj','/CN=synthetic-invalid','-addext','basicConstraints=critical,CA:FALSE','-addext','subjectAltName=IP:'+ip,'-keyout',name+'.key','-out',name+'.crt'],env=env,capture_output=True,check=True,timeout=5)
        with ca.open('ab') as f:f.write(P(name+'.crt').read_bytes())
    cfg=dict(gh='/usr/bin/gh',git='/usr/bin/git',scratch=tmp,ca=str(ca),brokers=[x+':18743' for x in hosts.values()],mapping='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',userspace=dict(cli=str(root/'fake_nc.py'),socket=str(root/'synthetic.sock'),tag='tag:eks-worker'))
    P('client').write_text(json.dumps(cfg))
    def run(alias):
        return sp.run([root/'worker',root/'client',alias,'gh','api','repos/demo/project','--jq','.full_name'],env=env,capture_output=True,stdin=sp.DEVNULL,timeout=15)
    for mode in ['untagged','extra','wrong','exit','mismatch','mini','air','unknown']:
        P('mode').write_text(mode);P('log').write_text('')
        aliases=['michiru','mare'] if mode in hosts else ['michiru']
        with ThreadPoolExecutor(2) as pool: rs=list(pool.map(run,aliases))
        log=P('log').read_text().splitlines()
        if mode in hosts:
            assert all(r.returncode==0 and r.stdout==b'demo/project\n' and not r.stderr for r in rs),(mode,log)
            assert sorted(l for l in log if ' GET ' in l)==sorted(mode+' GET '+a for a in aliases)
        else:
            assert all(r.returncode==77 and not r.stdout for r in rs)
            if mode=='unknown':
                assert b'unknown' in rs[0].stderr and log==['mini nc','mini probe michiru','mini nc','mini GET michiru']
            elif mode=='mismatch':assert log==['mini nc','air nc','air probe michiru'],log
            else:assert not log
        print('PASS',mode,'mock GET',sum(' GET ' in l for l in log),flush=True)
    os.chdir('/')
assert not root.exists()
print('PASS removed private scratch')
