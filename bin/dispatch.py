#!/usr/bin/python3 -I
"""Prefer a live local worker over Home membership. Do not trust caller-supplied roles."""
import json, os, pwd, re, subprocess, sys
from pathlib import Path

BASE=Path(__file__).resolve().parent
ORCA='/Applications/Orca.app/Contents/Resources/bin/orca'
user=pwd.getpwuid(os.getuid())
HOST={'HOME':user.pw_dir,'USER':user.pw_name,'PATH':'/usr/bin:/bin:/opt/homebrew/bin'}
def need(value,reason):
    if not value: raise ValueError(reason)
def call(*args,session=None):
    env=HOST.copy()
    if session: env['ORCA_AGENT_SESSION_ID']=session
    result=subprocess.run([ORCA,*args,'--environment','local','--json'],cwd='/',env=env,
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=18,check=True)
    r=json.loads(result.stdout)
    need(r.get('ok'),'Orca unavailable')
    return r['result']
def resolve(sid,bot,read=call):
    need(re.fullmatch('[0-9a-f-]{36}',sid),'missing session')
    incarnation='structured:'+sid
    cursor=None
    candidates=set()
    seen=set()
    scope=None
    for _ in range(100):
        page=read('orchestration','worker-list','--full','--limit','100',*(['--cursor',cursor] if cursor else []),session=sid)
        if scope is None: scope=page['scope']
        need(scope==page['scope'],'scope changed')
        for row in page['workers']:
            resource=row.get('resource') or {}
            if resource.get('endpointIncarnation')==incarnation:
                seen.add(row['dispatchId'])
                if row.get('dispatchStatus')=='dispatched' and resource.get('ownerDispatchId')==row['dispatchId']:
                    candidates.add(row['dispatchId'])
        if not page['page']['hasMore']:break
        cursor=page['page']['nextCursor']
        need(cursor,'incomplete list')
    else:raise ValueError('incomplete list')
    if not seen:
        need(scope.get('source')=='bound' and scope.get('run'),'not a bound coordinator')
        return 'coordinator'
    need(len(candidates)==1,'no unique live dispatch')
    ctx=next(iter(candidates))
    need(re.fullmatch('ctx_[0-9a-z]+',ctx),'invalid dispatch')
    work=read('bot','work','list','--bot',bot)
    need(work['botName']==bot and any(r.get('dispatchId')==ctx and r.get('server') is None and r.get('state')=='working' for r in work['items']),'not a live bot task')
    details=read('orchestration','worker-show','--dispatch',ctx,'--full')
    d,w,res=details['dispatch'],details['worker'],details['terminalResource']
    need(d['id']==w['dispatchId']==res['ownerDispatchId']==ctx and d['processIncarnation']==res['endpointIncarnation']==incarnation and
         d['status']=='dispatched' and w['state']=='ready' and d.get('completedAt') is None and d.get('capabilityRevokedAt') is None and
         d['hostScope']['kind']=='local' and d['hostScope']['hostId']=='local' and not details.get('coordinatedFrom'),'dispatch no longer authorized')
    return ctx
def main():
    args=sys.argv[1:]
    need(args and args[0] in ('whoami','git','gh'),'unsupported command')
    sid=os.environ.get('ORCA_AGENT_SESSION_ID','')
    # The signed binary independently verifies provider ancestry and the claimed session
    # during whoami and again on every real GitHub operation.
    who=subprocess.run([str(BASE/'orca-gh'),'whoami'],capture_output=True,text=True,timeout=30,check=True).stdout.split()
    need(len(who)==3,'unexpected app')
    role=resolve(sid,who[0])
    need(who[1] in ('coordinator',role),'conflicting dispatch')
    if args==['whoami']:
        print(who[0],role,who[2])
        return
    os.execv(str(BASE/'orca-gh'),['orca-gh',*args])
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('Orca GitHub: '+(str(e) if type(e) is ValueError else 'Orca identity unavailable')+'; no fallback',file=sys.stderr)
        sys.exit(77)
