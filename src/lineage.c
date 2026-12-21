#include <libproc.h>
#include <sys/sysctl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
// Only return the nonsecret Orca session ID from the initial environment of
// the caller's own Orca provider. Do not trust fields set by descendant shells.
static int parent(pid_t p) {
    struct proc_bsdinfo b={0};
    if (proc_pidinfo(p,PROC_PIDTBSDINFO,0,&b,sizeof b)!=sizeof b || b.pbi_uid!=getuid()) return 0;
    return b.pbi_ppid;
}
int orca_origin(char *id) {
    pid_t p=getpid(),child=0; char path[PROC_PIDPATHINFO_MAXSIZE];
    for (int i=0;i<64 && p>1;i++){
        if(proc_pidpath(p,path,sizeof path)<=0) return 1;
        if(!strcmp(path,"/Applications/Orca.app/Contents/MacOS/orca-provider-exec"))break;
        child=p; p=parent(p);
    }
    if(!child||p<=1||strcmp(path,"/Applications/Orca.app/Contents/MacOS/orca-provider-exec"))return 2;
    int argmax=0,info[]={CTL_KERN,KERN_ARGMAX},args[]={CTL_KERN,KERN_PROCARGS2,child};
    size_t size=sizeof argmax;
    if(sysctl(info,2,&argmax,&size,NULL,0)||argmax<=0||argmax>16777216)return 3;
    size=argmax;
    char *buf=calloc(1,size); if(!buf)return 4;
    int rc=5;
    if(!sysctl(args,3,buf,&size,NULL,0)&&size>sizeof(int)&&parent(child)==p){
        char *cur=buf+sizeof(int),*end=buf+size; int argc;
        memcpy(&argc,buf,sizeof argc);
        while(cur<end && *cur)cur++;
        while(cur<end && !*cur)cur++;
        const char prefix[]="ORCA_AGENT_SESSION_ID=";
        while(cur<end){
            size_t len=strnlen(cur,end-cur); if(len>=end-cur)break;
            if(argc<=0 && len>=sizeof(prefix)-1 && !memcmp(cur,prefix,sizeof(prefix)-1)){
                if(rc==0||len!=sizeof(prefix)-1+36){rc=6;break;}
                memcpy(id,cur+sizeof(prefix)-1,36);id[36]=0;rc=0;
            }
            cur+=len+1;argc--;
        }
    }
    memset_s(buf,argmax,0,argmax);free(buf);return rc;
}
#ifdef TEST
int main(){char id[37]={0};int r=orca_origin(id);printf("origin code %d, matches session %d\n",r,r==0&&!strcmp(id,getenv("ORCA_AGENT_SESSION_ID")));return r;}
#endif
