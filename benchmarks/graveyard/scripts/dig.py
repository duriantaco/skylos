"""python dig.py OUT_DIR START COUNT JOBS: the projects START.. in the seeded order"""
import sys,json,subprocess,time,shutil,hashlib,os,concurrent.futures as cf
from pathlib import Path
H=Path(__file__).resolve().parent; G=Path(os.environ.get("GRAVEYARD_SCRIPT",H.parents[2]/"docs/graveyard/graveyard.py"))
order=sorted((r for r in json.load(open(H/"frame.json")) if r["diskUsage"]<=102400),key=lambda r:hashlib.sha256(("graveyard-2026|"+r["nameWithOwner"]).encode()).hexdigest())
def run(i):
    r=order[i]; repo=r["nameWithOwner"]; t=out/f"{i:04d}.json"
    if t.exists(): return i,"cached"
    if shutil.disk_usage(Path.home()).free<3e9: return i,"no disk"
    name=f"dig-{os.getpid()}-{i}"; ctl=H/"ctl"/name; ctl.mkdir(parents=True); s=time.time()
    cmd=["docker","run","--rm","--init","--name",name,"--label","agent-prs","--cap-drop=ALL","--security-opt=no-new-privileges","--memory=2g","--memory-swap=2g","--cpus=2","--pids-limit=256","-v",f"{H/'inside.sh'}:/run.sh:ro","-v",f"{G}:/g.py:ro","-v",f"{ctl}:/ctl:ro","skylos-study:5.13.0","sh","/run.sh",f"https://github.com/{repo}"]
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True); row=dict(i=i,repo=repo,stars=r["stargazerCount"],mb=r["diskUsage"]//1024,created=r["createdAt"][:10])
    while p.poll() is None and time.time()-s<120:
        if subprocess.run(["docker","exec",name,"test","-e","/tmp/fetched"],capture_output=True).returncode==0:
            subprocess.run(["docker","network","disconnect","bridge",name],capture_output=True)
            if subprocess.run(["docker","inspect","-f","{{len .NetworkSettings.Networks}}",name],capture_output=True,text=True).stdout.strip()=="0": (ctl/"cut").touch(); row["network_cut"]=True
            break
        time.sleep(0.5)
    try:
        o,e=p.communicate(timeout=300); row["exit"]=p.returncode; row["err"]=e[-500:]; row.update(json.loads(o))
    except subprocess.TimeoutExpired: subprocess.run(["docker","kill",name],capture_output=True); p.communicate(); row["exit"]="timeout"
    except ValueError: row["exit"]=f"no answer ({p.returncode})"
    row["seconds"]=round(time.time()-s,1); shutil.rmtree(ctl); t.write_text(json.dumps(row)); g=row.get("graves","?")
    return i,row["exit"],"skipped" if g is None else len(g) if isinstance(g,list) else g,row["seconds"]
if __name__=="__main__":
    out=H/sys.argv[1]; out.mkdir(exist_ok=True); a,n,j=map(int,sys.argv[2:5])
    with cf.ThreadPoolExecutor(j) as p:
        for x in p.map(run,range(a,a+n)): print(*x,flush=True)
