"""Every name removed by the merged clean-ups, with its life from Git history."""
import sys,json,re,os,subprocess,concurrent.futures as cf; sys.dont_write_bytecode=True
sys.path.insert(0,str(__import__("pathlib").Path(__file__).resolve().parents[3]/"docs/graveyard")); import graveyard as g
W=os.environ.get("GRAVEYARD_CHECKOUTS","checkouts")+"/"
prs=[(*l.split(),"") for l in open("prs.txt")]+[(*l.split(),"n") for l in open("prs2-use.txt")]
def names(r,n,k):
    diff=open(f"pr/{k}.diff").read(); out=[]; path=""; added=set(re.findall(r"^\+\s*(?:async def|def|class)\s+(\w+)|^\+([A-Za-z_]\w*)\s*(?::[^=]+)?=[^=]",diff,re.M)); added={a or b for a,b in added}
    for l in diff.splitlines():
        if l.startswith("--- "): path=l[6:]
        m=re.match(r"^-\s*(?:async\s+def|def|class)\s+(\w+)|^-([A-Za-z_]\w*)\s*(?::[^=]+)?=[^=]",l)
        if m and path.endswith(".py") and not g.TEST.search(path):
            x=m.group(1) or m.group(2)
            if not x.startswith("__") and x not in added and x not in [o["name"] for o in out]: out.append(dict(name=x,path=path))
    return out
def one(t):
    r,n,tag=t; k=r.replace("/","__")+("__"+n if tag else ""); pr=json.load(open(f"pr/{k}.json")); d=W+"w_"+r.replace("/","_")+("_"+n if tag else ""); G="git/"+r.replace("/","_")+".git"
    if not os.path.isdir(G): return r,n,None
    if not os.path.isdir(d): subprocess.run(["git","clone","-q","--shared","-n",G,d],check=True); subprocess.run(["git","-C",d,"checkout","-q",pr["merge_commit_sha"]+"^1"],check=True)
    gs=names(r,n,k)
    if not gs: return r,n,[]
    now,*_=g.count_now(d,gs); story,count=g.lives(d,gs)
    return r,n,[dict(repo=r,pr=int(n),dir=d,merged=pr["merged_at"][:10],now=now[x["name"]],same=now[x["name"]]==count[x["name"]],**x,**story[x["name"]]) for x in gs]
out=[]
with cf.ThreadPoolExecutor(3) as p:
    for r,n,rows in p.map(one,prs):
        ok=[x for x in rows or [] if x["now"]["uses"]==0 and x["now"]["defs"]==1 and x["same"]]
        print(r,n,"removed names",None if rows is None else len(rows),"clean graves",len(ok),"| left out:",[(x["name"],x["now"],x["same"]) for x in rows or [] if x not in ok][:4]); out+=rows or []
json.dump(out,open("all.json","w"),indent=1)
