"""python sample.py RESULTS_DIR: up to 5 stones per project by the seed, with every line of the repository that has the name."""
import json,glob,random,subprocess,sys,re,os
from concurrent.futures import ThreadPoolExecutor
D=sys.argv[1]; H=''
jobs=[]
for f in sorted(glob.glob(H+D+'/*.json')):
    r=json.load(open(f)); g=r.get("graves")
    if g:
        random.Random("graveyard-2026|%s"%r["repo"]).shuffle(g); jobs.append((r,g[:5]))
def get(j):
    r,_=j; d=r["repo"].replace("/","_")
    if not os.path.exists(d):
        subprocess.run(["git","init","-q",d]); subprocess.run(["git","-C",d,"fetch","-q","--depth","1","https://github.com/"+r["repo"],r["head"]]); subprocess.run(["git","-C",d,"-c","core.hooksPath=/dev/null","checkout","-q","FETCH_HEAD"])
with ThreadPoolExecutor(5) as p: list(p.map(get,jobs))
for r,g in jobs:
    d=r["repo"].replace("/","_"); print("=====",r["repo"])
    for x in g:
        hits=subprocess.run(["git","-C",d,"grep","-n","-I","-w",x["name"]],capture_output=True,text=True).stdout.splitlines()
        core=x["name"].strip("_"); near=subprocess.run(["git","-C",d,"grep","-l","-I","-i",core],capture_output=True,text=True).stdout.split()
        print("--",x["kind"],x["name"],x["path"],x["line"],"| whole word lines",len(hits),"| files with it inside a longer word",len(near))
        for h in hits[:5]: print("     ",h[:170])
