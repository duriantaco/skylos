import json,subprocess,time,concurrent.futures as cf
Q='query($q:String!,$a:String){search(type:REPOSITORY,query:$q,first:100,after:$a){repositoryCount pageInfo{hasNextPage endCursor} nodes{... on Repository{nameWithOwner stargazerCount diskUsage createdAt pushedAt}}}}'
def go(q):
    out,a,total=[],None,0
    while True:
        c=["gh","api","graphql","-f","query="+Q,"-f","q="+q]+(["-f","a="+a] if a else [])
        for t in range(6):
            p=subprocess.run(c,capture_output=True,text=True)
            try: s=json.loads(p.stdout)["data"]["search"]; break
            except Exception: time.sleep(3*2**t)
        else: raise RuntimeError(q)
        out+=s["nodes"]; total=s["repositoryCount"]
        if not s["pageInfo"]["hasNextPage"]: return q,total,out
        a=s["pageInfo"]["endCursor"]
B=[1000,1040,1080,1130,1180,1240,1300,1380,1460,1550,1650,1770,1900,2050,2250,2500,2800,3150,3600,4200,5000,6200,8000,11000,17000,10**7]
qs=[f"language:Python fork:false archived:false pushed:>=2026-09-01 stars:{a}..{b-1}" for a,b in zip(B,B[1:])]
seen={}
with cf.ThreadPoolExecutor(6) as p:
    for q,t,rows in p.map(go,qs):
        if t>1000: print("OVER 1000",q,t)
        for r in rows: seen[r["nameWithOwner"]]=r
json.dump(list(seen.values()),open("frame.json","w")); print(len(seen),"projects",sum(r["diskUsage"]<=102400 for r in seen.values()),"up to 100 MB")
