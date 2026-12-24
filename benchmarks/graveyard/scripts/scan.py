import json,subprocess,sys,os
k,r=sys.argv[1].split(","); sha=json.load(open(f"pr/{k}.json"))["merge_commit_sha"]; H=os.getcwd(); t=f"{H}/tar/{k}.tar"
subprocess.run(["git","-C","git/"+r.replace("/","_")+".git","archive","-o",t,sha+"^1"],check=True)
p=subprocess.run(["docker","run","--rm","--init","--label","agent-prs","--network=none","--cap-drop=ALL","--security-opt=no-new-privileges","--memory=2g","--cpus=2","--pids-limit=256","-v",f"{t}:/in.tar:ro","-v",f"{os.path.dirname(os.path.abspath(__file__))}/scan.sh:/s.sh:ro","skylos-study:5.13.0","sh","/s.sh"],capture_output=True,text=True)
open(f"scan/{k}.json","w").write(p.stdout); os.remove(t); print(k,p.returncode,len(p.stdout),flush=True)
