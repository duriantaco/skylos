"""The public page and its picture data: only graves from merged clean-ups that are on the project's main branch."""
import json,re,sys,html,datetime as dt; sys.dont_write_bytecode=True
OUT=str(__import__("pathlib").Path(__file__).resolve().parents[3]/"docs/graveyard")+"/"; sys.path.insert(0,OUT); import graveyard as g
OUT_PROJECTS={"Flagsmith/flagsmith"}
NAMES={"black":"Black","pipenv":"Pipenv","networkx":"NetworkX","mitmproxy":"mitmproxy","optuna":"Optuna","isort":"isort","virtualenv":"virtualenv","packaging":"packaging","locust":"Locust","altair":"Altair","tomlkit":"TOML Kit","pypdf":"pypdf","beets":"beets","pdm":"PDM","buzz":"Buzz","maigret":"Maigret","piccolo":"Piccolo","yfinance":"yfinance","tortoise-orm":"Tortoise ORM"}
graves=[]; MISSED=0; NOSCAN=set()
# The history of these names belongs partly to something else with the same name: a function that exec_opts replaced, several files with their own MIGRATION_MODULES
MIXED={("pdm-project/pdm","exec_opts"),("piccolo-orm/piccolo","MIGRATION_MODULES")}
# Code that came from another project, so the day it was written is not in this history: lib2to3 of CPython in Black, requirementslib in Pipenv, audio.py of Whisper in Buzz, converters.py of PyMySQL in Tortoise ORM
COPIED={("tortoise/tortoise-orm","_convert_second_fraction")}|{("chidiwilliams/buzz",n) for n in ("N_SAMPLES","N_FFT","HOP_LENGTH")}|{("psf/black",n) for n in ("dump_nfa","dump_dfa")}|{("pypa/pipenv",n) for n in ("fix_version_tuple","get_contained_extras","get_without_extra","contains_pyversion","contains_extra","requirements_list")}
def listed(x):
    f=f"scan/{x['repo'].replace('/','__')}"+("__"+str(x["pr"]) if x["dir"].endswith("_"+str(x["pr"])) else "")+".json"
    try: d=json.loads(open(f).read())
    except (OSError,ValueError): NOSCAN.add(x["repo"]); return None
    return any((i.get("simple_name") or i["name"]).split(".")[-1]==x["name"] and i["file"].endswith("/"+x["path"]) for k in ("unused_functions","unused_classes","unused_variables") for i in d.get(k) or [])
for x in json.load(open("all.json")):
    if not(x["now"]["uses"]==0 and x["now"]["defs"]==1 and x["same"]) or x["repo"] in OUT_PROJECTS or (x["repo"],x["name"]) in MIXED|COPIED: continue
    ok=listed(x)
    if ok is False: MISSED+=1; print("not listed by 5.13.0:",x["repo"],x["name"])
    if not ok: continue
    m=x["merged"]; rx=re.compile(g.DEFINES.format(n=re.escape(x["name"])))
    line=next(i for i,l in enumerate(open(f"{x['dir']}/{x['path']}",encoding="utf8"),1) if rx.search(l) and not l.lstrip().startswith("#"))
    died=x["left"] and x["left"][1]; since=died or x["born"][1]
    e=dict(name=x["name"],path=x["path"],line=line,visitors=x["now"]["tests"],born=x["born"][1],never=not x["ever"],died=died,by=died and dict(commit=x["left"][0],title=g.plain(x["left"][2])),
           buried=m,dead_for=g.years(since,m),days=(dt.date.fromisoformat(m)-dt.date.fromisoformat(since)).days,place=NAMES[x["repo"].split("/")[1]],url=f"https://github.com/{x['repo']}/pull/{x['pr']}")
    e["lines"]=g.size(x["dir"],e); e["epitaph"]=g.epitaph(e); graves.append(e)
    if e["by"] and e["name"] not in e["by"]["title"]: e["by"]["title"]=""
graves.sort(key=lambda e:(-e["days"],-e["lines"],e["name"])); json.dump(graves,open("cemetery.json","w"),indent=1)
P=len({e["place"] for e in graves}); L=sum(e["lines"] for e in graves); PR=len({e["url"] for e in graves}); y=g.years; years=sum(e["days"] for e in graves)//365.25
top=graves[0]; assert top["name"]=="RequestStatsAdditionError" and top["dead_for"]=="15 years"
CMD="uv run --no-config https://duriantaco.github.io/skylos/graveyard/graveyard.py"
desc=f"{len(graves)} functions, classes and constants that nothing used, from {P} open source projects. One had been dead for 15 years. Dig up your own with one command."
head=f'''<meta name="description" content="{desc}">
<meta property="og:title" content="The dead code cemetery"><meta property="og:description" content="{desc}">
<meta property="og:image" content="https://duriantaco.github.io/skylos/graveyard/card.png"><meta property="og:url" content="https://duriantaco.github.io/skylos/graveyard/">
<meta name="twitter:card" content="summary_large_image"><link rel="canonical" href="https://duriantaco.github.io/skylos/graveyard/">'''
more=f'''<h2 class="part" id="yours">Dig up your own</h2>
<p>Run this inside any Git repository. It draws the tombstones in your terminal and makes a page like this one, with a button that saves a picture. It reads your code, it does not run or change it, and nothing is uploaded.</p>
<pre>{CMD}</pre>
<p>No <a href="https://docs.astral.sh/uv/">uv</a>? Run <code>pip install skylos</code>, <a href="graveyard.py" download>save the script</a> and run <code>python graveyard.py</code>. It works best on Python. For JavaScript and other languages it only looks at functions.</p>
<p>uv itself starts the Python in a <code>.venv</code> folder when it finds one. So for a repository you do not trust, stay outside it and put its path after the command.</p>
<h2 class="part" id="method">How we know they were dead</h2>
<p>Skylos reads the code and lists what nothing uses. The script then walks the Git history of the main branch and counts every line of code that names it. Born is the day it first appears. Its last use is the day that count reached zero. Comments and tests do not count as use, and neither does a vendored copy. We only show a date when the count from the history matches the code we have.</p>
<p>It matches names, so another thing with the same name can shift a date. Claude checked this page for that and {len(MIXED)} stones were dropped. {len(COPIED)} more were dropped because the code was copied in from another project, so its real age is not here. No person checked this.</p>
<p>The command you run is stricter than this page. It gives no stone to constants, to names that a doc mentions, to public code that a test uses, or to code that something could reach another way, such as a plugin class. It still gets some wrong, mostly code that a framework calls by its name.</p>
<p>So a stone means that nothing in the project itself used the code. Someone outside the project could have. That is why the maintainers decided, not us.</p>
<h2 class="part">Our own graveyard</h2>
<p>Skylos has one too. On its own code of 24 December 2026 the script draws 61 stones, 672 lines. 27 of them were never used.</p>
<h2 class="part" id="wrong">What went wrong</h2>
<p>These stones come from {PR} pull requests that were merged. Others we sent were closed, and one in Glances broke the project, so the maintainer took it back the same day. That was our mistake. Another, to turboAPI, removed imports that were still in use. The maintainer found it in review and it was not merged. <a href="https://github.com/duriantaco/skylos/blob/main/REAL_WORLD_RESULTS.md">The full record</a> has all of them. A merged clean up does not mean a project uses or recommends Skylos.</p>
<p>We left out clean ups that never reached the main branch, one project with 5.6 GB of history, and the ones that only removed imports, local variables or JavaScript. We also left out names that were still written somewhere else in the code, and {MISSED} that an older Skylos found and version 5.13.0 does not. You can run 5.13.0 on the commit before each clean up and see the rest for yourself.</p>'''
foot="<p>Made by the maintainer of Skylos, the tool that found these.</p>"
data=dict(repo="",title="The dead code cemetery",today="2026-12-25",graves=graves,front=[next(i for i,x in enumerate(graves) if x["name"]==n) for n in ("RequestStatsAdditionError","is_function_or_class","dict_hash","get_history_file","_get_param_values")],
  lead=["In 2011, Locust stopped using one of its error classes. The class stayed in the code for 15 years.",
        f"Skylos finds it, with {len(graves)-1} more functions, classes and constants that nothing used, in {P} open source projects. We sent the pull requests and the maintainers merged them. Click a stone to see how it died."],
  sum=f"{len(graves)} graves from {P} projects, {L} lines. The oldest was dead for 15 years.")
page=g.PAGE.replace("<!--HEAD-->",head).replace("<!--MORE-->",more).replace("__TITLE__","The dead code cemetery").replace("__DATA__",json.dumps(data,ensure_ascii=False).replace("<","\\u003c")).replace('<footer id="foot"></footer>',f'<footer id="foot">{foot}</footer>')
open(OUT+"index.html","w").write(page)
print("no scan yet:",NOSCAN); print(len(graves),"graves",P,"projects",PR,"pull requests",L,"lines; front:",[(graves[i]["name"],graves[i]["epitaph"]) for i in data["front"]])
