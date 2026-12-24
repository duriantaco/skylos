mkdir /tmp/p && tar -xf /in.tar -C /tmp/p && cd /tmp/p && skylos . --format json > /tmp/o.json 2>/tmp/e; python3 -c "
import json;d=json.load(open('/tmp/o.json'));print(json.dumps({k:v for k,v in d.items() if k.startswith('unused') or k in('analysis_summary','summary','whitelisted')}))"
