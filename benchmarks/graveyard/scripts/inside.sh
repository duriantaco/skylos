#!/bin/sh
git clone -q --single-branch "$1" /tmp/repo || exit 9
touch /tmp/fetched
while [ ! -e /ctl/cut ]; do sleep 0.3; done
cd /tmp/repo; n=$(git ls-files '*.py' | grep -v -E '(^|/)tests?/|(^|/)test_' | wc -l)
printf '{"head":"%s","py_files":%s,"commits":%s,"graves":' "$(git rev-parse HEAD)" "$n" "$(git rev-list --count --first-parent HEAD)"
if [ "$n" -lt 20 ]; then printf 'null}'; exit 0; fi
/opt/skylos/bin/python /g.py --json; printf '}'
