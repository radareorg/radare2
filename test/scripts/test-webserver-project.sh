#!/bin/sh

# A project save over the web server has to reach the projects directory while
# the sandbox is on, and nothing else may write there.
export HOME=$(mktemp -d)
PORT=9397
r2 -N -e http.port=$PORT -e scr.color=0 -qq -c=h malloc://16 > /dev/null 2>&1 &
CHILD=$!
curl -s --retry 30 --retry-delay 1 --retry-connrefused "http://127.0.0.1:$PORT/" > /dev/null 2>&1
P=$HOME/.local/share/radare2/projects
code() {
	curl -s -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: same-origin' "$@"
}
echo "save: $(code "http://127.0.0.1:$PORT/cmd/Ps%20proj1")"
echo "script: $(ls $P/proj1 2>/dev/null | head -1)"
code "http://127.0.0.1:$PORT/cmd/wtf%20$P/proj1/evil" > /dev/null
echo "write into projects: $(test -f $P/proj1/evil && echo allowed || echo refused)"
rm -f /tmp/r2prj-outside.r2
code "http://127.0.0.1:$PORT/cmd/PS%20/tmp/r2prj-outside.r2" > /dev/null
echo "script outside projects: $(test -f /tmp/r2prj-outside.r2 && echo allowed || echo refused)"
rm -f /tmp/r2prj-outside.r2
kill $CHILD
rm -rf $HOME
