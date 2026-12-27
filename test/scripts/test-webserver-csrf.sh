#!/bin/sh

PORT=9394
r2 -N -e http.port=$PORT -e scr.color=0 -qq -c=h malloc://16 > /dev/null 2>&1 &
CHILD=$!
curl -s --retry 30 --retry-delay 1 --retry-connrefused "http://127.0.0.1:$PORT/" > /dev/null 2>&1
code() {
	curl -s -o /dev/null -w '%{http_code}' "$@"
}
echo "cross-site: $(code -H 'Sec-Fetch-Site: cross-site' "http://127.0.0.1:$PORT/cmd/?cmd=px%201")"
echo "same-origin: $(code -H 'Sec-Fetch-Site: same-origin' "http://127.0.0.1:$PORT/cmd/?cmd=px%201")"
echo "legacy-browser: $(code -H 'User-Agent: Mozilla/5.0' "http://127.0.0.1:$PORT/cmd/?cmd=px%201")"
echo "plain: $(code "http://127.0.0.1:$PORT/cmd/?cmd=px%201")"
kill $CHILD
