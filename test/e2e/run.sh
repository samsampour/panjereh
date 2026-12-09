#!/usr/bin/env bash
# End-to-end test in Docker. Needs Docker and Go.
#
#   pj-a (private):  client  <->  ssh server
#   pj-b (45.67.89.0/24): ssh server <-> web server
#
# The client has no route to pj-b, so reaching the web server proves the
# traffic went through the tunnel; the web server answers with the
# caller's IP, which must be the SSH server's.
set -uo pipefail
cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1
HOSTROOT=$(pwd -W 2>/dev/null || pwd)

GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o build/panjereh ./cmd/panjereh || exit 1
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o build/testsrv ./test/e2e/testsrv || exit 1
docker build -q -t panjereh-e2e test/e2e >/dev/null || exit 1

cleanup() {
  docker rm -f pj-client pj-ssh pj-web >/dev/null 2>&1
  docker network rm pj-a pj-b >/dev/null 2>&1
}
cleanup
trap cleanup EXIT

docker network create pj-a >/dev/null
docker network create --subnet 45.67.89.0/24 pj-b >/dev/null
V="-v $HOSTROOT/build:/b:ro -v $HOSTROOT/test/e2e/server:/srv:ro"

docker run -d --name pj-web --network pj-b --ip 45.67.89.10 $V panjereh-e2e /b/testsrv -web >/dev/null
docker run -d --name pj-ssh --network pj-a $V panjereh-e2e bash -c '
  /usr/sbin/sshd
  /b/testsrv -udpgw 127.0.0.1:7300 -ws :8080 -tls :8443 &
  /usr/lib/panjereh/sing-box run -c /srv/sing-box.json &
  /usr/lib/panjereh/xray run -c /srv/xray.json &
  sleep infinity' >/dev/null
docker network connect --ip 45.67.89.20 pj-b pj-ssh
docker run -d --name pj-client --network pj-a --cap-add NET_ADMIN --device /dev/net/tun $V panjereh-e2e bash -c '
  cp /b/panjereh /usr/bin/panjereh && groupadd -f panjereh
  while true; do panjereh daemon >>/var/log/panjereh.log 2>&1; sleep 1; done' >/dev/null

SSH_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "pj-a").IPAddress}}' pj-ssh)
WEB=http://45.67.89.10/
UUID=d342d11e-d424-4583-b36e-524ab1f0afa4
FAILS=0
pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAILS=$((FAILS+1)); }
cx() { docker exec pj-client "$@"; }
pj() { docker exec pj-client panjereh "$@"; }

for i in $(seq 1 30); do cx test -S /run/panjereh/panjereh.sock && break; sleep 0.5; done
sleep 2

echo "== import"
pj import \
  "ssh://tester:secret123@$SSH_IP:22?udpgw=7300#ssh-direct" \
  "ssh://tester:secret123@$SSH_IP:8080?ws=1#ssh-ws" \
  "ssh://tester:secret123@$SSH_IP:8443?sni=zula.ir#ssh-tls" \
  "vless://$UUID@$SSH_IP:10443?type=ws&path=%2Fws&security=none#vless-ws" \
  "trojan://trojan-pass@$SSH_IP:10445?type=grpc&serviceName=svc&security=none#trojan-grpc" \
  "vless://$UUID@$SSH_IP:10444?type=xhttp&path=%2Fx&security=none#vless-xhttp" \
  && pass "import 6 profiles" || fail "import"
pj list

through() { # name
  local got
  got=$(cx curl -s --max-time 10 "$WEB")
  [ "$got" = "45.67.89.20" ] && pass "$1: web reached through the tunnel" || fail "$1: got '$got'"
}

echo "== each profile, TUN mode"
for p in ssh-direct ssh-ws ssh-tls vless-ws trojan-grpc vless-xhttp; do
  if pj connect "$p" >/dev/null; then through "$p"; else fail "$p: connect"; pj logs -n 15; fi
done
docker logs pj-ssh 2>&1 | grep -q 'SNI "zula.ir"' && pass "TLS front saw SNI zula.ir" || fail "SNI not seen"
docker logs pj-ssh 2>&1 | grep -q 'payload front: GET / HTTP/1.1' && pass "payload front got the WebSocket payload" || fail "payload not seen"

echo "== UDP through udpgw"
pj connect ssh-direct >/dev/null
got=$(cx bash -c 'exec 3<>/dev/udp/45.67.89.10/7; echo -n hi >&3; timeout 4 head -c 7 <&3')
[ "$got" = "echo:hi" ] && pass "UDP echo through SSH + udpgw" || fail "UDP got '$got'"
pj test >/dev/null 2>&1; pj status | grep -q "state:       connected" && pass "status connected" || fail "status"

echo "== per-app routing"
pj split add curl >/dev/null && pj split bypass >/dev/null
sleep 3
got=$(cx curl -s --max-time 4 "$WEB"); [ -z "$got" ] && pass "bypass: curl skips the tunnel (no route)" || fail "bypass: curl got '$got'"
got=$(cx wget -qO- -T 8 "$WEB"); [ "$got" = "45.67.89.20" ] && pass "bypass: wget still tunnelled" || fail "bypass: wget got '$got'"
pj split rm curl >/dev/null && pj split add wget >/dev/null && pj split only >/dev/null
sleep 3
got=$(cx wget -qO- -T 8 "$WEB"); [ "$got" = "45.67.89.20" ] && pass "only: wget tunnelled" || fail "only: wget got '$got'"
got=$(cx curl -s --max-time 4 "$WEB"); [ -z "$got" ] && pass "only: curl not tunnelled" || fail "only: curl got '$got'"
pj split off >/dev/null; pj split rm wget >/dev/null
sleep 3

echo "== kill switch"
sshup() { cx timeout 4 bash -c "exec 3<>/dev/tcp/$SSH_IP/22 && head -c 4 <&3" 2>/dev/null; }
pj set lan off >/dev/null; pj killswitch on >/dev/null
sleep 4
cx nft list table inet panjereh >/dev/null 2>&1 && pass "nft table installed" || fail "no nft table"
through "with kill switch"
[ -z "$(sshup)" ] && pass "unmarked direct traffic is blocked" || fail "direct traffic leaks"
cx pkill -9 -f "panjereh daemon"
sleep 0.5
cx nft list table inet panjereh >/dev/null 2>&1 && pass "rules stay after the daemon dies" || fail "rules gone after crash"
[ -z "$(sshup)" ] && pass "still blocked after crash" || fail "leak after crash"
# the loop restarts the daemon (as systemd would); it must keep blocking and reconnect
ok=
for i in $(seq 1 40); do pj status 2>/dev/null | grep -q "state:       connected" && ok=1 && break; sleep 0.5; done
[ -n "$ok" ] && pass "restarted daemon reconnects by itself" || fail "no reconnect after crash"
through "after the restart"
[ -z "$(sshup)" ] && pass "still blocked after the restart" || fail "leak after the restart"
pj disconnect >/dev/null
[ "$(sshup)" = "SSH-" ] && pass "disconnect restores the network" || fail "still blocked after disconnect"
pj killswitch off >/dev/null; pj set lan on >/dev/null

echo "== proxy mode"
pj set mode proxy >/dev/null
pj connect vless-ws >/dev/null
got=$(cx curl -s --max-time 8 --socks5-hostname 127.0.0.1:10808 "$WEB")
[ "$got" = "45.67.89.20" ] && pass "SOCKS5 proxy on 127.0.0.1:10808" || fail "proxy got '$got'"
got=$(cx curl -s --max-time 8 -x http://127.0.0.1:10808 "$WEB")
[ "$got" = "45.67.89.20" ] && pass "HTTP proxy on 127.0.0.1:10808" || fail "http proxy got '$got'"
cx ip link show panjereh0 >/dev/null 2>&1 && fail "TUN exists in proxy mode" || pass "no TUN in proxy mode"
pj disconnect >/dev/null

echo "== wrong password is reported"
pj import "ssh://tester:nope@$SSH_IP:22#bad" >/dev/null
pj set mode tun >/dev/null
out=$(pj connect bad 2>&1); echo "$out" | grep -q "login failed" && pass "login failure explained" || fail "got: $out"
cx curl -s --max-time 3 http://45.67.89.10/ >/dev/null && fail "network changed after failed connect" || pass "no tunnel left after failed connect"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL PASSED"; else echo "$FAILS FAILED"; cx tail -40 /var/log/panjereh.log; exit 1; fi
