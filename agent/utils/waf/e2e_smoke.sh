#!/usr/bin/env bash
# WAF OpenResty 端到端冒烟测试（Docker 版）
# 用法: bash agent/utils/waf/e2e_smoke.sh
set -u
LUA_DIR="$(cd "$(dirname "$0")/lua" && pwd)"
ROOT="$(mktemp -d /tmp/waf_e2e.XXXXXX)"
IMG="${WAF_IMAGE:-openresty/openresty:alpine}"
WAF_DIR=/www/waf
NAME="waf-e2e-$$"
RULES_FILE="$ROOT/waf/rules.json"
pass=0; fail=0

cleanup() {
  if [ "${KEEP_CONTAINER:-0}" != "1" ]; then
    docker rm -f "$NAME" >/dev/null 2>&1
    rm -rf "$ROOT"
  fi
}
trap cleanup EXIT

check() {
  local name="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $name (expect $expected, got $actual)"; fi
}

docker rm -f "$NAME" >/dev/null 2>&1
# Keep the bind-mount root inode stable. Docker Desktop may still hold the old
# root briefly after container removal; deleting and recreating ROOT can then
# mount a stale, empty directory and make nginx fail to open /logs/error.log.
mkdir -p "$ROOT"
mkdir -p "$ROOT/waf" "$ROOT/logs"
find "$ROOT/waf" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
find "$ROOT/logs" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
cp "$LUA_DIR"/*.lua "$ROOT/waf/"

# 白名单放行 docker 网关网段（容器内 remote_addr 是网关而非 127.0.0.1）
cat > "$RULES_FILE" <<'EOF'
{
  "global": {"rules": [
    {"id": 10, "name": "allow-docker-net1", "priority": 5, "match_type": "ip", "match_value": "172.16.0.0/12", "match_op": "exact", "action": "allow", "enabled": true},
    {"id": 11, "name": "allow-docker-net2", "priority": 5, "match_type": "ip", "match_value": "192.168.0.0/16", "match_op": "exact", "action": "allow", "enabled": true},
    {"id": 20, "name": "deny-banned", "priority": 10, "match_type": "ip", "match_value": "9.9.9.9", "match_op": "exact", "action": "deny", "enabled": true}
  ]},
  "sites": {"1": {"enabled": true,
    "rules": [
      {"id": 30, "name": "site-deny-git", "priority": 10, "match_type": "path", "match_value": "/.git", "match_op": "prefix", "action": "deny", "enabled": true}
    ],
    "compiled": {"path": {
      "/compiled-only": {"id": 31, "name": "site-compiled", "priority": 10, "action": "deny"}
    }},
    "cc": {"limit": 100, "window": 60, "action": "deny", "byUri": false}
  }}
}
EOF

cat > "$ROOT/nginx.conf" <<EOF
user root;
worker_processes 1;
pid /logs/nginx.pid;
error_log /logs/error.log warn;
events { worker_connections 256; }
http {
  lua_package_path "/www/?.lua;;";
  # 与生产一致地拆成三个字典，否则 e2e 只覆盖 get_dict() 的回退路径，
  # waf_cc_dict / waf_log_dict 的隔离能力永远测不到。
  lua_shared_dict waf_dict 32m;
  lua_shared_dict waf_cc_dict 16m;
  lua_shared_dict waf_log_dict 16m;
  access_log off;
  server {
    listen 80;
    # 回归用例含 >1MB body 与大 multipart：放开 nginx 默认 1m 上限，并显式固定
    # client_body_buffer_size，让「>16KB 落临时文件」的语义稳定可复现。
    client_max_body_size 50m;
    client_body_buffer_size 16k;
    set \$waf_site_id 1;
    # 挑战页签发 cookie 需要密钥；缺失时 challenge.respond() 会直接 503，
    # 挑战相关断言在 e2e 里就永远覆盖不到。
    set \$waf_challenge_secret e2e-test-secret;
    set \$waf_rules_path $WAF_DIR/rules.json;
    set \$waf_log_path /logs/waf_events.log;
    access_by_lua_file $WAF_DIR/entry.lua;
    location / { default_type text/plain; content_by_lua_block { ngx.req.read_body(); ngx.say("ok") } }
  }
  server {
    listen 81;
    access_log off;
    location / { default_type text/plain; content_by_lua_block { ngx.say("ok") } }
  }
  server {
    listen 82;
    access_log off;
    access_by_lua_block { return; }
    location / { default_type text/plain; content_by_lua_block { ngx.say("ok") } }
  }
}
EOF

docker run -d --name "$NAME" -p 18080:80 -p 18081:81 -p 18082:82 \
  -v "$ROOT/nginx.conf":/usr/local/openresty/nginx/conf/nginx.conf:ro \
  -v "$ROOT/waf":$WAF_DIR:ro \
  -v "$ROOT/logs":/logs \
  "$IMG" >/dev/null
# 等待端口就绪（首次拉起在 CI/Docker Desktop 上可能明显慢于 restart）
ready=0
for i in $(seq 1 60); do
  if curl -s -o /dev/null http://127.0.0.1:18080/ 2>/dev/null; then ready=1; break; fi
  sleep 0.5
done
if [ "$ready" != "1" ]; then
  echo "FAIL: OpenResty did not become ready"
  docker logs "$NAME" 2>&1 | tail -40
  docker rm -f "$NAME" >/dev/null 2>&1
  exit 1
fi

req() { curl -s -o /dev/null -w "%{http_code}" "$@"; }

# 1. 白名单 IP：正常请求放行
check "whitelist-normal" 200 "$(req http://127.0.0.1:18080/)"
# 2. 白名单 IP：SQLi payload 也放行（allow 优先于检测）
check "whitelist-skips-detect" 200 "$(req "http://127.0.0.1:18080/login?id=1%20OR%201=1")"
# 3. 站点级路径黑名单（优先级更高，覆盖白名单放行）
check "site-rule-beats-allow" 403 "$(req http://127.0.0.1:18080/.git/config)"
# 4. Go 侧预编译的 exact 规则在没有慢规则命中时仍生效
check "compiled-site-rule" 403 "$(req http://127.0.0.1:18080/compiled-only)"
# 5. XFF 伪造黑名单 IP 不影响（名单基于 remote_addr，不可伪造）
check "xff-spoof-ignored" 200 "$(req -H "X-Forwarded-For: 9.9.9.9" http://127.0.0.1:18080/)"

# 6. 检测矩阵：把白名单 IP 换成非白名单不可行（物理同源），
#    改为临时移除白名单规则、重启容器来测检测管线
cat > "$RULES_FILE" <<'EOF'
{
  "global": {"rules": [
    {"id": 20, "name": "deny-banned", "priority": 10, "match_type": "ip", "match_value": "9.9.9.9", "match_op": "exact", "action": "deny", "enabled": true}
  ]},
  "sites": {"1": {"enabled": true,
    "rules": [],
    "cc": {"limit": 1000, "window": 60, "action": "deny", "byUri": false}
  }}
}
EOF
wait_up() {
  for i in $(seq 1 20); do
    curl -s -o /dev/null http://127.0.0.1:18080/ 2>/dev/null && return 0
    sleep 0.5
  done
  return 1
}
docker restart "$NAME" >/dev/null; wait_up

check "normal-pass"        200 "$(req http://127.0.0.1:18080/)"
check "sqli-403"           403 "$(req "http://127.0.0.1:18080/login?id=1%20OR%201=1")"
check "sqli-comment"       403 "$(req "http://127.0.0.1:18080/q?u=admin%27%20OR%20%271%27=%271%27--")"
check "union-select"       403 "$(req "http://127.0.0.1:18080/q?u=1%20UNION%20ALL%20SELECT%20*%20FROM%20users")"
check "xss-403"            403 "$(req "http://127.0.0.1:18080/q?x=%3Cscript%3Ealert(1)%3C/script%3E")"
check "lfi-403"            403 "$(req "http://127.0.0.1:18080/../../../../etc/passwd")"
check "double-encode-lfi"  403 "$(req "http://127.0.0.1:18080/%252e%252e%252fetc%252fpasswd")"
check "body-sqli-403"      403 "$(curl -s -o /dev/null -w "%{http_code}" -X POST -d "name=1' OR '1'='1" http://127.0.0.1:18080/submit)"
check "fp-natural-lang"    200 "$(req "http://127.0.0.1:18080/search?q=select%20your%20seats%20from%20the%20map")"
check "fp-js-doc"          200 "$(req "http://127.0.0.1:18080/read?p=learn%20javascript:%20basics")"

# ---------------------------------------------------------------------------
# P0/P1 回归矩阵（2026-11-12 补，见 docs/WAF-FEATURES.md §0）。
# 沿用上面的 check / req 与容器 rules.json（无白名单、检测开启、cc limit=1000）。
# 大 body 依赖上面 nginx.conf 里放开的 client_max_body_size / client_body_buffer_size，
# 否则 >1MB 请求会被 nginx 直接 413，测不到 WAF 行为。新增用例全部复用既有辅助
# 函数与 18080 端口，不新建容器，生成的文件随 $ROOT 一起被 cleanup 删除。
# ---------------------------------------------------------------------------
U=http://127.0.0.1:18080
if ! command -v python3 >/dev/null 2>&1; then
    echo "FAIL: python3 is required to build regression fixtures" >&2
    exit 1
fi
python3 - "$ROOT" <<'PY'
import os, sys
d = sys.argv[1]
def w(name, s):
    open(os.path.join(d, name), "w").write(s)
w("xss.txt", "q=<script>alert(1)</script>")
w("sqli.txt", "id=1' OR '1'='1")
pad64k = "A" * 65536
pad2m = "A" * 2000000
w("body64k", "q=<script>alert(1)</script>&pad=" + pad64k)
w("body2m", "q=<script>alert(1)</script>&pad=" + pad2m)
w("sqli64k", "id=1' OR '1'='1&pad=" + pad64k)
w("upload.bin", "A" * 65536)
PY

# P0-1：正常 .php URL 不应被误判为危险上传（修复前会 403）
check "reg-php-index"       200 "$(req "$U/index.php")"
check "reg-php-wp-login"    200 "$(req "$U/wp-login.php")"
check "reg-php-query-next"  200 "$(req "$U/?next=/index.php")"

# P0-2：POST body 各传输形态必须被检测（chunked / 落临时文件 / >1MB / CT 变体）
check "reg-chunked-xss"     403 "$(req -X POST -H 'Transfer-Encoding: chunked' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$ROOT/xss.txt" "$U/")"
check "reg-chunked-sqli"    403 "$(req -X POST -H 'Transfer-Encoding: chunked' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$ROOT/sqli.txt" "$U/")"
check "reg-body-64k-xss"    403 "$(req -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$ROOT/body64k" "$U/")"
check "reg-body-64k-sqli"   403 "$(req -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$ROOT/sqli64k" "$U/")"
check "reg-body-2m-xss"     403 "$(req -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$ROOT/body2m" "$U/")"
check "reg-ct-case"         403 "$(req -X POST -H 'Content-Type: Application/X-WWW-Form-Urlencoded' --data-binary @"$ROOT/xss.txt" "$U/")"
check "reg-ct-text-plain"   403 "$(req -X POST -H 'Content-Type: text/plain' --data-binary @"$ROOT/xss.txt" "$U/")"
check "reg-ct-xml-xxe"      403 "$(req -X POST -H 'Content-Type: application/xml' --data-binary '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>' "$U/")"

# P1-1：JSON \uXXXX unicode 转义还原后才成型的 payload
check "reg-json-unicode"    403 "$(req -X POST -H 'Content-Type: application/json' --data-binary '{"q":"\u003cscript\u003ealert(1)\u003c/script\u003e"}' "$U/")"

# P1-2：第 101 个请求头里的 payload 仍要检出（get_headers 不截断）
H=(); for i in $(seq 1 100); do H+=(-H "X-Pad-$i: 1"); done; H+=(-H 'X-Custom: <script>alert(1)</script>')
check "reg-101st-header"    403 "$(req "${H[@]}" "$U/")"

# P0-2：大 multipart 上传（filename=shell.php 且 body 超过 client_body_buffer_size）。
# curl -F 生成 >16k 的 multipart body 会落临时文件，WAF 读临时文件前 1MB
# 命中 filename 危险扩展名 → 403。
check "reg-big-multipart"   403 "$(req -X POST -H 'Expect:' -F "file=@$ROOT/upload.bin;filename=shell.php" "$U/upload")"

# 误伤对照：常规流量应为 200
check "reg-fp-jwt"          200 "$(req -H 'Cookie: session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcd; theme=dark' "$U/")"
check "reg-fp-accept-lang"  200 "$(req -H 'Accept-Language: zh-CN;q=0.9,en;q=0.8' "$U/")"
check "reg-fp-referer-php"  200 "$(req -H 'Referer: https://example.com/index.php?id=1' "$U/")"
check "reg-fp-json-body"    200 "$(req -X POST -H 'Content-Type: application/json' --data-binary '{"q":"hello world","page":2}' "$U/")"

# 数据面启停：只替换 rules.json，不 reload/restart OpenResty。
sed 's/"sites": {"1": {"enabled": true/"sites": {"1": {"enabled": false/' "$RULES_FILE" > "$ROOT/rules.next"
cp "$ROOT/rules.next" "$RULES_FILE"; rm -f "$ROOT/rules.next"
sleep 6
check "site-disable-hot"   200 "$(req "http://127.0.0.1:18080/login?id=1%20OR%201=1")"
sed 's/"sites": {"1": {"enabled": false/"sites": {"1": {"enabled": true/' "$RULES_FILE" > "$ROOT/rules.next"
cp "$ROOT/rules.next" "$RULES_FILE"; rm -f "$ROOT/rules.next"
sleep 6
check "site-enable-hot"    403 "$(req "http://127.0.0.1:18080/login?id=1%20OR%201=1")"

if [ "${RUN_BENCHMARK:-0}" = "1" ] && command -v wrk >/dev/null 2>&1; then
  # Benchmark the P0 detection hot path without optional CC/bot/probe policies.
  bench_policy="${BENCH_POLICY:-none}"
  bench_cc_limit="${BENCH_CC_LIMIT:-100000000}"
  case "$bench_policy" in
    cc)
      printf '%s\n' "{\"global\":{\"rules\":[]},\"sites\":{\"1\":{\"enabled\":true,\"rules\":[],\"cc\":{\"limit\":$bench_cc_limit,\"window\":60,\"action\":\"log\",\"byUri\":false}}}}" > "$RULES_FILE"
      ;;
    bot)
      printf '%s\n' '{"global":{"rules":[]},"sites":{"1":{"enabled":true,"rules":[],"bot":{"enabled":true,"allowGoodBots":true,"blockBadBots":true}}}}' > "$RULES_FILE"
      ;;
    cc_bot)
      printf '%s\n' "{\"global\":{\"rules\":[]},\"sites\":{\"1\":{\"enabled\":true,\"rules\":[],\"cc\":{\"limit\":$bench_cc_limit,\"window\":60,\"action\":\"log\",\"byUri\":false},\"bot\":{\"enabled\":true,\"allowGoodBots\":true,\"blockBadBots\":true}}}}" > "$RULES_FILE"
      ;;
    *)
      printf '%s\n' '{"global":{"rules":[]},"sites":{"1":{"enabled":true,"rules":[]}}}' > "$RULES_FILE"
      ;;
  esac
  sleep 2
  duration="${BENCH_DURATION:-5s}"
  bench_path="${BENCH_PATH:-/}"
  # 交错测量 + 取中位数。
  #
  # 两个问题让早先的单轮串行测量完全不可信：
  #  1. 噪声：Docker Desktop 调度抖动大，曾出现 empty_lua 比 baseline
  #     还快 43% 的物理上不可能的数值。
  #  2. 漂移：三个配置串行测，期间机器负载（别的进程、CPU 降频）会变，
  #     后测的配置天然吃亏。
  # 交错让三个配置面对尽量相同的负载条件；中位数压掉离群值。
  rounds="${BENCH_ROUNDS:-5}"
  declare -a B E P
  for _ in $(seq 1 "$rounds"); do
    B+=("$(wrk -t2 -c"${BENCH_CONC:-8}" -d"$duration" "http://127.0.0.1:18081$bench_path" | awk '/Requests\/sec/ {print $2}')")
    E+=("$(wrk -t2 -c"${BENCH_CONC:-8}" -d"$duration" "http://127.0.0.1:18082$bench_path" | awk '/Requests\/sec/ {print $2}')")
    P+=("$(wrk -t2 -c"${BENCH_CONC:-8}" -d"$duration" "http://127.0.0.1:18080$bench_path" | awk '/Requests\/sec/ {print $2}')")
  done
  med() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
  baseline=$(med "${B[@]}")
  empty_lua=$(med "${E[@]}")
  protected=$(med "${P[@]}")
  overhead=$(awk -v b="$baseline" -v p="$protected" 'BEGIN { if (b > 0) printf "%.2f", (b-p)*100/b; else print "nan" }')
  lua_overhead=$(awk -v b="$baseline" -v p="$empty_lua" 'BEGIN { if (b > 0) printf "%.2f", (b-p)*100/b; else print "nan" }')
  waf_overhead=$(awk -v e="$empty_lua" -v p="$protected" 'BEGIN { if (e > 0) printf "%.2f", (e-p)*100/e; else print "nan" }')
  echo "BENCHMARK baseline_rps=$baseline empty_lua_rps=$empty_lua protected_rps=$protected lua_hook_overhead_pct=$lua_overhead waf_logic_overhead_pct=$waf_overhead total_overhead_pct=$overhead"
fi

# CC 限流：单独阶段把 limit 调为 5 并重启清空计数器，第 6 次被拒
cat > "$RULES_FILE" <<'EOF'
{
  "global": {"rules": []},
  "sites": {"1": {"enabled": true, "rules": [], "cc": {"limit": 5, "window": 60, "action": "deny", "byUri": false}}}
}
EOF
wait_up() {
  for i in $(seq 1 20); do
    curl -s -o /dev/null http://127.0.0.1:18080/ 2>/dev/null && return 0
    sleep 0.5
  done
  return 1
}
docker restart "$NAME" >/dev/null; wait_up
cc6=""
for i in 1 2 3 4 5 6; do cc6=$(req "http://127.0.0.1:18080/cc$i"); done
check "cc-6th-403" 403 "$cc6"

# 事件日志落盘
sleep 0.3
events=$(wc -l < "$ROOT/logs/waf_events.log" 2>/dev/null | tr -d ' ')
if [ "${events:-0}" -ge 8 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: events logged ($events < 8)"; fi
if grep -q '"attackType":"sqli"' "$ROOT/logs/waf_events.log" 2>/dev/null; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: no sqli event in log"; fi

echo "--- $pass passed, $fail failed"
[ "$fail" = "0" ]
