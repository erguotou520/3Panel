-- JS 挑战：服务端签发短期 Cookie，客户端回访时验证签名与有效期
-- 说明：这是轻量级挑战（挡住简单脚本与 CC bot），不是完整反爬方案
local _M = {}

local CHALLENGE_COOKIE = "waf_challenge"

-- 挑战 cookie 有效期。旧值 3600s：一次挑战能让脚本免检一小时。
-- 现在 CC 计数不再因 cookie 整体跳过（只放大阈值），这里再把窗口收到 15 分钟，
-- 即使 cookie 被脚本复用，暴露面也有限。
local COOKIE_TTL = 900

-- 签名载荷包含 host：同一 OpenResty 上的多个站点不再共用一张通行证。
-- 绑定 host 后历史 cookie 会失效一次，浏览器重新挑战即可，无需人工干预。
local function challenge_payload(expires)
    return expires .. "|" .. (ngx.var.remote_addr or "") .. "|"
        .. (ngx.var.http_user_agent or "") .. "|" .. (ngx.var.host or "")
end

function _M.passed()
    local token = ngx.var["cookie_" .. CHALLENGE_COOKIE]
    local secret = ngx.var.waf_challenge_secret
    if not token or not secret or secret == "" then
        return false
    end
    -- 签发侧用 ngx.encode_base64。注意第二个参数 true 只是「去掉 padding」，
    -- 字母表仍是标准 base64（含 '+' '/'），不是 url-safe 变体。
    -- 旧正则 [%w_%-] 不接受这两个字符：SHA1 的 20 字节签名为 27 个字符，
    -- 至少出现一个 '+'/'/' 的概率约 1-(62/64)^27 ≈ 58%，即近六成合法 cookie
    -- 首次解析就失败，表现为挑战页反复 reload、用户永远过不去。
    -- '+' '/' 在 Lua 字符类内是字面量；'-' 用 %- 转义，'=' '.' 一并兼容。
    local expires, signature = token:match("^(%d+)%.([%w_+/=.%-]+)$")
    if not expires or tonumber(expires) < ngx.time() then
        return false
    end
    local payload = challenge_payload(expires)
    local expected = ngx.encode_base64(ngx.hmac_sha1(secret, payload), true):gsub("=+$", "")
    return signature == expected
end

function _M.respond()
    local expires = tostring(ngx.time() + COOKIE_TTL)
    local secret = ngx.var.waf_challenge_secret or ""
    local payload = challenge_payload(expires)
    local signature = ngx.encode_base64(ngx.hmac_sha1(secret, payload), true):gsub("=+$", "")
    local token = expires .. "." .. signature
    ngx.status = 200
    ngx.header.content_type = "text/html; charset=utf-8"
    -- Cookie is server-issued and never needs to be readable by page scripts.
    local attributes = "; Path=/; Max-Age=" .. COOKIE_TTL .. "; HttpOnly; SameSite=Lax"
    if ngx.var.scheme == "https" then attributes = attributes .. "; Secure" end
    ngx.header["Set-Cookie"] = CHALLENGE_COOKIE .. "=" .. token .. attributes
    ngx.say('<!DOCTYPE html><html><body>')
    ngx.say('<script>location.reload();</script>')
    ngx.say('<noscript>Enable JavaScript to continue.</noscript>')
    ngx.say('</body></html>')
    return ngx.exit(200)
end

return _M
