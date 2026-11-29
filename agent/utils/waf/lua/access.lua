-- WAF 入口：access 阶段主流程
-- 1. 白名单命中 -> 放行并跳过检测
-- 2. 黑名单命中 -> 执行动作（deny/log）
-- 3. 检测流水线（语义引擎）扫描 URI 与参数
-- 4. 事件异步落盘
local config = require("waf.config")
local rules = require("waf.rules")
local semantic = require("waf.semantic")
local waflog = require("waf.waflog")
local normalize = require("waf.normalize")
local cc = require("waf.cc")
local challenge = require("waf.challenge")
local bot = require("waf.bot")
local smug = require("waf.smug")
local websocket = require("waf.websocket")
local probe = require("waf.probe")
local iplist = require("waf.iplist")

local ngx_say = ngx.say
local ngx_exit = ngx.exit
local rules_started = false
-- log_event 失败告警限频：降级时每请求一条 ERR 会把 error_log 写爆。
local last_log_error = 0

-- 已通过 JS 挑战的请求，CC 阈值放大倍数。
-- 挑战 cookie 的语义是「这是一个会执行 JS 的浏览器」，用来降低误伤，
-- 不构成免检通行证。正常页面加载几十个静态资源，10 倍阈值足够覆盖；
-- 超限后不再重复下发挑战页（会 reload 死循环），直接按 action 处置。
local CC_CHALLENGE_RELAX = 10

local function client_ip()
    -- OpenResty 是受保护站点的流量入口。未经 real_ip 模块可信代理校验的
    -- X-Forwarded-For 可由客户端伪造，因此日志与规则统一使用 remote_addr。
    return ngx.var.remote_addr or ""
end

-- HTML 转义。拦截页的标题与正文来自面板配置（用户自己填），
-- 但这个页面会展示给所有访问者 —— 包括攻击者。所以必须转义，
-- 否则一个"精心构造的提示文案"就成了给站点注入脚本的入口。
local function html_escape(s)
    if not s or s == "" then return nil end
    s = s:gsub("&", "&amp;")
    s = s:gsub("<", "&lt;")
    s = s:gsub(">", "&gt;")
    s = s:gsub('"', "&quot;")
    s = s:gsub("'", "&#39;")
    return s
end

-- 颜色只接受 #RGB / #RRGGBB / 少量具名色，其余一律回退默认。
-- 颜色值会拼进 style 属性，放任用户输入等于允许 CSS 注入
-- （expression()、url(javascript:) 这类在老浏览器上能执行脚本）。
local COLOR_PATTERN = "^#%x%x%x%x%x%x$"
local NAMED_COLORS = {
    black = "#1f2328", white = "#ffffff", red = "#d1242f",
    orange = "#bc4c00", yellow = "#9a6700", green = "#1a7f37",
    blue = "#0969da", gray = "#6e7781", grey = "#6e7781",
}

local function safe_color(v, fallback)
    if not v or v == "" then return fallback end
    v = v:lower():gsub("^%s+", ""):gsub("%s+$", "")
    if v:match(COLOR_PATTERN) then return v end
    return NAMED_COLORS[v] or fallback
end

-- 渲染拦截页。cfg 为 nil 时用内置默认样式。
local function render_block_page(cfg, default_title, default_body)
    local title = html_escape(cfg and cfg.title) or default_title
    local body = html_escape(cfg and cfg.body) or default_body
    local bg = safe_color(cfg and cfg.bgColor, "#ffffff")
    local fg = safe_color(cfg and cfg.textColor, "#1f2328")
    ngx.status = 403
    ngx.header.content_type = "text/html; charset=utf-8"
    ngx.say('<!DOCTYPE html><html><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<title>', title, '</title><style>',
            'body{margin:0;min-height:100vh;display:flex;align-items:center;',
            'justify-content:center;background:', bg, ';color:', fg, ';',
            'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:24px}',
            'h1{font-size:20px;margin:0 0 12px}p{font-size:14px;line-height:1.7;margin:0;opacity:.8}',
            '</style></head><body><div><h1>', title, '</h1><p>', body, '</p></div></body></html>')
    return ngx_exit(403)
end

-- 规则文件存在却读不出 / 解析失败，且没有可用快照：不能静默放行全部流量。
-- 用 503 而不是 403 —— 这是服务端配置故障，不是客户端被拦截；用 403 会
-- 被误读成"管理员的拦截页"，用 503 才能让监控和负载均衡正确判定。
local function waf_unavailable_page()
    ngx.status = 503
    ngx.header.content_type = "text/plain; charset=utf-8"
    ngx.say("WAF configuration unavailable")
    return ngx_exit(503)
end

-- 维护模式：所有请求返回维护页，状态码 503（Service Unavailable）而不是 403——
-- 503 表达"服务暂时不可用"，对搜索引擎与监控都更准确；403 会被当成客户端错误。
local function maintenance_page(cfg)
    local title = html_escape(cfg and cfg.title) or "Service temporarily unavailable"
    local body = html_escape(cfg and cfg.body) or "The site is under maintenance. Please try again later."
    local bg = safe_color(cfg and cfg.bgColor, "#f6f8fa")
    local fg = safe_color(cfg and cfg.textColor, "#1f2328")
    ngx.status = 503
    ngx.header.content_type = "text/html; charset=utf-8"
    ngx.say('<!DOCTYPE html><html><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<title>', title, '</title><style>',
            'body{margin:0;min-height:100vh;display:flex;align-items:center;',
            'justify-content:center;background:', bg, ';color:', fg, ';',
            'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:24px}',
            'h1{font-size:20px;margin:0 0 12px}p{font-size:14px;line-height:1.7;margin:0;opacity:.8}',
            '</style></head><body><div><h1>', title, '</h1><p>', body, '</p></div></body></html>')
    return ngx_exit(503)
end

-- 拦截。cfg 是当前请求的站点配置（access_main 里的 local，按参数传进来）。
--
-- 刻意不用模块级变量存它：LuaJIT 每 worker 只有一份模块实例，
-- 模块级 local 会跨请求残留 —— 站点 A（observe）之后，
-- 站点 B（enabled=false）在赋值前就 return，模块里存的仍是 A 的配置。
-- 虽然 B 不会调 deny，但那是靠调用顺序侥幸对的，不是结构上保证的。
--
-- observe 模式下不真正拒绝，只记日志后返回；日志 action 仍是 deny，
-- 便于在界面上区分「若开启会拦」与「已放行」。
local function deny(cfg, attack_type, rule, detail)
    if cfg and cfg.mode == "observe" then
        return
    end
    return render_block_page(cfg and cfg.blockPage, "403 Forbidden", "Blocked by 3panel WAF")
end

-- redirect 动作：命中后 302 到规则配置的目标地址。
--
-- 目标在服务端保存时已校验（http(s) 绝对地址或单个 / 开头的站内路径），
-- 但 rules.json 是磁盘文件：这里再兜一层，拒绝 CR/LF（响应头注入）与
-- 协议相对地址 //host，异常时退回普通拦截页而不是放行。
-- observe 模式只记日志、不跳转，与 deny 的语义保持一致。
local function redirect_to(cfg, target)
    if cfg and cfg.mode == "observe" then
        return
    end
    if type(target) ~= "string" or target == "" then
        return deny(cfg)
    end
    -- 控制字符（CR/LF/NUL/TAB 等）与反斜杠一律拒绝：
    -- 浏览器会把 Location 里的 \ 规范化为 /，`/\evil.com` 等价于 `//evil.com`，
    -- 变成协议相对地址（开放重定向）。异常时退回普通拦截页而不是放行。
    local has_ctl = target:find("[%z\1-\31\127]") ~= nil
    local has_backslash = target:find("\\", 1, true) ~= nil
    local is_abs = target:match("^[Hh][Tt][Tt][Pp][Ss]?://") ~= nil
    local is_path = target:sub(1, 1) == "/" and target:sub(1, 2) ~= "//"
    if has_ctl or has_backslash or (not is_abs and not is_path) then
        return deny(cfg)
    end
    ngx.status = 302
    ngx.header.location = target
    return ngx_exit(302)
end

local function log_event(action, layer, attack_type, rule, detail, start_ms, body)
    -- 字典不可用时 waflog.emit 会退化成请求路径上的同步磁盘 IO，任何异常
    -- 都不能让「记日志」反过来把正常请求打成 500，所以这里保留 pcall。
    local now_ms = ngx.now() * 1000
    local request_start_ms = ngx.req.start_time and ngx.req.start_time() * 1000 or now_ms
    local ok, emit_err = pcall(waflog.emit, {
        websiteId = config.get_site_id(),
        ruleId = rule and rule.id or "",
        ruleName = rule and rule.name or "",
        layer = layer,
        attackType = attack_type or "",
        action = action,
        method = ngx.req.get_method(),
        path = ngx.var.uri or "",
        query = config.sanitize_log_value(ngx.var.query_string),
        ip = client_ip(),
        userAgent = config.sanitize_log_value(ngx.var.http_user_agent),
        detail = config.sanitize_log_value(detail),
        requestBody = config.sanitize_log_value(body),
        durationMs = math.floor((now_ms - request_start_ms) * 100) / 100,
    })
    if not ok then
        local now = ngx.now()
        if now - last_log_error >= 60 then
            last_log_error = now
            ngx.log(ngx.ERR, "[waf] log_event failed (request continues): ", tostring(emit_err))
        end
    end
end

-- ============ 请求体采集 ============
--
-- 修复三类实际绕过（均已在真实 OpenResty 复现）：
--   1. Transfer-Encoding: chunked 没有 Content-Length → 旧逻辑 cl==0 直接跳过；
--   2. body 大于内存缓冲落临时文件 → get_body_data() 为 nil，旧逻辑从不看
--      get_body_file()；
--   3. body > BODY_LIMIT 时旧逻辑整段跳过，而文档承诺的是"抽样检测"。
-- 现在：只要方法可能有 body 且类型可解析，就读取并把前 BODY_LIMIT 字节送检。
local NON_BODY_METHODS = {GET = true, HEAD = true, OPTIONS = true, CONNECT = true, TRACE = true}

-- 明确的二进制大对象类型不做语义扫描（读了也不会命中，反而浪费 CPU）；
-- 其余类型（含空 Content-Type、text/plain、xml、自定义 JSON 类型）都要扫。
local BINARY_CT_PREFIXES = {
    "image/", "video/", "audio/", "font/", "application/octet-stream",
    "application/zip", "application/pdf", "application/x-gzip", "application/gzip",
}

local function body_may_contain_text(ct)
    local lc = string.lower(ct or "")
    if lc == "" then return true end
    for i = 1, #BINARY_CT_PREFIXES do
        if lc:find(BINARY_CT_PREFIXES[i], 1, true) then return false end
    end
    return true
end

-- 读 body：优先内存，落临时文件时读前 limit 字节；chunked 也能拿到。
local function read_body_sample(limit)
    local ok = pcall(ngx.req.read_body)
    if not ok then return nil end
    local data = ngx.req.get_body_data()
    if data then
        if #data > limit then return data:sub(1, limit) end
        return data
    end
    local file = ngx.req.get_body_file()
    if not file then return nil end
    local f = io.open(file, "rb")
    if not f then return nil end
    local sample = f:read(limit) or ""
    f:close()
    if sample == "" then return nil end
    return sample
end

-- JSON body：先解码再逐字符串检测，避免 {"q":"\u003cscript\u003e"} 这类
-- 被 JSON 解码后才成型的 payload 漏检。解码失败则回退原文检测。
local function inspect_json_sample(body, uri)
    local data = config.json_decode(body)
    if type(data) ~= "table" then return nil end
    local nodes = 0
    local function walk(v, depth)
        if nodes > 512 or depth > 8 then return nil end
        nodes = nodes + 1
        if type(v) == "string" then
            if #v > 0 and #v <= 16384 then
                return semantic.inspect(v, uri)
            end
            return nil
        end
        if type(v) ~= "table" then return nil end
        for k, item in pairs(v) do
            if type(k) == "string" and #k <= 256 then
                local hk = semantic.inspect(k, uri)
                if hk then return hk end
            end
            local h = walk(item, depth + 1)
            if h then return h end
        end
        return nil
    end
    return walk(data, 1)
end

-- multipart 的文件区是二进制。整段送语义引擎时 detect_lfi 会把 JPEG/PNG 里
-- 必然存在的 \0 与 0x01-0x08 / 0x0e-0x1f 控制字节当成「空字节路径截断」，
-- 任何正常图片上传都 100% 被判 lfi（2026-11-05 实测）。
--
-- 这里只把每个 part 的头部（含 Content-Disposition / filename）与普通表单
-- 字段的值交给语义引擎；文件内容由 detect_upload 单独检查危险扩展名与
-- 可执行魔数。载荷藏在字段名/普通字段值里仍会被扫到，不构成绕过。
-- boundary 解析失败时退回整段扫描（宁可误报也不漏检）。
--
-- part 头部是 HTTP 结构语法，不是用户输入。整行（或只剥赋值外壳）送检都会
-- 人为制造攻击语法，已实测两类误报：
--   1. 两个 name="..." 的引号 + 等号，叠加字段值里的独立单词 and/or，
--      凑中 detect_sqli 的「引号计数 >= 2 + 等号关系」（"Tom and Jerry" 等）；
--   2. 剥成裸值后若还留着 "Content-Disposition: form-data;"，字段名恰好是
--      id / ls / cat / env / set / who 这类命令名时，"; id" 会被
--      detect_rce 的 meta_then_cmd 判成命令注入 —— 字段名 id 极常见。
-- 因此只提取各 key="value" 的**裸值**送检（name / filename / charset 都覆盖）：
-- 字段名、文件名里藏的 payload 照样扫得到，但不再带上分号、引号和等号。
local function strip_header_assign(head)
    -- 按 ; 切分后逐段剥掉 key= 赋值外壳，只把「值」拼进送检文本。
    -- 与旧实现的差别（2026-11-13 双路独立实测）：
    --   1. name=evil 这种 RFC 7578 允许的**无引号**字段名不再被丢成空串；
    --   2. name="a" OR "1"="1 这种值内带引号的攻击载荷不再被 [^"]* 截断。
    -- 分号、等号、结构前缀一律不带入，避免重新制造 "; id" RCE 与
    -- 两对引号 + 等号的 SQLi 误报。最外层成对引号剥掉，值内的原样保留。
    local vals = {}
    local function add_seg(seg)
        -- 结构前缀按小写比对后再按下标裁掉，保留值本身的大小写
        -- （head 里是 "Content-Disposition"，直接 gsub 小写模式会匹配不到）。
        local value = seg
        local _, e1 = seg:lower():find("^%s*content%-disposition%s*:%s*")
        if e1 then value = value:sub(e1 + 1) end
        local _, e2 = value:lower():find("^%s*form%-data%s*")
        if e2 then value = value:sub(e2 + 1) end
        value = value:gsub("^%s*[%w%-_]+%s*=%s*", ""):gsub("^%s+", ""):gsub("%s+$", "")
        local first, last = value:sub(1, 1), value:sub(-1)
        if #value >= 2 and ((first == '"' and last == '"') or (first == "'" and last == "'")) then
            value = value:sub(2, -2)
        end
        if value ~= "" and value:lower() ~= "form-data" then vals[#vals + 1] = value end
    end
    -- 只在「引号外」的分号处切段。值里的分号（name=";id"、
    -- filename="x;id.php"）是 payload 本身，当结构分隔符丢掉会让字段名里的
    -- 命令注入漏检（2026-11-13 攻击对照 MP03 实测）。
    local start, quoted = 1, nil
    for i = 1, #head do
        local ch = head:sub(i, i)
        if quoted then
            if ch == quoted then quoted = nil end
        elseif ch == '"' or ch == "'" then
            quoted = ch
        elseif ch == ";" then
            add_seg(head:sub(start, i - 1))
            start = i + 1
        end
    end
    add_seg(head:sub(start))
    return table.concat(vals, " ")
end

local function multipart_text_parts(body)
    local boundary = body:match("^%-%-([^\r\n]+)")
    if not boundary or boundary == "" then return body end
    local marker = "--" .. boundary
    local parts, pos = {}, 1
    while true do
        local _, e1 = body:find(marker, pos, true)
        if not e1 then break end
        local s2 = body:find(marker, e1 + 1, true)
        local stop = s2 and (s2 - 1) or #body
        local seg = body:sub(e1 + 1, stop)
        local crlf = seg:find("\r\n\r\n", 1, true)
        local lf = crlf or seg:find("\n\n", 1, true)
        local sep_len = crlf and 4 or 2
        local head = lf and seg:sub(1, lf - 1) or seg
        parts[#parts + 1] = strip_header_assign(head)
        if lf then
            local content = seg:sub(lf + sep_len)
            -- 普通表单字段必扫；文件区只在「确实是文本」时才扫，
            -- 二进制（JPEG/PNG 里必然存在的 \0 与控制字节）整段排除。
            -- 保留文本文件区可避免「把 payload 伪装成上传文件」的绕过。
            if not head:lower():find("filename%s*=") or not content:find("[%z\1-\8\14-\31]") then
                parts[#parts + 1] = content
            end
        end
        if not s2 then break end
        pos = s2
    end
    return #parts > 0 and table.concat(parts, "\r\n") or ""
end

local function detect_request(start_ms)
    -- URI 检测（含规范化后的路径穿越检测）
    local uri = ngx.var.request_uri or ""
    local hit = semantic.inspect(uri, uri)
    if hit then
        return hit.type, hit.value
    end
    -- 参数检测：GET args
    local ok, params = pcall(ngx.req.get_uri_args, 100)
    if ok and params then
        for k, vs in pairs(params) do
            local vals = type(vs) == "table" and vs or {vs}
            for _, v in ipairs(vals) do
                if type(v) == "string" then
                    -- 带上参数名：SSRF 只有 URL 类参数才做内网段判定（见 semantic.lua）
                    local h = semantic.inspect(v, uri, {param = k})
                    if h then
                        return h.type, k .. "=" .. v
                    end
                end
            end
        end
    end
    -- 请求体：不再依赖 Content-Length（chunked 无 CL），也不再因落盘/超阈值整段跳过。
    local method = ngx.req.get_method()
    if not NON_BODY_METHODS[method] then
        local ct = ngx.var.content_type or ""
        if body_may_contain_text(ct) then
            local body = read_body_sample(config.BODY_LIMIT)
            if body then
                local lc = string.lower(ct)
                local is_multipart = lc:find("multipart", 1, true)
                if is_multipart and semantic.detect_upload(body) then
                    return "upload", "dangerous file upload", body
                end
                local h
                if is_multipart then
                    -- 文件区是二进制，只把头部与普通字段值送语义引擎。
                    h = semantic.inspect(multipart_text_parts(body), uri)
                else
                    if lc:find("json", 1, true) then
                        h = inspect_json_sample(body, uri)
                    end
                    h = h or semantic.inspect(body, uri)
                end
                if h then
                    return h.type, h.value, body
                end
            end
        end
    end
    return nil
end

-- ============ 请求头语义检测 ============
--
-- 旧实现只检查 23 个固定头名 + get_headers(100)，直接造成两类绕过：
--   · Cookie / User-Agent / 任意 X-Foo 里的 Log4Shell、XSS、SQLi 不检测；
--   · 第 101 个之后的请求头不检测。
-- 现在：get_headers(0) 取全部头；跳过结构性/传输头；每个值先做便宜的字节预筛，
-- 只有可能携带攻击语法时才调用语义引擎，避免给所有正常请求增加成本。
local SKIP_HEADERS = {
    host = true, content_length = true, connection = true, content_type = true,
    transfer_encoding = true, accept_encoding = true, keep_alive = true,
    proxy_connection = true, upgrade = true, te = true,
}
local HEADER_VALUE_LIMIT = 8192

-- 归一化头名：X-Forwarded-For -> x_forwarded_for
local function norm_header(k)
    return (string.lower(string.gsub(k, "%-", "_")))
end

-- 便宜的字节预筛：大多数正常头值不含攻击语法，直接跳过语义引擎。
local function header_needs_scan(v)
    if v:find("[<>;'\"`$|\\{}%%]") then return true end
    if v:find("=", 1, true) then return true end         -- cookie / 参数式头值
    if v:find("%%") then return true end                 -- 可能是编码后的 payload
    if v:find("..", 1, true) then return true end         -- 路径穿越
    if v:find("://", 1, true) then return true end
    local l = v:lower()
    if l:find("jndi", 1, true) or l:find("ldap", 1, true) then return true end
    if l:find("script", 1, true) or l:find("alert", 1, true) then return true end
    if l:find("select", 1, true) or l:find("union", 1, true) then return true end
    if l:find("sleep", 1, true) or l:find("waitfor", 1, true) then return true end
    if l:find("/etc/", 1, true) or l:find("shell", 1, true) then return true end
    return false
end

-- 单个头值的语义检测。返回命中类型或 nil。
-- 用 pcall 兜住不可预见的输入形态（头值可能是 table 表示多值）。
local function inspect_header(k, v)
    if type(v) == "table" then
        for _, item in ipairs(v) do
            local hit = inspect_header(k, item)
            if hit then return hit end
        end
        return nil
    end
    if type(v) ~= "string" or v == "" or #v > HEADER_VALUE_LIMIT then
        return nil
    end
    if not header_needs_scan(v) then
        return nil
    end
    -- 头部不是服务端要请求的地址：SSRF 不参与头部判定，
    -- 否则内网站点访问时浏览器回带的 Referer（http://10.x.x.x:port/）会被当成攻击。
    local ok, res = pcall(semantic.inspect, v, nil, {header = k})
    if not ok or not res then
        return nil
    end
    return res.type .. " in header:" .. k
end

local function inspect_headers()
    -- 0 = 不截断。旧实现传 100，第 101 个之后的头完全不检测。
    local headers = ngx.req.get_headers(0)
    if not headers then return nil end
    for k, v in pairs(headers) do
        local nk = norm_header(k)
        if not SKIP_HEADERS[nk] then
            local hit = inspect_header(k, v)
            if hit then return hit end
        end
    end
    return nil
end

-- ============ 主流程 ============
local function access_main()
    -- Request timing is read only when an event is actually logged. Calling
    -- ngx.now() for every clean request is measurable at high QPS.
    local start_ms = nil

    -- The directive stays installed after first enablement. Daily enable/disable is
    -- a rules.json data-plane switch, so toggling one site needs no nginx reload.
    -- Do not wrap the complete hot path in pcall: LuaJIT cannot compile across
    -- that boundary. Individual parsers still validate untrusted data.
    if not rules_started then
        rules.start_refresh()
        rules_started = true
    end
    local state = rules.get_site_state_cached(ngx.var.waf_site_id)
    if not state then
        -- 文件不存在 = 站点尚未导出，正常放行；文件存在但读不了/坏了 = fail-closed。
        if rules.load_failure() then
            return waf_unavailable_page()
        end
        return
    end
    if state.site and state.site.enabled == false then
        return
    end

    -- 站点配置在整条流水线里都要用（拦截页渲染、维护模式、observe 降级），
    -- 在这里取一次。enabled==false 已在上面 return，所以拿到 site 一定非空。
    local site_cfg = state.site

    -- 把「被关闭的语义检测器」灌进检测引擎。
    -- 每次请求都灌：rules.json 本身有 5 秒 TTL 缓存，这里读的是缓存里的值，
    -- 成本只是一次字段读取 + 可能的 set 构建，不是 JSON 解析。
    --
    -- 注意顺序：必须在任何 semantic 调用之前。
    semantic.set_disabled_detectors(site_cfg and site_cfg.disabled_detectors)
    -- 强度分档。空/nil 由 setter 归一到 balanced。
    semantic.set_level(site_cfg and site_cfg.semantic_level)

    -- 维护模式：挡住全部流量，状态码 503。
    -- 放在所有检测之前 —— 维护期间不该再产生任何攻击日志，
    -- 也没有必要付出检测开销。
    if site_cfg and site_cfg.mode == "maintenance" then
        return maintenance_page(site_cfg.blockPage)
    end

    -- 1. 名单引擎
    -- inspect_only 为真表示"本请求已加白但仍检测"：
    -- 后续所有拦截动作降级为仅记录，不再真的拒绝。
    local inspect_only = false
    -- semantic_observe / bot_observe：对应层的强度是 observe 档。
    -- 与 inspect_only 分开而不是复用同一个标志 ——
    -- 两者的来源不同（一个是用户配的层强度，一个是白名单开关），
    -- 混用一个标志会让"关了观察档但白名单仍降级"这类组合难以推理。
    local semantic_observe = site_cfg and site_cfg.semantic_level == "observe"
    local bot_observe = site_cfg and site_cfg.bot and site_cfg.bot.level == "observe"
    local res
    if rules.has_rules(state) then
        res = rules.check(state)
    end
    if res then
        if res.action == "allow" then
            if res.keep_inspecting then
                -- 「加白仍检测」：放行但继续跑后面的检测链。
                -- 与普通白名单的区别是这里不 return —— 后续任何拦截动作
                -- 都会因为 inspect_only 为真而降级成"只记日志"。
                inspect_only = true
                log_event("log", "rules", "whitelist", res.rule,
                    "hit whitelist rule, keep inspecting", start_ms)
                -- 同层若还命中了黑名单，把它记下来。
                -- rules.check 会把 deny 一并带出（res.deny_hit）；不记的话
                -- 用户只看到"命中白名单"，完全不知道自己的黑名单其实也命中了 ——
                -- 而"看见"正是这个开关的全部价值。
                if res.deny_hit and res.deny_hit.rule then
                    log_event("deny", "rules", "blacklist", res.deny_hit.rule,
                        "hit blacklist rule but whitelisted with keep-inspecting", start_ms)
                end
            else
                return -- 白名单：直接放行，跳过所有检测
            end
        elseif res.action == "deny" then
            log_event("deny", "rules", "blacklist", res.rule, "hit blacklist rule", start_ms)
            if not inspect_only then return deny(site_cfg) end
        elseif res.action == "challenge" then
            -- 已通过挑战的请求不再重复下发挑战页：规则层不看 cookie，若每次都
            -- respond()，浏览器会「命中规则 → 挑战页 → reload → 再命中」无限循环，
            -- 页面永远在闪。通过后继续走后续检测模块。
            if challenge.passed() then
                log_event("log", "rules", "blacklist", res.rule,
                    "challenge rule hit (already passed)", start_ms)
            else
                log_event("challenge", "rules", "blacklist", res.rule, "hit challenge rule", start_ms)
                if not inspect_only then return challenge.respond() end
            end
        elseif res.action == "redirect" then
            local target = res.rule and res.rule.redirect_url or ""
            -- 日志 action 记为 deny：统计口径里它是「已拦截」，
            -- 具体处置方式写进 detail，避免新增口径导致旧统计失真。
            log_event("deny", "rules", "blacklist", res.rule,
                "redirect to " .. tostring(target), start_ms)
            if not inspect_only then return redirect_to(site_cfg, target) end
        elseif res.action == "log" then
            log_event("log", "rules", "blacklist", res.rule, "hit monitor rule", start_ms)
            -- 仅记录，不拦截
        end
    end

    -- 1.5 订阅 IP 黑名单
    --
    -- 位置关键：排在名单引擎之后 —— 用户的 allow 规则一旦命中就已在上面
    -- return 了，订阅名单永远看不到它。这是误伤用户的唯一自救通道，
    -- 顺序颠倒等于把它堵死。
    --
    -- 必须读 ipListEnabled 开关：关闭订阅后要完全跳过这一段，
    -- 否则「关闭」只是界面上的摆设，用户关了却照拦。
    --
    -- 名单未下载 / 解析失败时 in_list 返回 false（不拦截），而不是报错：
    -- 没有名单只是不拦这一层，不能因此打挂站点。
    if state.global_iplist_enabled then
    local in_blacklist = iplist.in_list(client_ip())
    if in_blacklist then
        log_event("deny", "subscription", "ip_blacklist", nil, "source ip in subscription blocklist", start_ms)
        -- 这一层刻意不受 inspect_only 影响。
        --
        -- 订阅名单是用户改不了的外部数据源（自动更新），用户唯一的自救手段
        -- 就是往自己的白名单里加IP。若 inspect_only 能把它降级成"只记日志"，
        -- 误伤就变成既无法规避、也看不见自己被拦的死局 —— 比直接拦截更糟。
        --
        -- 语义/CC/bot 这类层不同：它们的开关就在用户面板上，随时能调。
        return deny(site_cfg, "ip_blacklist")
    end
    end

    -- 2. 机器人识别（善意 bot 放行等同白名单；扫描器指纹拦截）
    --
    -- 扫描器指纹默认就拦，不受 bot 开关控制。理由：
    --   · sqlmap / nikto / Burp / Nessus 的 UA 是明确的攻击工具标识，
    --     正常访客不会用它们访问站点，拦它没有任何误伤风险；
    --   · 它是 panel 上一个独立开关（waf_options.bot_enabled），一旦用户没开，
    --     扫描器防护就整体消失 —— 而这恰恰是最该默认生效的一层。
    -- 善意 bot 的"放行"仍然受 allowGoodBots 控制：那关系到搜索引擎收录，
    -- 误伤代价真实存在，不能默认放行。
    local bot_conf = state.site and state.site.bot
    if bot_conf then
        local bot_verdict = bot.check(bot_conf)
        if bot_verdict == "good" then
            return -- 善意 bot 直接放行，跳过检测
        elseif bot_verdict == "bad" then
            log_event("deny", "bot", "scanner", nil, "blocked scanner user-agent", start_ms)
            if not inspect_only and not bot_observe then return deny(site_cfg) end
        end
    else
        -- 未配置 bot：仍拦扫描器 UA，只是不放行任何"善意 bot"
        local kind = bot.classify(ngx.var.http_user_agent)
        if kind == "bad" then
            log_event("deny", "bot", "scanner", nil,
                "blocked scanner user-agent (bot module not configured)", start_ms)
            if not inspect_only and not bot_observe then return deny(site_cfg) end
        end
    end

    -- 3. CC 防护
    -- 挑战通过的请求仍然计数，只把阈值放大到 CC_CHALLENGE_RELAX 倍。
    -- 旧实现 `if cc_conf and not challenge.passed()` 会把整段 CC 跳过：
    -- challenge.respond() 无条件签发、有效期一小时，脚本请求一次拿到 cookie
    -- 就能在一小时内无限量请求，CC 防护对任何会存 cookie 的工具完全失效。
    local cc_conf = state.site and state.site.cc
    if cc_conf then
        local challenge_passed = challenge.passed()
        local relax = challenge_passed and CC_CHALLENGE_RELAX or 1
        local verdict = cc.check(cc_conf, relax)
        if verdict == "deny" then
            log_event("deny", "cc", "cc", nil,
                challenge_passed and "rate limit exceeded after challenge" or "rate limit exceeded", start_ms)
            if not inspect_only then return deny(site_cfg) end
        elseif verdict == "challenge" then
            if challenge_passed then
                -- 已经通过挑战还超限：再下发挑战页会让浏览器 reload 死循环，
                -- 按拦截处理，并把「挑战后仍超限」写进日志便于区分误伤与攻击。
                log_event("deny", "cc", "cc", nil, "rate limit exceeded after challenge", start_ms)
                if not inspect_only then return deny(site_cfg) end
            else
                log_event("challenge", "cc", "cc", nil, "rate limit, issuing js challenge", start_ms)
                if not inspect_only then return challenge.respond() end
            end
        elseif verdict == "log" then
            log_event("log", "cc", "cc", nil, "rate limit (monitor)", start_ms)
        end
    end

    -- 5. 扫描器行为指纹（URI 多样性 / 速率突增）
    local probe_conf = state.site and state.site.probe
    local probe_hit = nil
    if probe_conf then probe_hit = probe.check(probe_conf) end
    if probe_hit then
        log_event("deny", "probe", "scanner", nil, probe_hit, start_ms)
        if not inspect_only then return deny(site_cfg) end
    end

    -- Common static/page GET: after policy checks, inspect the URI once and avoid
    -- allocating the complete header/argument tables when the request has no
    -- query string, body, Content-Length, or Transfer-Encoding.
    --
    -- 注意：这条快速路径只在"确实没有请求头可查"时提前返回。
    -- 原实现无条件 return，导致带自定义头的请求（X-Custom / X-Forwarded-Host 等）
    -- 完全绕过语义检测 —— 攻击者只要把载荷放进 header、把 URL 保持干净即可绕过，
    -- 这正是 waf-detector 报 header 0% UNPROTECTED 的根因。
    -- 现在改为：先扫可注入头，有命中就拦；没命中才允许走快速路径。
    local header_hit = inspect_headers()
    if header_hit then
        log_event("deny", "semantic", "header_injection", nil, header_hit, start_ms)
        -- semantic_observe：观察档命中只记日志不拦。
        if not inspect_only and not semantic_observe then
            return deny(site_cfg, "header_injection")
        end
    end

    -- WebSocket 升级请求：必须放在下面的 GET 快速路径**之前**。
    -- 握手请求是 GET、没有 query string、没有 body，正好会命中
    -- "not query_string and not content_length" 的条件并被直接 return 跳过 ——
    -- 而 WebSocket 应用里握手 URL 带参数是常态（?token=...&room=...）。
    -- 所以这里单独检出升级请求做一次完整检查，不依赖通用流水线。
    if websocket.is_upgrade() then
        local uri = ngx.var.request_uri or ""
        local ws_hit = websocket.inspect_handshake(semantic, uri)
        if ws_hit then
            log_event("deny", "websocket", "websocket_injection", nil, ws_hit, start_ms)
            if not inspect_only then return deny(site_cfg, "websocket_injection") end
        end
    end

    if ngx.req.get_method() == "GET"
        and not ngx.var.query_string
        and not ngx.var.content_length
        and not ngx.var.http_transfer_encoding then
        local uri = ngx.var.request_uri or ""
        local fast_hit = semantic.inspect_uri(uri)
        if fast_hit then
            log_event("deny", "semantic", fast_hit.type, nil, fast_hit.value, start_ms)
            if not inspect_only and not semantic_observe then
                return deny(site_cfg, fast_hit.type)
            end
            -- inspect_only：快速路径已命中并记过一次，直接结束。
            -- 不 return 会继续走到 detect_request()，对同一 URI 再跑一遍
            -- semantic.inspect —— 同一次攻击写 2~3 条日志；而 deny 类日志
            -- 会触发 webhook 通知与上游攻击样本上报，一次攻击被放大成多次轰炸。
            return
        else
            return
        end
    end

    -- 6. HTTP 请求走私检测（在语义检测前，畸形请求不进流水线）
    local smug_hit = smug.detect()
    if smug_hit then
        log_event("deny", "smuggling", "smuggling", nil, smug_hit, start_ms)
        if not inspect_only then return deny(site_cfg) end
    end

    -- 7. 语义检测
    -- 请求头已在快速路径之前扫过（inspect_headers），此处只处理 URI / 参数 / body。
    -- abody 是命中的请求体（仅 POST 命中时有值），要交给日志留证。
    local atype, adetail, abody = detect_request(start_ms)
    if atype then
        log_event("deny", "semantic", atype, nil, adetail, start_ms, abody)
        if not inspect_only and not semantic_observe then
            return deny(site_cfg, atype)
        end
    end
end

-- When loaded through require(), keep the fully constructed engine in
-- package.loaded so LuaJIT can compile the hot function across requests.
-- Direct execution is retained for upgrades where an existing site still
-- points at access.lua until its OpenResty configuration is refreshed.
if ... == "waf.access" then
    return { run = access_main }
end
access_main()
