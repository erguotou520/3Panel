-- CC 防护：基于 lua_shared_dict 的固定窗口计数器
-- 维度：IP（可扩展 IP+URL）；超限后按配置动作处置
-- IPv6 按 /64 前缀聚合（见 iputils.rate_key）；byUri 维度的 URI 走定长哈希分桶。
local _M = {}

local iputils = require("waf.iputils")

-- CC 计数使用独立字典（waf_cc_dict），与日志队列（waf_log_dict）、规则快照
-- （waf_dict）分开。此前三者共用一个 32m 字典：任一功能把字典打满，另外两个
-- 会同时失效。升级后 nginx.conf 尚未补齐字典时退回 waf_dict，保证不中断。
local DICT_NAMES = { "waf_cc_dict", "waf_dict" }

local function get_dict()
    for _, name in ipairs(DICT_NAMES) do
        local d = ngx.shared[name]
        if d then return d, name end
    end
    return nil, nil
end

local WINDOW = 60 -- 秒，固定窗口

-- byUri 维度：URI 用 crc32 取模分桶，而不是整串拼进 key。
-- 旧实现 key 里带完整 URI，唯一 URL 可以无限制造 shared-dict 键，把共享字典
-- 打满 —— 之后 incr 失败。现在 CC 有独立字典且失败时降级为本地计数，
-- 「不同 URI 分开计数」的语义保留，碰撞率 1/256，属于有界近似的可接受代价。
local URI_BUCKETS = 256

-- 取 URI 的定长桶号。生产环境用 ngx.crc32_short；单测 / 非 OpenResty 环境
-- 没有这个 API，退回 iputils.str_hash，保证分桶依然有界且确定性一致。
local function uri_bucket(uri)
    if ngx.crc32_short then
        return ngx.crc32_short(uri) % URI_BUCKETS
    end
    return iputils.str_hash(uri) % URI_BUCKETS
end

-- 共享字典不可用（未声明 / 已满 / incr 异常）时的降级计数。
--
-- 旧行为是直接 return nil —— 计数器一坏，限流就整体失效，攻击者只要把字典
-- 打满就等于拿到了免检权。这里改成每个 worker 维护一份有界本地表，仍按同一
-- 窗口统计，超限照常处置。内存上限固定（FALLBACK_MAX_KEYS），超出时整体重置：
-- 降级计数本就是近似值，优先保证 worker 内存可控，同时不让"字典坏了"等于
-- "完全不限流"。
local FALLBACK_MAX_KEYS = 2048
local fallback_counts = {}
local fallback_size = 0

local function fallback_count(key, window)
    local now = ngx.now()
    local slot = fallback_counts[key]
    if slot and slot.expires > now then
        slot.count = slot.count + 1
        return slot.count
    end
    if not slot then
        if fallback_size >= FALLBACK_MAX_KEYS then
            fallback_counts = {}
            fallback_size = 0
            ngx.log(ngx.WARN, "[waf] cc fallback table full, resetting (degraded counting)")
        end
        fallback_size = fallback_size + 1
    end
    fallback_counts[key] = { count = 1, expires = now + window * 2 }
    return 1
end

-- 低水位时回收过期键。共享 dict 的过期键不会被主动清理，只会在写入时才被
-- 覆盖，长期运行后 free_space 会被历史桶吃掉。只在剩余空间低于 20% 时扫描
-- 有限数量，避免每个请求都付遍历代价。
local function maybe_reclaim(dict)
    local free = dict.free_space and dict:free_space()
    local capacity = dict.capacity and dict:capacity()
    if free and capacity and capacity > 0 and free < capacity * 0.2 then
        if dict.flush_expired then dict:flush_expired(1000) end
        ngx.log(ngx.WARN, "[waf] cc shared dict low free space: ", free, "/", capacity)
    end
end

-- cc_conf: {limit=100, window=60, action="deny"|"challenge"|"log", byUri=true/false}
-- relax_factor: 已通过 JS 挑战的请求使用的阈值放大倍数（默认 1 = 不放大）。
--   挑战 cookie 只应「降低惩罚」而不是「免检」：旧实现直接在 access.lua 里
--   用 `not challenge.passed()` 整体跳过 CC，脚本请求一次拿到 cookie 就能
--   免检一小时。这里把计数保留下来，只把阈值放大。
-- 返回 nil（未超限）或 "deny"/"challenge"/"log"
-- 注意：ngx.shared 只接受 string/number/boolean，计数器必须 JSON 序列化后存储
function _M.check(cc_conf, relax_factor)
    if not cc_conf or not cc_conf.limit or cc_conf.limit <= 0 then
        return nil
    end
    local limit = cc_conf.limit
    if relax_factor and relax_factor > 1 then
        limit = math.floor(limit * relax_factor)
        if limit < cc_conf.limit then limit = cc_conf.limit end
    end
    local dict, dict_name = get_dict()
    if not dict then
        -- 字典完全没声明（配置缺失）：仍用 worker 本地计数，不让限流静默消失。
        ngx.log(ngx.ERR, "[waf] no shared dict for cc (waf_cc_dict/waf_dict missing), ",
            "using per-worker fallback counter")
    end
    local ip = ngx.var.remote_addr or ""
    if ip == "" then
        return nil
    end
    -- IPv6 折叠到 /64 前缀，否则同一 /64 内换地址即可绕过计数（见 iputils.rate_key）
    local rate_key = iputils.rate_key(ip)
    if not rate_key then
        return nil
    end
    local window = cc_conf.window and cc_conf.window > 0 and cc_conf.window or WINDOW
    local now = math.floor(ngx.now())
    local bucket = math.floor(now / window)
    local key = "cc:" .. rate_key .. ":" .. bucket
    if cc_conf.byUri then
        key = key .. ":" .. uri_bucket(ngx.var.uri or "")
    end
    -- The bucket is part of the key, so an atomic shared-dict increment avoids
    -- JSON decode/encode on every request. init_ttl bounds stale buckets.
    local count, err
    if dict then
        maybe_reclaim(dict)
        count, err = dict:incr(key, 1, 0, window * 2)
    end
    if not count then
        -- 共享字典不可用（满 / 未声明 / incr 异常）：降级为 worker 本地有界计数，
        -- 而不是直接放行。旧实现 return nil 等于「字典一坏就完全不限流」。
        ngx.log(ngx.ERR, "[waf] cc counter unavailable on dict ", tostring(dict_name),
            ": ", tostring(err), "; using per-worker fallback counter")
        count = fallback_count(key, window)
    end
    if count > limit then
        return cc_conf.action or "deny"
    end
    return nil
end

-- 启动自检：cc 计数器依赖 lua_shared_dict（优先 waf_cc_dict，退回 waf_dict）。
--
-- 字典若被注释掉或改名，check() 会每个请求打一条 ERR，且降级为 worker 本地
-- 计数（跨 worker 不聚合）—— 面板上的限流阈值会明显偏松。nginx 的 error_log
-- 在默认配置下是 notice 级别，逐请求 ERR 容易被淹没。这里在 worker 初始化
-- 阶段一次性把结论写进日志，让降级状态可被定位。
function _M.selfcheck()
    local dict, dict_name = get_dict()
    if not dict then
        ngx.log(ngx.ERR, "[waf] CC selfcheck: no shared dict declared ",
            "(waf_cc_dict / waf_dict); rate limiting will run in degraded per-worker mode")
        return false
    end
    local probe_key = "cc:selfcheck"
    local count, err = dict:incr(probe_key, 1, 0, 60)
    if not count then
        ngx.log(ngx.ERR, "[waf] CC selfcheck FAILED: dict ", dict_name,
            " incr error: ", tostring(err), "; requests will use the per-worker fallback")
        return false
    end
    ngx.log(ngx.NOTICE, "[waf] CC selfcheck ok: shared dict '", dict_name, "' usable")
    return true
end

return _M
