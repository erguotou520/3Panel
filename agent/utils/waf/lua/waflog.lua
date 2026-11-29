-- 日志管道：事件写入本地缓冲文件（按行 JSON），由 agent 后台批量入库
-- worker 不直连 DB；写文件失败不影响请求
local config = require("waf.config")
local _M = {}

local ngx_log = ngx.log
local ERR = ngx.ERR
local QUEUE_PREFIX = "waf:log:"
local SEQ_KEY = QUEUE_PREFIX .. "seq"
local CURSOR_KEY = QUEUE_PREFIX .. "cursor"
local SCHEDULED_KEY = QUEUE_PREFIX .. "scheduled"
local BATCH_SIZE = 500

-- 日志队列使用独立字典（waf_log_dict）：与 CC 计数、规则快照分开。
-- 此前三者共用一个 32m 字典，攻击日志暴涨会把字典打满，连带让限流与规则
-- 快照读取一起失效。
local DICT_NAMES = { "waf_log_dict", "waf_dict" }

local function get_dict()
    for _, name in ipairs(DICT_NAMES) do
        local d = ngx.shared[name]
        if d then return d, name end
    end
    return nil, nil
end

-- 降级日志限频：字典坏掉时每个事件都打一条 ERR，会在攻击高峰把 error_log
-- 写爆（与 cc.lua 的降级日志保持同一策略，60 秒最多一条）。
local last_degraded_log = 0
local function degraded_log(msg)
    local now = ngx.now()
    if now - last_degraded_log < 60 then return end
    last_degraded_log = now
    ngx_log(ERR, msg)
end

-- 队列不可用时的兜底：直接追加到事件文件。
-- 请求路径上做一次 IO 只在降级状态发生（字典未声明 / 已满 / 分配失败），
-- 换来的是事件不再静默丢失 —— 旧实现在这些分支直接 return false，日志就
-- 永久消失了。
local function append_direct(line)
    local path = config.get_log_path()
    local f, err = io.open(path, "a")
    if not f then
        degraded_log("[waf] log queue unavailable and cannot open " .. path .. ": " .. tostring(err))
        return false
    end
    -- 无缓冲 + 一次写出「整行 + 换行」：让一条事件尽量只对应一次 write(2)。
    -- 多 worker 并发 append 时，stdio 缓冲会把长行拆成多次写，可能把一行 JSON
    -- 从中间截断；Go 侧按行解析时半行会被 json.Unmarshal 失败后丢弃。
    if f.setvbuf then f:setvbuf("no") end
    local ok, write_err = f:write(line .. "\n")
    local close_ok, close_err = f:close()
    if not ok then
        degraded_log("[waf] direct log append failed: " .. tostring(write_err))
        return false
    end
    -- close 会 flush 尾部数据，这里失败等于最后一条没落盘。
    if not close_ok then
        degraded_log("[waf] direct log append close failed: " .. tostring(close_err))
        return false
    end
    return true
end

-- 剩余空间低于 20% 时回收过期键（过期键不会主动释放，只会在写入时覆盖）。
-- flush_expired 会持字典锁扫描上千键，用 add 做 2 秒一次的互斥，避免在
-- 请求路径上反复全表扫描。
local RECLAIM_KEY = "waf:log:reclaim"
local RECLAIM_INTERVAL = 2

local function maybe_reclaim(dict)
    if not (dict.free_space and dict.capacity and dict.add) then return end
    local free = dict:free_space()
    local capacity = dict:capacity()
    if not (free and capacity and capacity > 0 and free < capacity * 0.2) then
        return
    end
    if not dict:add(RECLAIM_KEY, true, RECLAIM_INTERVAL) then return end
    if dict.flush_expired then dict:flush_expired(1000) end
    degraded_log("[waf] log queue dict low free space: " .. tostring(free) .. "/" .. tostring(capacity))
end

local schedule_flush

local function flush(premature, path)
    if premature then return end
    local dict = get_dict()
    if not dict then return end
    local cursor = tonumber(dict:get(CURSOR_KEY)) or 0
    local last = tonumber(dict:get(SEQ_KEY)) or 0
    local stop = math.min(last, cursor + BATCH_SIZE)
    local lines, seqs = {}, {}
    for i = cursor + 1, stop do
        local line = dict:get(QUEUE_PREFIX .. i)
        -- emit 里 seq 已分配但 dict:set 失败会留下「空洞」（该 seq 无事件）。
        -- seq 单调递增且不会被复用，空洞里本就没有任何事件，跳过它是安全的；
        -- 真正会丢事件的是「写盘失败却照删队列 / 照推游标」，见下方。
        -- 只把确实读到内容的 seq 记录下来，提交时也只删这些 seq。
        if line then
            lines[#lines + 1] = line
            seqs[#seqs + 1] = i
        end
    end
    if #lines > 0 then
        local f = io.open(path, "a")
        if not f then
            dict:delete(SCHEDULED_KEY)
            degraded_log("[waf] cannot open log file: " .. path)
            ngx.timer.at(1, flush, path)
            return
        end
        -- 与 append_direct 一样无缓冲、一次写出整批：避免 stdio 把长行拆成
        -- 多次 write 后与降级直写路径交错，产生半行 JSON。
        -- 测试环境可能注入不带 setvbuf 的 io.open stub，做存在性检查。
        if f.setvbuf then f:setvbuf("no") end
        local ok_write, write_err = f:write(table.concat(lines, "\n") .. "\n")
        local ok_close, close_err = f:close()
        -- 写盘（含 close 时的 flush）失败：不删任何队列项、不推进游标，
        -- 下一轮从同一 cursor 整批重跑，事件不会静默丢失。
        -- at-least-once：失败前可能已写入部分行，重试会重复写，
        -- 由 agent 入库侧容忍（本轮不引入去重 / 独立队列 dict）。
        if not ok_write or not ok_close then
            dict:delete(SCHEDULED_KEY)
            degraded_log("[waf] write waf events failed, will retry: "
                .. tostring(write_err or close_err))
            ngx.timer.at(1, flush, path)
            return
        end
    end
    -- 只有整批成功落盘，才删除队列项并推进游标；空洞 seq 随之越过
    --（无事件可丢），不会卡住管道。
    for _, i in ipairs(seqs) do
        dict:delete(QUEUE_PREFIX .. i)
    end
    dict:set(CURSOR_KEY, stop)
    dict:delete(SCHEDULED_KEY)
    if (tonumber(dict:get(SEQ_KEY)) or 0) > stop then
        schedule_flush(path)
    end
end

schedule_flush = function(path)
    local dict = get_dict()
    if not dict then return false end
    if dict:add(SCHEDULED_KEY, true, 5) then
        local ok, err = ngx.timer.at(0.05, flush, path)
        if not ok then
            dict:delete(SCHEDULED_KEY)
            ngx_log(ERR, "[waf] cannot schedule log flush: ", err)
            return false
        end
    end
    return true
end

-- event: {websiteId, websiteName, ruleId, ruleName, layer, attackType, action,
--         method, path, query, ip, userAgent, detail, requestBody, durationMs}
function _M.emit(event)
    event.time = ngx.time()
    local line = config.json_encode(event)
    if not line then
        return false
    end
    local dict, dict_name = get_dict()
    if not dict then
        degraded_log("[waf] no shared dict for log queue (waf_log_dict/waf_dict missing), "
            .. "writing event directly")
        return append_direct(line)
    end
    maybe_reclaim(dict)
    local seq, err = dict:incr(SEQ_KEY, 1, 0)
    if not seq then
        -- 队列满或字典异常：直接落盘，避免事件静默丢失。
        degraded_log("[waf] cannot allocate log queue sequence on " .. tostring(dict_name)
            .. ": " .. tostring(err) .. "; writing event directly")
        return append_direct(line)
    end
    local ok, set_err = dict:set(QUEUE_PREFIX .. seq, line, 60)
    if not ok then
        -- seq 已占用，该位置成为永久空洞（seq 单调、不复用）。事件改为直接
        -- 落盘，不再丢弃；flush 会跳过空洞、只提交确有内容的 seq。
        degraded_log("[waf] cannot enqueue log event on " .. tostring(dict_name) .. ": "
            .. tostring(set_err) .. "; writing event directly")
        return append_direct(line)
    end
    return schedule_flush(config.get_log_path())
end

return _M
