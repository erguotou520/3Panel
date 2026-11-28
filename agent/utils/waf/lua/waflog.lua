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

local schedule_flush

local function flush(premature, path)
    if premature then return end
    local dict = ngx.shared.waf_dict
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
            ngx_log(ERR, "[waf] cannot open log file: ", path)
            ngx.timer.at(1, flush, path)
            return
        end
        local ok_write, write_err = f:write(table.concat(lines, "\n"), "\n")
        local ok_close, close_err = f:close()
        -- 写盘（含 close 时的 flush）失败：不删任何队列项、不推进游标，
        -- 下一轮从同一 cursor 整批重跑，事件不会静默丢失。
        -- at-least-once：失败前可能已写入部分行，重试会重复写，
        -- 由 agent 入库侧容忍（本轮不引入去重 / 独立队列 dict）。
        if not ok_write or not ok_close then
            dict:delete(SCHEDULED_KEY)
            ngx_log(ERR, "[waf] write waf events failed, will retry: ",
                tostring(write_err or close_err))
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
    local dict = ngx.shared.waf_dict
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
    local dict = ngx.shared.waf_dict
    local seq, err = dict:incr(SEQ_KEY, 1, 0)
    if not seq then
        ngx_log(ERR, "[waf] cannot allocate log queue sequence: ", err)
        return false
    end
    local ok, set_err = dict:set(QUEUE_PREFIX .. seq, line, 60)
    if not ok then
        -- seq 已占用，该位置成为永久空洞（seq 单调、不复用）；事件在此
        -- 丢弃且 emit 返回 false。flush 会跳过空洞、只提交确有内容的 seq，
        -- 不会因空洞丢事件，也不会卡住管道（见 flush 内说明）。
        ngx_log(ERR, "[waf] cannot enqueue log event: ", set_err)
        return false
    end
    return schedule_flush(config.get_log_path())
end

return _M
