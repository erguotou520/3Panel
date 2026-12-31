package client

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/3panel-dev/3panel/agent/global"
)

// tokenRequestTimeout 是令牌刷新请求的整体超时。
// 令牌刷新是短小的 JSON 交换，30s 足以覆盖跨境网络抖动；
// 超时返回错误而非无限挂起，避免 cron/API 调用方协程永久阻塞。
const tokenRequestTimeout = 30 * time.Second

type deadlineTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t deadlineTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req.Clone(t.ctx))
}

// newBoundedHTTPTransport 返回带连接与响应头超时的传输层：
// 零值 &http.Transport{} 缺失 TLS 握手与响应头超时，服务端建连后
// 长时间不响应会把调用方永久挂住。响应体读取不设限，大文件传输不受影响。
func newBoundedHTTPTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = dialer.DialContext
	transport.TLSHandshakeTimeout = 15 * time.Second
	transport.ResponseHeaderTimeout = 30 * time.Second
	return transport
}

// newBoundedHTTPClient 返回带连接与响应头超时的客户端：
// 零值 &http.Client{} 仅继承默认传输层的拨号/握手超时，服务端建连后
// 长时间不响应会把调用方永久挂住。响应体读取不设限，大文件传输不受影响。
func newBoundedHTTPClient() *http.Client {
	return &http.Client{Transport: newBoundedHTTPTransport()}
}

func loadParamFromVars(key string, vars map[string]interface{}) string {
	if _, ok := vars[key]; !ok {
		if key != "bucket" && key != "port" && key != "authMode" && key != "passPhrase" {
			global.LOG.Errorf("load param %s from vars failed, err: not exist!", key)
		}
		return ""
	}

	return fmt.Sprintf("%v", vars[key])
}
