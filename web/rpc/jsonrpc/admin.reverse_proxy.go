package jsonrpc

import (
	"context"
	"strings"

	"github.com/nuomiiiii/lite/database/auditlog"
	rpstore "github.com/nuomiiiii/lite/database/reverseproxy"
	"github.com/nuomiiiii/lite/pkg/rpc"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils"
	"github.com/nuomiiiii/lite/web/reverseproxy"
)

func init() {
	reg("getReverseProxy", adminGetReverseProxy, "Get per-node reverse proxy state")
	reg("precheckReverseProxy", adminPrecheckReverseProxy, "Precheck reverse proxy engines and ports")
	reg("installReverseProxy", adminInstallReverseProxy, "Install chosen reverse proxy engine if missing")
	reg("saveReverseProxy", adminSaveReverseProxy, "Save and apply per-node reverse proxy config")
}

func adminGetReverseProxy(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if err := denyAPIKey(ctx); err != nil {
		return nil, err
	}
	var params struct {
		UUID string `json:"uuid"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	client, rpcErr := loadFirewallClient(params.UUID)
	if rpcErr != nil {
		return nil, rpcErr
	}
	view, err := reverseproxy.View(client)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return view, nil
}

func adminPrecheckReverseProxy(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if err := denyAPIKey(ctx); err != nil {
		return nil, err
	}
	var params struct {
		UUID string `json:"uuid"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	client, rpcErr := loadFirewallClient(params.UUID)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if reason := reverseproxy.UnavailableReason(client); reason != "" {
		view, err := reverseproxy.View(client)
		if err != nil {
			return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
		}
		return view, nil
	}
	result, got, err := reverseproxy.DispatchPrecheck(client.UUID)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	if got && result.Capability != nil {
		_ = rpstore.SaveCapability(client.UUID, *result.Capability)
	}
	view, err := reverseproxy.View(client)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	if got {
		view["precheck"] = result
	}
	return view, nil
}

func adminInstallReverseProxy(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	meta, rpcErr := firewallActor(ctx)
	if rpcErr != nil {
		return nil, rpcErr
	}
	var params struct {
		UUID   string `json:"uuid"`
		Engine string `json:"engine"`
		Grant  string `json:"grant"`
		PageID string `json:"page_id"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	engine := strings.ToLower(strings.TrimSpace(params.Engine))
	if !v2.ValidReverseProxyEngine(engine) {
		return nil, rpc.MakeError(rpc.InvalidParams, "不支持的反向代理引擎", nil)
	}
	client, rpcErr := loadFirewallClient(params.UUID)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if err := reverseproxy.EnsureApplyAllowed(client.UUID); err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, err.Error(), nil)
	}
	expires, grantEpoch, rpcErr := consumeFirewallGrant(meta, params.Grant, params.PageID)
	if rpcErr != nil {
		return nil, rpcErr
	}
	actor, ip := auditActor(ctx)
	auditlog.Event(ip, actor, "info", "audit.reverse_proxy_install", map[string]string{"name": client.Name, "engine": engine})
	result, got, err := reverseproxy.Install(client.UUID, engine)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	view, err := reverseproxy.View(client)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	if got {
		view["install_result"] = result
	} else {
		view["install_pending"] = true
	}
	return grantPayload(meta.Principal.UserUUID, meta.SessionToken, params.PageID, expires, grantEpoch, view), nil
}

func adminSaveReverseProxy(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	meta, rpcErr := firewallActor(ctx)
	if rpcErr != nil {
		return nil, rpcErr
	}
	var params struct {
		UUID   string                `json:"uuid"`
		Grant  string                `json:"grant"`
		PageID string                `json:"page_id"`
		Config v2.ReverseProxyConfig `json:"config"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	client, rpcErr := loadFirewallClient(params.UUID)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if err := reverseproxy.EnsureApplyAllowed(client.UUID); err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, err.Error(), nil)
	}
	for i := range params.Config.Sites {
		if strings.TrimSpace(params.Config.Sites[i].ID) == "" {
			params.Config.Sites[i].ID = utils.GenerateRandomString(12)
		}
	}
	if _, err := v2.NormalizeReverseProxyConfig(params.Config); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	expires, grantEpoch, rpcErr := consumeFirewallGrant(meta, params.Grant, params.PageID)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if _, err := reverseproxy.SaveConfig(client.UUID, params.Config); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	actor, ip := auditActor(ctx)
	auditlog.Event(ip, actor, "info", "audit.reverse_proxy_save", map[string]string{"name": client.Name})
	view, err := reverseproxy.View(client)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return grantPayload(meta.Principal.UserUUID, meta.SessionToken, params.PageID, expires, grantEpoch, view), nil
}
