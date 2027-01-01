package reverseproxy

import (
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/nuomiiiii/lite/database/clients"
	"github.com/nuomiiiii/lite/database/models"
	rpstore "github.com/nuomiiiii/lite/database/reverseproxy"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils"
	agent_runtime "github.com/nuomiiiii/lite/web/agent"
	"github.com/nuomiiiii/lite/web/firewall"
)

const (
	precheckWait   = 60 * time.Second
	installWait    = 4 * time.Minute
	applyWait      = 12 * time.Second
	applyRetrySkew = 10 * time.Second
)

var errQueueFull = errors.New("远程事件队列已满，请稍后重试")

type pendingWaiter struct {
	ch chan v2.ReverseProxyResultParams
}

var (
	waitMu  sync.Mutex
	waiters = map[string]*pendingWaiter{}
)

func newRequestID() string {
	if id := utils.GenerateRandomString(16); id != "" {
		return id
	}
	return time.Now().UTC().Format("150405.000000")
}

func startWait(requestID string) {
	waitMu.Lock()
	waiters[requestID] = &pendingWaiter{ch: make(chan v2.ReverseProxyResultParams, 1)}
	waitMu.Unlock()
}

func stopWait(requestID string) {
	waitMu.Lock()
	delete(waiters, requestID)
	waitMu.Unlock()
}

func waitFor(requestID string, timeout time.Duration) (v2.ReverseProxyResultParams, bool) {
	waitMu.Lock()
	waiter := waiters[requestID]
	waitMu.Unlock()
	if waiter == nil {
		return v2.ReverseProxyResultParams{}, false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-waiter.ch:
		return result, true
	case <-timer.C:
		return v2.ReverseProxyResultParams{}, false
	}
}

func CompleteResult(uuid string, result v2.ReverseProxyResultParams) {
	if result.Capability != nil {
		_ = rpstore.SaveCapability(uuid, *result.Capability)
	}
	switch result.Kind {
	case v2.ReverseProxyKindApply:
		// 07: a late receipt for an older revision must not overwrite the
		// delivery state of the current one.
		if row, rerr := rpstore.GetConfig(uuid); rerr == nil && row != nil && row.Revision == result.Revision {
			if len(result.SiteStatuses) > 0 {
				_ = rpstore.SaveSiteStatuses(uuid, result.SiteStatuses)
			}
			status := rpstore.DeliveryApplied
			applied := result.Revision
			if result.Status != v2.ReverseProxyStatusOK {
				applied = 0
				status = rpstore.DeliveryFailed
				if result.Status == v2.ReverseProxyStatusUnsupported {
					status = rpstore.DeliveryUnsupported
				}
			}
			_ = rpstore.MarkDelivery(uuid, status, result.Error, applied)
		}
	case v2.ReverseProxyKindCertReload:
		if row, err := rpstore.GetConfig(uuid); err == nil && row != nil {
			if row.Revision == result.Revision {
				if len(result.SiteStatuses) > 0 {
					_ = rpstore.SaveSiteStatuses(uuid, result.SiteStatuses)
				}
				if result.Status != v2.ReverseProxyStatusOK {
					// 04: keep the last applied revision but mark the
					// delivery failed so the UI shows it and the periodic
					// push retries the apply (which re-renders and reloads).
					_ = rpstore.MarkDelivery(uuid, rpstore.DeliveryFailed, result.Error, row.AppliedRevision)
				} else if row.DeliveryStatus == rpstore.DeliveryApplied {
					_ = rpstore.MarkDelivery(uuid, row.DeliveryStatus, "", 0)
				}
			}
		}
	}
	waitMu.Lock()
	waiter := waiters[result.RequestID]
	waitMu.Unlock()
	if waiter != nil {
		select {
		case waiter.ch <- result:
		default:
		}
	}
}

func NodeSupports(client models.Client) bool {
	return client.RemoteProtocol == 2 && client.ReverseProxy && client.ReverseProxyVersion >= v2.ReverseProxyVersion
}

func UnavailableReason(client models.Client) string {
	if !NodeSupports(client) {
		return "agent_old"
	}
	return ""
}

func EnsureApplyAllowed(uuid string) error {
	if err := firewall.EnsureApplyAllowed(uuid); err != nil {
		return err
	}
	client, err := clients.GetClientByUUID(uuid)
	if err != nil {
		return err
	}
	if !NodeSupports(client) {
		return errors.New("当前 Agent 不支持反向代理，请先升级 Agent")
	}
	return nil
}

func DispatchPrecheck(uuid string) (v2.ReverseProxyResultParams, bool, error) {
	id := newRequestID()
	startWait(id)
	defer stopWait(id)
	if err := send(uuid, v2.MethodAgentReverseProxyPrecheck, v2.ReverseProxyRequest{RequestID: id}); err != nil {
		return v2.ReverseProxyResultParams{}, false, err
	}
	result, got := waitFor(id, precheckWait)
	return result, got, nil
}

func DispatchInstall(uuid, engine string) (v2.ReverseProxyResultParams, bool, error) {
	id := newRequestID()
	startWait(id)
	defer stopWait(id)
	if err := send(uuid, v2.MethodAgentReverseProxyInstall, v2.ReverseProxyInstallParams{RequestID: id, Engine: engine}); err != nil {
		return v2.ReverseProxyResultParams{}, false, err
	}
	result, got := waitFor(id, installWait)
	return result, got, nil
}

func DispatchApply(uuid string, cfg v2.ReverseProxyConfig, wait bool) error {
	id := newRequestID()
	if wait {
		startWait(id)
		defer stopWait(id)
	}
	if err := send(uuid, v2.MethodAgentReverseProxyApply, v2.ReverseProxyApplyParams{RequestID: id, Config: cfg}); err != nil {
		return err
	}
	if wait {
		_, _ = waitFor(id, applyWait)
	}
	return nil
}

func send(uuid, method string, params any) error {
	if !agent_runtime.DispatchV2Event(uuid, method, params) {
		return errQueueFull
	}
	return nil
}

func SyncOnConnect(uuid string) {
	syncReverseProxy(uuid, true)
}

func PushPending(uuid string) {
	uuid = strings.TrimSpace(uuid)
	if uuid == "" {
		uuids, err := rpstore.DueClientUUIDs()
		if err != nil {
			return
		}
		for _, id := range uuids {
			if agent_runtime.GetConnectedClient(id) == nil && !agent_runtime.IsAgentOnline(id) {
				continue
			}
			syncReverseProxy(id, false)
		}
		return
	}
	syncReverseProxy(uuid, false)
}

func syncReverseProxy(uuid string, force bool) {
	client, err := clients.GetClientByUUID(uuid)
	if err != nil || !NodeSupports(client) {
		return
	}
	row, err := rpstore.GetConfig(uuid)
	if err != nil || row == nil || row.Revision == 0 {
		return
	}
	if !force && !needsApply(*row) {
		return
	}
	cfg := rpstore.ConfigFromRow(row)
	if err := DispatchApply(uuid, cfg, false); err != nil {
		log.Printf("reverse proxy sync apply %s: %v", uuid, err)
		status := rpstore.DeliveryQueued
		if err == errQueueFull {
			status = rpstore.DeliveryFailed
		}
		_ = rpstore.MarkDelivery(uuid, status, err.Error(), 0)
		return
	}
	_ = rpstore.MarkDelivery(uuid, rpstore.DeliverySent, "", 0)
}

func needsApply(row models.ClientReverseProxyConfig) bool {
	if deliveryWaiting(row) {
		return false
	}
	if row.AppliedRevision < row.Revision {
		return true
	}
	switch row.DeliveryStatus {
	case rpstore.DeliveryFailed, rpstore.DeliveryPending, "":
		return true
	}
	return false
}

func deliveryWaiting(row models.ClientReverseProxyConfig) bool {
	if row.DeliveryUpdatedAt == nil {
		return false
	}
	age := time.Since(*row.DeliveryUpdatedAt)
	switch row.DeliveryStatus {
	case rpstore.DeliverySent, rpstore.DeliveryQueued:
		return age < applyWait+applyRetrySkew
	case rpstore.DeliveryFailed:
		return age < 60*time.Second
	default:
		return false
	}
}
