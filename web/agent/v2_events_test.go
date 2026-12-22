package agent

import (
	"testing"

	"github.com/nuomiiiii/lite/database/metricstore"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
)

func TestRemoveV2EventQueueClearsOnlyDeletedClient(t *testing.T) {
	v2EventMu.Lock()
	original := v2EventQueues
	v2EventQueues = make(map[string]*v2EventQueue)
	v2EventMu.Unlock()
	t.Cleanup(func() {
		v2EventMu.Lock()
		v2EventQueues = original
		v2EventMu.Unlock()
	})

	EnqueueV2Event("node-a", v2.MethodAgentPing, v2.PingParams{TaskID: 1})
	EnqueueV2Event("node-b", v2.MethodAgentPing, v2.PingParams{TaskID: 2})
	RemoveV2EventQueue("node-a")
	metricstore.BlockEntityWrites("node-a")
	t.Cleanup(func() { metricstore.UnblockEntityWrites("node-a") })
	if event := EnqueueV2Event("node-a", v2.MethodAgentPing, v2.PingParams{TaskID: 3}); event.ID != "" {
		t.Fatalf("blocked node accepted late event: %#v", event)
	}

	if events := TakeV2Events("node-a", nil, 16); len(events) != 0 {
		t.Fatalf("deleted node events = %#v", events)
	}
	if events := TakeV2Events("node-b", nil, 16); len(events) != 1 {
		t.Fatalf("unrelated node events = %#v", events)
	}
}

func TestProtectionBanEventsDoNotCoalesceByMethod(t *testing.T) {
	v2EventMu.Lock()
	original := v2EventQueues
	v2EventQueues = make(map[string]*v2EventQueue)
	v2EventMu.Unlock()
	t.Cleanup(func() {
		v2EventMu.Lock()
		v2EventQueues = original
		v2EventMu.Unlock()
	})

	EnqueueV2Event("node-a", v2.MethodAgentProtectionBan, v2.ProtectionBanParams{Reason: v2.ProtectionBanReason{IP: "203.0.113.1", EventID: "e1"}})
	EnqueueV2Event("node-a", v2.MethodAgentProtectionBan, v2.ProtectionBanParams{Reason: v2.ProtectionBanReason{IP: "203.0.113.2", EventID: "e2"}})
	events := TakeV2Events("node-a", nil, 16)
	if len(events) != 2 {
		t.Fatalf("ban increments must not coalesce: %#v", events)
	}
}

func TestConfigEventsCoalesceToLatestRevisionPerNode(t *testing.T) {
	v2EventMu.Lock()
	original := v2EventQueues
	v2EventQueues = make(map[string]*v2EventQueue)
	v2EventMu.Unlock()
	t.Cleanup(func() {
		v2EventMu.Lock()
		v2EventQueues = original
		v2EventMu.Unlock()
	})

	EnqueueV2Event("node-a", v2.MethodAgentConfig, v2.ConfigParams{Revision: 1})
	latest := EnqueueV2Event("node-a", v2.MethodAgentConfig, v2.ConfigParams{Revision: 2})
	EnqueueV2Event("node-a", v2.MethodAgentPing, v2.PingParams{TaskID: 5})
	EnqueueV2Event("node-b", v2.MethodAgentConfig, v2.ConfigParams{Revision: 7})

	events := TakeV2Events("node-a", nil, 16)
	if len(events) != 2 || events[0].ID != latest.ID || events[0].Method != v2.MethodAgentConfig || events[1].Method != v2.MethodAgentPing {
		t.Fatalf("node-a coalesced events = %#v", events)
	}
	var config v2.ConfigParams
	if err := bindV2EventParams(events[0].Params, &config); err != nil || config.Revision != 2 {
		t.Fatalf("latest config = %+v, %v", config, err)
	}
	other := TakeV2Events("node-b", nil, 16)
	if len(other) != 1 || other[0].Method != v2.MethodAgentConfig {
		t.Fatalf("node-b config changed = %#v", other)
	}
}

func TestOfflineConfigQueueKeepsOnlyNewestRevisionAcrossRepeatedSaves(t *testing.T) {
	v2EventMu.Lock()
	original := v2EventQueues
	v2EventQueues = make(map[string]*v2EventQueue)
	v2EventMu.Unlock()
	t.Cleanup(func() {
		v2EventMu.Lock()
		v2EventQueues = original
		v2EventMu.Unlock()
	})

	for revision := uint64(1); revision <= 25; revision++ {
		EnqueueV2Event("offline-node", v2.MethodAgentConfig, v2.ConfigParams{Revision: revision})
	}

	events := TakeV2Events("offline-node", nil, v2EventQueueLimit)
	if len(events) != 1 || events[0].Method != v2.MethodAgentConfig {
		t.Fatalf("offline config queue = %#v, want one config event", events)
	}
	var config v2.ConfigParams
	if err := bindV2EventParams(events[0].Params, &config); err != nil || config.Revision != 25 {
		t.Fatalf("queued config = %+v, %v; want revision 25", config, err)
	}
}

func TestEnqueueV2EventRefusesWhenQueueIsFull(t *testing.T) {
	v2EventMu.Lock()
	original := v2EventQueues
	v2EventQueues = make(map[string]*v2EventQueue)
	v2EventMu.Unlock()
	t.Cleanup(func() {
		v2EventMu.Lock()
		v2EventQueues = original
		v2EventMu.Unlock()
	})

	for i := 0; i < v2EventQueueLimit; i++ {
		event := EnqueueV2Event("node-full", v2.MethodAgentProtectionBan, v2.ProtectionBanParams{Reason: v2.ProtectionBanReason{EventID: "e-" + itoa(i)}})
		if event.ID == "" {
			t.Fatalf("event %d was not queued", i)
		}
	}
	if event := EnqueueV2Event("node-full", v2.MethodAgentProtectionBan, v2.ProtectionBanParams{Reason: v2.ProtectionBanReason{EventID: "overflow"}}); event.ID != "" {
		t.Fatal("queue accepted an event after it was full")
	}
	events := TakeV2Events("node-full", nil, v2EventQueueLimit+1)
	if len(events) != v2EventQueueLimit {
		t.Fatalf("queued events = %d, want %d", len(events), v2EventQueueLimit)
	}
}

func TestConfigStillCoalescesWhenQueueIsOtherwiseFull(t *testing.T) {
	v2EventMu.Lock()
	original := v2EventQueues
	v2EventQueues = make(map[string]*v2EventQueue)
	v2EventMu.Unlock()
	t.Cleanup(func() {
		v2EventMu.Lock()
		v2EventQueues = original
		v2EventMu.Unlock()
	})

	EnqueueV2Event("node-a", v2.MethodAgentConfig, v2.ConfigParams{Revision: 1})
	for i := 0; i < v2EventQueueLimit-1; i++ {
		EnqueueV2Event("node-a", v2.MethodAgentProtectionBan, v2.ProtectionBanParams{Reason: v2.ProtectionBanReason{EventID: "e-" + itoa(i)}})
	}
	latest := EnqueueV2Event("node-a", v2.MethodAgentConfig, v2.ConfigParams{Revision: 9})
	if latest.ID == "" {
		t.Fatal("coalesced config was refused")
	}
	events := TakeV2Events("node-a", nil, v2EventQueueLimit)
	if len(events) != v2EventQueueLimit {
		t.Fatalf("events = %d, want %d", len(events), v2EventQueueLimit)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
