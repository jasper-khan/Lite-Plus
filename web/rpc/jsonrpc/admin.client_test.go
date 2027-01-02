package jsonrpc

import (
	"context"
	"testing"

	"github.com/nuomiiiii/lite/database/clients"
	rpstore "github.com/nuomiiiii/lite/database/reverseproxy"
	"github.com/nuomiiiii/lite/pkg/rpc"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/stretchr/testify/require"
)

func TestRemoveClientAPIKeyChecksSavedReverseProxy(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Permission: rpc.RoleAdmin,
		Principal:  rpc.NewAPIKeyPrincipal(),
	})
	id, _, err := clients.CreateClientWithName("proxy only")
	require.NoError(t, err)
	t.Cleanup(func() { _ = clients.DeleteClient(id) })
	req := &rpc.JsonRpcRequest{Params: map[string]any{"uuid": id}}
	for _, enabled := range []bool{true, false} {
		_, err := rpstore.SaveConfig(id, v2.ReverseProxyConfig{Enabled: enabled})
		require.NoError(t, err)
		_, rpcErr := adminRemoveClient(ctx, req)
		require.NotNil(t, rpcErr)
		require.Equal(t, rpc.PermissionDenied, rpcErr.Code)
		row, err := rpstore.GetConfig(id)
		require.NoError(t, err)
		require.NotNil(t, row)
	}

	// A capability report creates a row even when no configuration has been saved.
	other, _, err := clients.CreateClientWithName("capability only")
	require.NoError(t, err)
	require.NoError(t, rpstore.SaveCapability(other, v2.ReverseProxyCapability{}))
	_, rpcErr := adminRemoveClient(ctx, &rpc.JsonRpcRequest{Params: map[string]any{"uuid": other}})
	require.Nil(t, rpcErr)
}
