package remote

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/nuomiiiii/lite/pkg/rpc"
	"github.com/nuomiiiii/lite/web/api"
)

func TestAuthorizeRejectsAPIKeyPrincipal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:27777/api/admin/client/remote/authorize", strings.NewReader(`{"password":"x"}`))
	context.Request.Host = "127.0.0.1:27777"
	context.Request.RemoteAddr = "127.0.0.1:5273"
	context.Request.Header.Set("Origin", "http://127.0.0.1:27777")
	context.Request.Header.Set("Content-Type", "application/json")
	api.SetPrincipal(context, rpc.NewAPIKeyPrincipal())

	Authorize(context)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestAuthorizeRejectsRemoteScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:27777/api/admin/client/remote/authorize", strings.NewReader(`{"scope":"remote","password":"x"}`))
	context.Request.Host = "127.0.0.1:27777"
	context.Request.RemoteAddr = "127.0.0.1:5273"
	context.Request.Header.Set("Origin", "http://127.0.0.1:27777")
	context.Request.Header.Set("Content-Type", "application/json")
	context.Request.AddCookie(&http.Cookie{Name: "session_token", Value: "login-a"})
	api.SetPrincipal(context, rpc.NewUserPrincipal("user-a"))

	Authorize(context)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "does not match this page") {
		t.Fatalf("body = %s, want scope error", recorder.Body.String())
	}
}

func TestAuthorizeAndSessionSetNoStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	context.Request = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:27777/api/admin/client/remote/authorize", strings.NewReader(`{}`))
	context.Request.Host = "127.0.0.1:27777"
	context.Request.RemoteAddr = "127.0.0.1:5273"
	context.Request.Header.Set("Origin", "http://127.0.0.1:27777")
	api.SetPrincipal(context, rpc.NewAPIKeyPrincipal())
	Authorize(context)
	if got := recorder.Header().Get("Cache-Control"); got != "no-store, private" {
		t.Fatalf("Cache-Control = %q", got)
	}
}
