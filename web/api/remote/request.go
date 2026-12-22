package remote

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/nuomiiiii/lite/database/accounts"
	"github.com/nuomiiiii/lite/pkg/rpc"
	"github.com/nuomiiiii/lite/web/api"
	"github.com/nuomiiiii/lite/web/passkey"
	"github.com/nuomiiiii/lite/web/remotectl"
	"github.com/nuomiiiii/lite/web/security"
)

type revokeGrantRequest struct {
	Grant string `json:"grant"`
}

func rejectIfRemoteOriginDenied(c *gin.Context) bool {
	if security.RemoteOriginAllowed(c.Request) {
		return true
	}
	api.RespondError(c, http.StatusForbidden, "Remote origin is not allowed")
	return false
}

func Authorize(c *gin.Context) {
	noStore(c)
	if !rejectIfRemoteOriginDenied(c) {
		return
	}
	principal := api.GetPrincipal(c)
	if principal == nil || principal.IsAPIKey || principal.Type == rpc.PrincipalAPIKey {
		api.RespondError(c, http.StatusForbidden, remotectl.ErrAPIKeyForbidden.Error())
		return
	}
	if principal.Type != rpc.PrincipalUser {
		api.RespondError(c, http.StatusForbidden, "Remote control requires an administrator session")
		return
	}
	loginSession, _ := c.Cookie("session_token")
	if loginSession == "" {
		api.RespondError(c, http.StatusForbidden, "Remote control requires an administrator session")
		return
	}
	var request struct {
		Password   string          `json:"password"`
		OTP        string          `json:"otp"`
		TwoFA      string          `json:"2fa_code"`
		CeremonyID string          `json:"ceremony_id"`
		Credential json.RawMessage `json:"credential"`
		Scope      string          `json:"scope"`
		PageID     string          `json:"page_id"`
	}
	_ = c.ShouldBindJSON(&request)
	otp := request.OTP
	if otp == "" {
		otp = request.TwoFA
	}
	scope := request.Scope
	if scope == "" {
		scope = remotectl.ScopeExec
	}
	if scope != remotectl.ScopeExec {
		respondGrantError(c, remotectl.ErrGrantScope)
		return
	}
	confirmedEpoch := accounts.UserSecurityEpoch(principal.UserUUID)
	var err error
	if len(request.Credential) > 0 || request.CeremonyID != "" {
		err = remotectl.ReauthorizePasskey(principal.UserUUID, c.ClientIP(), func() error {
			return passkey.FinishUserAssertion(c, principal.UserUUID, request.CeremonyID, request.Credential)
		})
	} else {
		err = remotectl.Reauthorize(principal.UserUUID, request.Password, otp, c.ClientIP())
	}
	if err != nil {
		respondGrantError(c, err)
		return
	}
	grant, expires, err := remotectl.IssueGrantAtEpoch(principal.UserUUID, loginSession, scope, request.PageID, confirmedEpoch)
	if err != nil {
		respondGrantError(c, err)
		return
	}
	api.RespondSuccess(c, gin.H{
		"grant":      grant,
		"expires_at": expires.UTC(),
		"scope":      scope,
	})
}

func RevokeGrant(c *gin.Context) {
	noStore(c)
	if !rejectIfRemoteOriginDenied(c) {
		return
	}
	principal := api.GetPrincipal(c)
	if principal == nil || principal.Type != rpc.PrincipalUser {
		api.RespondError(c, http.StatusForbidden, "Remote control requires an administrator session")
		return
	}
	var request revokeGrantRequest
	_ = c.ShouldBindJSON(&request)
	remotectl.RevokeGrant(request.Grant)
	api.RespondSuccess(c, gin.H{"revoked": true})
}

func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store, private")
}

func respondGrantError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, remotectl.ErrRateLimited), accounts.IsPasswordBusy(err):
		api.RespondError(c, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, remotectl.ErrAPIKeyForbidden), errors.Is(err, remotectl.ErrSSOReauth):
		api.RespondError(c, http.StatusForbidden, err.Error())
	default:
		api.RespondError(c, http.StatusUnauthorized, err.Error())
	}
}
