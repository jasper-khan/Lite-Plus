use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path as AxumPath, State};
use axum::http::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{any, get, patch, post, put};
use axum::Router;

use crate::utils::httpsserver::https_redirect_middleware;
use crate::utils::{log, requestscheme};
use crate::web::api_admin;
use crate::web::api_admin_s2;
use crate::web::api_client;
use crate::web::api_public;
use crate::web::auth::{
    api_no_store_middleware, identity_middleware, private_site_middleware,
    reject_api_key_middleware, require_admin_middleware, require_client_middleware,
    require_sensitive_2fa_middleware, AuthContext,
};
use crate::web::backup;
use crate::web::install::{self, InstallController};
use crate::web::jsonrpc::{self, bridge_call, BridgeRender};
use crate::web::mcp;
use crate::web::mjpeg;
use crate::web::public_ui;
use crate::web::remote;
use crate::web::security::cors_middleware;
use crate::web::state::AppState;
use crate::web::upload;
use crate::web::ws_clients;

pub fn build_router(state: Arc<AppState>) -> Router {
    let public_routes = Router::new()
        .route("/ping", any(|| async { "pong" }))
        .merge(install::completed_router())
        .route("/api/login", post(api_public::login))
        .route(
            "/api/session/touch",
            post(api_public::touch_session).layer(middleware::from_fn(reject_api_key_middleware)),
        )
        .route(
            "/api/passkeys/login/options",
            post(api_public::passkey_login_options),
        )
        .route(
            "/api/passkeys/login/verify",
            post(api_public::passkey_login_verify),
        )
        .route("/api/logout", get(api_public::logout))
        .route("/api/oauth", get(api_public::oauth_start))
        .route("/api/oauth_callback", get(api_public::oauth_callback))
        .route("/api/mjpeg_live", get(mjpeg::mjpeg_live_handler))
        .route("/api/clients", get(ws_clients::get_clients_ws))
        .route(
            "/api/me",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getMe", BridgeRender::Raw, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/nodes",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getNodesInformation", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/public",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getPublicSettings", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/version",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getVersion", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/recent/{uuid}",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getClientRecentRecords", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/records/load",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getRecordsByUUID", BridgeRender::Standard, "", vec![], &["uuid", "load_type", "hours"], req).await
            }),
        )
        .route(
            "/api/records/ping",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getPingRecords", BridgeRender::Standard, "", vec![], &["uuid", "task_id", "hours"], req).await
            }),
        )
        .route(
            "/api/task/ping",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getPublicPingTasks", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/task/return-route",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "public:getPublicReturnRoutes", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/rpc2",
            get(jsonrpc::on_rpc_ws).post(jsonrpc::on_rpc_post),
        );

    let agent_routes = Router::new()
        .route(
            "/api/clients/v2/rpc",
            get(api_client::ws_v2_rpc).post(api_client::upload_v2_rpc),
        )
        .route("/api/clients/remote", get(remote::establish_agent))
        .layer(middleware::from_fn(require_client_middleware));

    let mcp_public_routes = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(mcp::oauth::well_known_protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(mcp::oauth::well_known_protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(mcp::oauth::well_known_authorization_server),
        )
        .route("/oauth", any(mcp::oauth::reject_public_mcp))
        .route("/oauth/{*path}", any(mcp::oauth::dispatch_oauth))
        .route("/mcp", any(mcp::oauth::serve_mcp))
        .route("/mcp/{*path}", any(mcp::oauth::reject_public_mcp));

    let account_routes = Router::new()
        .route(
            "/api/admin/account/avatar",
            post(api_admin::upload_account_avatar).delete(api_admin::delete_account_avatar),
        )
        .route(
            "/api/admin/account/avatar/{version}",
            get(api_admin::get_account_avatar),
        )
        .route("/api/admin/account/passkeys", get(api_admin::list_passkeys))
        .route(
            "/api/admin/account/passkeys/confirm/options",
            post(api_admin::passkey_confirm_options),
        )
        .route(
            "/api/admin/account/passkeys/register/options",
            post(api_admin::passkey_register_options),
        )
        .route(
            "/api/admin/account/passkeys/register/verify",
            post(api_admin::passkey_register_verify),
        )
        .route(
            "/api/admin/account/passkeys/{id}",
            patch(api_admin::rename_passkey).delete(api_admin::delete_passkey),
        )
        .layer(middleware::from_fn(reject_api_key_middleware));

    let upload_routes = Router::new()
        .route("/api/admin/upload/init", post(upload::upload_init))
        .route(
            "/api/admin/upload/chunk",
            post(upload::upload_chunk).layer(axum::extract::DefaultBodyLimit::max(
                upload::CHUNK_SIZE as usize + 1024 * 1024,
            )),
        )
        .route("/api/admin/upload/merge", post(upload::upload_merge))
        .route("/api/admin/upload/cancel", post(upload::upload_cancel))
        .layer(middleware::from_fn(reject_api_key_middleware));

    let https_routes = Router::new()
        .route(
            "/api/admin/settings/https",
            get(api_admin_s2::get_https_settings).post(api_admin_s2::update_https_settings),
        )
        .route(
            "/api/admin/settings/https/reload",
            post(api_admin_s2::reload_https_certificate),
        )
        .route(
            "/api/admin/settings/https/reuse-root",
            post(api_admin_s2::reuse_root_certificate),
        )
        .layer(middleware::from_fn(reject_api_key_middleware));

    let theme_routes = Router::new()
        .route("/api/admin/theme/list", get(api_admin::list_themes))
        .route("/api/admin/theme/delete", post(api_admin::delete_theme))
        .route("/api/admin/theme/set", get(api_admin::set_theme))
        .route("/api/admin/theme/update", post(api_admin::update_theme))
        .route(
            "/api/admin/theme/update-all",
            post(api_admin::update_all_themes),
        )
        .route(
            "/api/admin/theme/auto-update",
            get(api_admin::get_theme_auto_update).post(api_admin::set_theme_auto_update),
        )
        .route("/api/admin/theme/import", post(api_admin::import_theme))
        .route(
            "/api/admin/theme/settings",
            post(api_admin::update_theme_settings),
        )
        .route(
            "/api/admin/theme/market/sources",
            get(api_admin::list_theme_market_sources).post(api_admin::create_theme_market_source),
        )
        .route(
            "/api/admin/theme/market/sources/{id}",
            put(api_admin::update_theme_market_source).delete(api_admin::delete_theme_market_source),
        )
        .route(
            "/api/admin/theme/market/catalog",
            get(api_admin::list_theme_market_catalog),
        )
        .route(
            "/api/admin/theme/market/preview",
            get(api_admin::serve_theme_market_preview),
        )
        .route(
            "/api/admin/theme/market/install",
            post(api_admin::install_theme_from_market),
        )
        .layer(middleware::from_fn(reject_api_key_middleware));

    let two_factor_routes = Router::new()
        .route("/api/admin/2fa/generate", get(api_admin::generate_2fa))
        .route("/api/admin/2fa/enable", post(api_admin::enable_2fa))
        .route(
            "/api/admin/2fa/disable",
            post(api_admin::disable_2fa).layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                require_sensitive_2fa_middleware,
            )),
        )
        .layer(middleware::from_fn(reject_api_key_middleware));

    let oauth2_routes = Router::new()
        .route(
            "/api/admin/oauth2/bind",
            get(api_admin::binding_external_account),
        )
        .route(
            "/api/admin/oauth2/confirm-passkey",
            get(api_admin::confirm_passkey_external_account),
        )
        .route(
            "/api/admin/oauth2/unbind",
            post(api_admin::unbind_external_account),
        )
        .layer(middleware::from_fn(reject_api_key_middleware));

    let sensitive_client_token_routes = Router::new()
        .route(
            "/api/admin/client/{uuid}/token",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getClientToken", BridgeRender::Flat, "", vec![("uuid", uuid)], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getClientToken", BridgeRender::Flat, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/token/rotate",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:rotateClientToken", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_sensitive_2fa_middleware,
        ))
        .layer(middleware::from_fn(reject_api_key_middleware));

    let admin_routes = Router::new()
        // Dashboard
        .route(
            "/api/admin/dashboard",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getDashboard", BridgeRender::Raw, "", vec![], &["sections", "limit"], req).await
            }),
        )
        .route(
            "/api/admin/dashboard/charts",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getDashboardCharts", BridgeRender::Raw, "", vec![], &["sections", "limit"], req).await
            }),
        )
        .route(
            "/api/admin/dashboard/alerts",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getDashboardAlertItems", BridgeRender::Raw, "", vec![], &["kind"], req).await
            }),
        )
        .route(
            "/api/admin/dashboard/traffic-day",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getDashboardTrafficDay", BridgeRender::Raw, "", vec![], &["day"], req).await
            }),
        )
        // Billing Center
        .route(
            "/api/admin/billing/overview",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getBillingOverview", BridgeRender::Standard, "", vec![], &["currency"], req).await
            }),
        )
        .route(
            "/api/admin/billing/servers",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getBillingServers", BridgeRender::Standard, "", vec![], &["currency", "q", "native_currencies", "regions", "groups", "expiry", "page", "page_size"], req).await
            }),
        )
        .route(
            "/api/admin/billing/periods/monthly",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getBillingMonthly", BridgeRender::Standard, "", vec![], &["currency", "years", "months", "clients", "types", "native_currencies", "page", "page_size"], req).await
            }),
        )
        .route(
            "/api/admin/billing/periods/yearly",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getBillingYearly", BridgeRender::Standard, "", vec![], &["currency", "years", "clients", "types", "native_currencies", "page", "page_size"], req).await
            }),
        )
        .route(
            "/api/admin/billing/entries",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getBillingEntries", BridgeRender::Standard, "", vec![], &["currency", "client", "from", "to", "types", "q", "page", "page_size"], req).await
            }),
        )
        .route(
            "/api/admin/billing/entries/{id}/void",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:voidBillingEntry", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
            }),
        )
        // Backup & Uploads
        .route(
            "/api/admin/download/backup",
            get(backup::download_backup).layer(middleware::from_fn(reject_api_key_middleware)),
        )
        .merge(upload_routes)
        // GeoIP & User & Favicon
        .route(
            "/api/admin/test/geoip",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:testGeoip", BridgeRender::Standard, "", vec![], &["ip"], req).await
            }),
        )
        .route(
            "/api/admin/test/sendMessage",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:testSendMessage", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route("/api/admin/update/mmdb", post(api_admin_s2::update_mmdb_geoip))
        .route(
            "/api/admin/update/user",
            post(api_admin::update_user).layer(middleware::from_fn(reject_api_key_middleware)),
        )
        .route(
            "/api/admin/update/favicon",
            put(api_admin::upload_favicon).post(api_admin::delete_favicon),
        )
        .merge(account_routes)
        .merge(https_routes)
        .merge(theme_routes)
        .merge(two_factor_routes)
        .merge(oauth2_routes)
        // Settings
        .route("/api/admin/settings", get(bridge_get_settings).post(bridge_edit_settings))
        .route("/api/admin/settings/", get(bridge_get_settings).post(bridge_edit_settings))
        .route(
            "/api/admin/settings/xtermjs",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getXtermjsSettings", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setXtermjsSettings", BridgeRender::Standard, "settings saved", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/dashboard",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getDashboardSettings", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setDashboardSettings", BridgeRender::Standard, "settings saved", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/oidc",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getOidcProvider", BridgeRender::Standard, "", vec![], &["provider"], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setOidcProvider", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/message-sender",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getMessageSenderProvider", BridgeRender::Standard, "", vec![], &["provider"], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setMessageSenderProvider", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/cloudflared",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getCloudflaredStatus", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/cloudflared/start",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:startCloudflared", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/cloudflared/stop",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:stopCloudflared", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/settings/cloudflared/remove-token",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:removeCloudflaredToken", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        // Database
        .route(
            "/api/admin/database/size",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getDatabaseSize", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/database/vacuum",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:vacuumDatabase", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        // Clients
        .merge(sensitive_client_token_routes)
        // Remote control (Web Terminal / File Management / Exec reauth)
        .route("/api/admin/client/remote/authorize", post(remote::authorize))
        .route("/api/admin/client/remote/session", post(remote::create_session))
        .route(
            "/api/admin/client/remote/session/cancel",
            post(remote::cancel_session),
        )
        .route("/api/admin/client/remote/revoke", post(remote::revoke_grant))
        .route("/api/admin/client/remote", get(remote::connect_browser))
        .route(
            "/api/admin/client/add",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:addClient", BridgeRender::Flat, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/list",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:listClients", BridgeRender::Raw, "", vec![], &["view"], req).await
            }),
        )
        .route(
            "/api/admin/client/order",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:orderClients", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getClient", BridgeRender::Raw, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/edit",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:editClient", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/billing/traffic-reset",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:createBillingTrafficReset", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/billing/ip-change",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:createBillingIPChange", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/billing/one-time",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:createBillingOneTimeFee", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/remove",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:removeClient", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/deployment-profile",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getClientDeploymentProfile", BridgeRender::Raw, "", vec![("uuid", uuid)], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:saveClientDeploymentProfile", BridgeRender::Raw, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route(
            "/api/admin/client/{uuid}/traffic-calibration",
            get(api_admin_s2::get_traffic_calibration).post(api_admin_s2::update_traffic_calibration),
        )
        .route(
            "/api/admin/client/{uuid}/traffic-daily",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getClientTrafficDaily", BridgeRender::Raw, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        // Records
        .route(
            "/api/admin/record/clear",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:clearRecords", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/record/clear/all",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:clearAllRecords", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        // Sessions
        .route(
            "/api/admin/session/get",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getSessions", BridgeRender::Flat, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/session/remove",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:deleteSession", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/session/remove/all",
            post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:deleteAllSessions", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        // Logs
        .route(
            "/api/admin/logs",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(
                    st,
                    auth,
                    "admin:getLogs",
                    BridgeRender::Standard,
                    "",
                    vec![],
                    &["limit", "page", "q", "msg_type", "day"],
                    req,
                )
                .await
            }),
        )
        // Notifications & Alert Center
        .route("/api/admin/notification/center", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:listAlertCenter", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/center/silence", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:setAlertCenterSilence", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/offline", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:listOfflineNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/offline/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editOfflineNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/offline/enable", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:enableOfflineNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/offline/disable", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:disableOfflineNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/offline/default",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getOfflineNotificationDefault", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setOfflineNotificationDefault", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route("/api/admin/notification/load/", get(bridge_get_all_load_notifications))
        .route("/api/admin/notification/load", get(bridge_get_all_load_notifications))
        .route("/api/admin/notification/load/add", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:addLoadNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/load/delete", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:deleteLoadNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/load/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editLoadNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/load/current", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:listCurrentLoadAlerts", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/load/silence", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:setLoadAlertSilence", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/traffic-report/", get(bridge_list_traffic_reports))
        .route("/api/admin/notification/traffic-report", get(bridge_list_traffic_reports))
        .route("/api/admin/notification/traffic-report/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editTrafficReportNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/traffic-report/enable", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:enableTrafficReportNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/traffic-report/disable", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:disableTrafficReportNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/traffic-report/default",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getTrafficReportDefault", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setTrafficReportDefault", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route("/api/admin/notification/traffic-report/send-daily", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:sendDailyTrafficReport", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/ping-loss/", get(bridge_list_ping_loss))
        .route("/api/admin/notification/ping-loss", get(bridge_list_ping_loss))
        .route("/api/admin/notification/ping-loss/add", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:addPingLossNotification", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/ping-loss/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editPingLossNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/ping-loss/batch", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:upsertPingLossNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/ping-loss/delete", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:deletePingLossNotifications", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/notification/ping-loss/default",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getPingLossNotificationDefault", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setPingLossNotificationDefault", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route("/api/admin/notification/ping-loss/latency-default",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getLatencyAnomalyNotificationDefault", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:setLatencyAnomalyNotificationDefault", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        // Ping Tasks
        .route("/api/admin/ping/", get(bridge_get_all_ping_tasks))
        .route("/api/admin/ping", get(bridge_get_all_ping_tasks))
        .route("/api/admin/ping/add", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:addPingTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/ping/delete", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:deletePingTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/ping/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editPingTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/ping/order", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:orderPingTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        // ReturnRoute
        .route("/api/admin/return-route/", get(bridge_get_return_route_overview))
        .route("/api/admin/return-route", get(bridge_get_return_route_overview))
        .route("/api/admin/return-route/summary", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getReturnRouteSummary", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/tasks/query", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:queryReturnRouteTasks", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/events/query", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:queryReturnRouteEvents", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/add", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:addReturnRouteTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editReturnRouteTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/edit/batch", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:batchEditReturnRouteTasks", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/delete", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:deleteReturnRouteTask", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/probe", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:probeReturnRouteNow", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/rules", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getReturnRouteRules", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/rules/reload", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:reloadReturnRouteRules", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/rules/update", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:updateReturnRouteRules", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/rules/refresh", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:refreshReturnRouteBGPRules", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/templates", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:listReturnRouteTemplates", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/templates/add", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:addReturnRouteTemplate", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/templates/edit", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:editReturnRouteTemplate", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/templates/edit/batch", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:batchEditReturnRouteTemplates", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/templates/delete", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:deleteReturnRouteTemplates", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/return-route/templates/apply", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:applyReturnRouteTemplates", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        // Tasks (Remote Exec)
        .route("/api/admin/task/all", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getTasks", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/task/exec", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:exec", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route("/api/admin/task/client/{uuid}", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getTasksByClientId", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route("/api/admin/task/{task_id}", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(task_id): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getTaskById", BridgeRender::Standard, "", vec![("task_id", task_id)], &[], req).await
        }))
        .route("/api/admin/task/{task_id}/result", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(task_id): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getTaskResultsByTaskId", BridgeRender::Standard, "", vec![("task_id", task_id)], &["clients"], req).await
        }))
        .route("/api/admin/task/{task_id}/result/{uuid}", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath((task_id, uuid)): AxumPath<(String, String)>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:getSpecificTaskResult", BridgeRender::Standard, "", vec![("task_id", task_id), ("uuid", uuid)], &[], req).await
        }))
        // Firewall (S5)
        .route(
            "/api/admin/firewall/{uuid}",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getFirewall", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            })
            .put(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:saveFirewall", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route("/api/admin/firewall/{uuid}/snapshot", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:snapshotFirewall", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route("/api/admin/firewall/{uuid}/adopt", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:adoptFirewall", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route("/api/admin/firewall/{uuid}/install", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:installFirewall", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        // Service Protection (S5)
        .route(
            "/api/admin/protection/{uuid}",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getProtection", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            })
            .put(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:saveProtection", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
            }),
        )
        .route("/api/admin/protection/{uuid}/precheck", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:precheckProtection", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route("/api/admin/protection/{uuid}/upgrade", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:upgradeProtection", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route("/api/admin/protection/{uuid}/preview", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:previewProtection", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route("/api/admin/protection/{uuid}/unban", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(uuid): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:unbanProtection", BridgeRender::Standard, "", vec![("uuid", uuid)], &[], req).await
        }))
        .route(
            "/api/admin/protection-groups",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:listProtectionGroups", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:saveProtectionGroup", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route(
            "/api/admin/protection-groups/{id}",
            axum::routing::delete(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:deleteProtectionGroup", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
            }),
        )
        // Scheduled Exec
        .route(
            "/api/admin/scheduled-exec",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:listScheduledExec", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:createScheduledExec", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route("/api/admin/scheduled-exec/order", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:reorderScheduledExec", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route(
            "/api/admin/scheduled-exec/{id}",
            put(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:updateScheduledExec", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
            })
            .delete(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:deleteScheduledExec", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
            }),
        )
        .route("/api/admin/scheduled-exec/{id}/enabled", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:setScheduledExecEnabled", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
        }))
        .route("/api/admin/scheduled-exec/{id}/run", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:runScheduledExec", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
        }))
        .route("/api/admin/scheduled-exec/{id}/runs", get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:listScheduledExecRuns", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
        }))
        // Clipboard
        .route(
            "/api/admin/clipboard",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:listClipboard", BridgeRender::Standard, "", vec![], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:createClipboard", BridgeRender::Standard, "", vec![], &[], req).await
            }),
        )
        .route("/api/admin/clipboard/remove", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:batchDeleteClipboard", BridgeRender::Standard, "", vec![], &[], req).await
        }))
        .route(
            "/api/admin/clipboard/{id}",
            get(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:getClipboard", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
            })
            .post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
                bridge_call(st, auth, "admin:updateClipboard", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
            }),
        )
        .route("/api/admin/clipboard/{id}/remove", post(|State(st): State<Arc<AppState>>, Extension(auth): Extension<AuthContext>, AxumPath(id): AxumPath<String>, req: Request<Body>| async move {
            bridge_call(st, auth, "admin:deleteClipboard", BridgeRender::Standard, "", vec![("id", id)], &[], req).await
        }))
        // MCP Admin (13 routes)
        .route(
            "/api/admin/mcp/settings",
            get(mcp::admin::get_settings).post(mcp::admin::save_settings),
        )
        .route(
            "/api/admin/mcp/authorization-requests",
            get(mcp::admin::list_authorization_requests),
        )
        .route(
            "/api/admin/mcp/authorization-requests/{id}",
            get(mcp::admin::get_authorization_request),
        )
        .route(
            "/api/admin/mcp/authorization-requests/{id}/approve",
            post(mcp::admin::approve_authorization),
        )
        .route(
            "/api/admin/mcp/authorization-requests/{id}/deny",
            post(mcp::admin::deny_authorization),
        )
        .route("/api/admin/mcp/leases", get(mcp::admin::list_leases))
        .route(
            "/api/admin/mcp/leases/revoke-all",
            post(mcp::admin::revoke_all_leases),
        )
        .route(
            "/api/admin/mcp/leases/{id}",
            get(mcp::admin::get_lease).post(mcp::admin::update_lease),
        )
        .route(
            "/api/admin/mcp/leases/{id}/revoke",
            post(mcp::admin::revoke_lease),
        )
        .route("/api/admin/mcp/operations", get(mcp::admin::list_operations))
        .route(
            "/api/admin/mcp/history/purge",
            post(mcp::admin::purge_history),
        )
        .layer(middleware::from_fn(require_admin_middleware));

    let static_routes = Router::new()
        .route("/favicon.ico", get(public_ui::serve_favicon))
        .route("/manifest.json", get(public_ui::serve_manifest))
        .route("/system-assets/{*path}", get(public_ui::serve_system_asset))
        .route("/themes/{id}/{*path}", get(public_ui::serve_theme_asset));

    Router::new()
        .merge(public_routes)
        .merge(mcp_public_routes)
        .merge(agent_routes)
        .merge(admin_routes)
        .merge(static_routes)
        .fallback(public_ui::spa_fallback)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            crate::nodemgt::subhttp::gate_middleware,
        ))
        .layer(middleware::from_fn(api_no_store_middleware))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            private_site_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            identity_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            cors_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            https_redirect_middleware,
        ))
        .layer(middleware::from_fn(http_access_log_middleware))
        .with_state(state)
}

pub fn build_install_router(state: Arc<AppState>, ctrl: Arc<InstallController>) -> Router {
    let ui = Router::new()
        .route("/favicon.ico", get(public_ui::serve_favicon))
        .route("/manifest.json", get(public_ui::serve_manifest))
        .route("/system-assets/{*path}", get(public_ui::serve_system_asset))
        .route("/themes/{id}/{*path}", get(public_ui::serve_theme_asset))
        .fallback(public_ui::install_mode_fallback)
        .with_state(state);

    ctrl.router()
        .merge(ui)
        .layer(middleware::from_fn(install::first_run_install_redirect))
        .layer(middleware::from_fn(http_access_log_middleware))
}

async fn http_access_log_middleware(req: Request<Body>, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    // Match Go GinLogger: log path without query string to avoid leaking tokens in query params.
    let path = req.uri().path().to_string();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let client_ip = requestscheme::client_ip(req.headers(), peer);
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    let elapsed = start.elapsed();
    let msg = format!("{status} {method} {path} | {client_ip} | {elapsed:?}");
    if status >= 500 {
        log::error("http", &msg);
    } else if status >= 400 {
        log::warn("http", &msg);
    } else {
        log::info("http", &msg);
    }
    resp
}

async fn bridge_get_settings(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(
        st,
        auth,
        "admin:getSettings",
        BridgeRender::Standard,
        "",
        vec![],
        &[],
        req,
    )
    .await
}

async fn bridge_edit_settings(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(
        st,
        auth,
        "admin:editSettings",
        BridgeRender::Standard,
        "",
        vec![],
        &[],
        req,
    )
    .await
}

async fn bridge_get_all_load_notifications(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(st, auth, "admin:getAllLoadNotifications", BridgeRender::Standard, "", vec![], &[], req).await
}

async fn bridge_list_traffic_reports(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(st, auth, "admin:listTrafficReportNotifications", BridgeRender::Standard, "", vec![], &[], req).await
}

async fn bridge_list_ping_loss(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(st, auth, "admin:listPingLossNotifications", BridgeRender::Standard, "", vec![], &[], req).await
}

async fn bridge_get_all_ping_tasks(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(st, auth, "admin:getAllPingTasks", BridgeRender::Standard, "", vec![], &[], req).await
}

async fn bridge_get_return_route_overview(
    State(st): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    req: Request<Body>,
) -> Response {
    bridge_call(st, auth, "admin:getReturnRouteOverview", BridgeRender::Standard, "", vec![], &[], req).await
}
