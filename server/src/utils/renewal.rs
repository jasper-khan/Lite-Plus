use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{Map, Value};

use crate::database::auditlog;
use crate::database::billing::PRICE_SOURCE_RENEWAL;
use crate::database::clients::{ClientService, ERR_EXPIRY_ALREADY_CHANGED};
use crate::database::dbcore::{format_db_time, DbCore};
use crate::database::models::Client;
use crate::utils::expiry;
use crate::utils::message_sender::{EventMessage, MessageSenderService, EVENT_RENEW, KIND_RENEW};
use crate::web::agent::AgentHub;

/// Checks if a client is due for automatic renewal and performs an optimistic
/// expiry update with audit logging and renewal notification.
/// 1:1 port of Go `utils/renewal/renewal.go`.
pub fn check_and_auto_renewal(
    db: &Arc<DbCore>,
    clients: &Arc<ClientService>,
    agent_hub: &Arc<AgentHub>,
    sender: &Arc<MessageSenderService>,
    client: &Client,
) {
    if !client.auto_renewal {
        return;
    }
    if !agent_hub.is_present(&client.uuid) {
        return;
    }
    if !expiry::is_finite(client.expired_at) {
        return;
    }
    if client.billing_cycle <= 0 {
        return;
    }
    let Some(expired_at) = client.expired_at else {
        return;
    };

    let now = Utc::now();
    if !expiry::due(now, expired_at) {
        return;
    }

    let next = match expiry::next_due(expired_at, &client.expiry_timezone, client.billing_cycle, now)
    {
        Ok(n) => n,
        Err(e) => {
            let args = HashMap::from([
                ("name".to_string(), client.name.clone()),
                ("error".to_string(), e),
            ]);
            auditlog::event(db, "", "", "renewal", "audit.renewal_fail", Some(&args));
            return;
        }
    };

    let mut updates = Map::new();
    updates.insert("uuid".to_string(), Value::String(client.uuid.clone()));
    updates.insert("expired_at".to_string(), Value::String(format_db_time(next)));
    updates.insert(
        "_match_expired_at".to_string(),
        Value::String(format_db_time(expired_at)),
    );

    if let Err(err) = clients.save_client_for_dispatch_with_source(updates, PRICE_SOURCE_RENEWAL) {
        if err == ERR_EXPIRY_ALREADY_CHANGED {
            return;
        }
        let args = HashMap::from([
            ("name".to_string(), client.name.clone()),
            ("error".to_string(), err),
        ]);
        auditlog::event(db, "", "", "renewal", "audit.renewal_fail", Some(&args));
        return;
    }

    let until = expiry::format_local_display(next, &client.expiry_timezone);
    let args = HashMap::from([
        ("name".to_string(), client.name.clone()),
        ("until".to_string(), until.clone()),
    ]);
    auditlog::event(db, "", "", "renewal", "audit.renewal_ok", Some(&args));

    let event = EventMessage {
        kind: KIND_RENEW.to_string(),
        event: EVENT_RENEW.to_string(),
        clients: vec![client.clone()],
        time: Utc::now(),
        emoji: "🔄".to_string(),
        message: format!("• {} until {}\n", client.name, until),
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let sender_c = Arc::clone(sender);
        handle.spawn(async move {
            let _ = sender_c.send_event(event).await;
        });
    }
}
