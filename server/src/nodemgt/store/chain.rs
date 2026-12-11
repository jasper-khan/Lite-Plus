use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::database::dbcore::{format_db_time, parse_db_time};
use crate::nodemgt::cert;
use crate::nodemgt::inboundcfg;
use crate::nodemgt::models::{
    is_zero_time, Credential, ForwardChain, ForwardLanding, ForwardLink, Inbound, NodeUser,
    Outbound, Route, CERT_ISSUED, CORE_XRAY, RELAY_USERNAME_PREFIX, USER_ACTIVE, USER_KIND_RELAY,
};
use crate::nodemgt::store::route::{
    route_has_user_constraint, validate_source_user_overrides_ahead_of_conn,
};
use crate::nodemgt::store::{
    delete_user_conn, get_inbound_conn, get_outbound_conn, get_route_conn,
    hide_relay_subscriptions_conn, issue_credential_conn, keep_created_at_conn, list_certs_conn,
    list_credentials_conn, list_outbounds_conn, list_routes_conn, new_id, now,
    open_inbound_secrets, open_outbound_secrets, placeholders, reserved_outbound_tag,
    route_rule_inbound_id, row_to_user, upsert_outbound_conn, upsert_route_conn, upsert_user_conn,
    StoreError, StoreResult, SQLITE_CHUNK_SIZE, USER_SELECT_COLS,
};

pub const CHAIN_STRATEGY_NONE: &str = "none";
pub const CHAIN_STRATEGY_FAILOVER: &str = "failover";
pub const CHAIN_STRATEGY_URLTEST: &str = "urltest";
const CHAIN_GROUP_PROTOCOL: &str = "urltest";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainLandingView {
    pub id: String,
    pub landing_inbound_id: String,
    pub landing_name: String,
    pub landing_node_uuid: String,
    pub landing_protocol: String,
    pub landing_port: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainHopView {
    pub id: String,
    pub source_inbound_id: String,
    pub source_name: String,
    pub source_node_uuid: String,
    pub source_protocol: String,
    pub source_port: i32,
    pub outbound_id: String,
    pub route_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChainView {
    #[serde(flatten)]
    pub chain: ForwardChain,
    pub landings: Vec<ChainLandingView>,
    pub landing_names: Vec<String>,
    pub sources: Vec<ChainHopView>,
    pub source_names: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ChainUpsert {
    pub id: String,
    pub name: String,
    pub strategy: String,
    pub backup_direct: Option<bool>,
    pub fallback_direct: Option<bool>,
    pub landing_inbound_ids: Vec<String>,
    pub source_inbound_ids: Vec<String>,
    pub enabled: Option<bool>,
}

fn row_to_chain(r: &rusqlite::Row<'_>) -> rusqlite::Result<ForwardChain> {
    Ok(ForwardChain {
        id: r.get(0)?,
        name: r.get(1)?,
        strategy: r.get(2)?,
        backup_direct: r.get::<_, i64>(3)? != 0,
        fallback_direct: r.get::<_, i64>(4)? != 0,
        enabled: r.get::<_, i64>(5)? != 0,
        revision: r.get::<_, i64>(6)?.max(0) as u64,
        created_at: parse_db_time(r.get(7)?),
        updated_at: parse_db_time(r.get(8)?),
    })
}

fn row_to_landing(r: &rusqlite::Row<'_>) -> rusqlite::Result<ForwardLanding> {
    Ok(ForwardLanding {
        id: r.get(0)?,
        chain_id: r.get(1)?,
        landing_inbound_id: r.get(2)?,
        sort_index: r.get(3)?,
        created_at: parse_db_time(r.get(4)?),
        updated_at: parse_db_time(r.get(5)?),
    })
}

fn row_to_link(r: &rusqlite::Row<'_>) -> rusqlite::Result<ForwardLink> {
    Ok(ForwardLink {
        id: r.get(0)?,
        chain_id: r.get(1)?,
        source_inbound_id: r.get(2)?,
        outbound_id: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        route_id: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        sort_index: r.get(5)?,
        created_at: parse_db_time(r.get(6)?),
        updated_at: parse_db_time(r.get(7)?),
    })
}

pub(crate) fn list_chain_views_conn(
    conn: &Connection,
    node_uuid: &str,
) -> StoreResult<Vec<ChainView>> {
    let chains: Vec<ForwardChain> = {
        let mut stmt = conn.prepare(
            "SELECT id, name, strategy, backup_direct, fallback_direct, enabled, revision, created_at, updated_at
             FROM nodemgt_forward_chains ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_chain)?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    if chains.is_empty() {
        return Ok(Vec::new());
    }
    let chain_ids: Vec<String> = chains.iter().map(|c| c.id.clone()).collect();
    let mut landings_by_chain: HashMap<String, Vec<ForwardLanding>> = HashMap::new();
    let mut links_by_chain: HashMap<String, Vec<ForwardLink>> = HashMap::new();
    let mut inbound_id_set: HashSet<String> = HashSet::new();

    for chunk in chain_ids.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!(
            "SELECT id, chain_id, landing_inbound_id, sort_index, created_at, updated_at
             FROM nodemgt_forward_landings WHERE chain_id IN ({ph}) ORDER BY sort_index ASC, created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), row_to_landing)? {
            let l = item?;
            if !l.landing_inbound_id.is_empty() {
                inbound_id_set.insert(l.landing_inbound_id.clone());
            }
            landings_by_chain
                .entry(l.chain_id.clone())
                .or_default()
                .push(l);
        }

        let sql = format!(
            "SELECT id, chain_id, source_inbound_id, outbound_id, route_id, sort_index, created_at, updated_at
             FROM nodemgt_forward_links WHERE chain_id IN ({ph}) ORDER BY sort_index ASC, created_at ASC"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), row_to_link)? {
            let l = item?;
            if !l.source_inbound_id.is_empty() {
                inbound_id_set.insert(l.source_inbound_id.clone());
            }
            links_by_chain.entry(l.chain_id.clone()).or_default().push(l);
        }
    }

    let inbound_by_id = load_inbound_summaries_conn(conn, &inbound_id_set)?;
    let mut views = Vec::with_capacity(chains.len());
    for chain in chains {
        let cid = chain.id.clone();
        let view = assemble_chain_view(
            chain,
            landings_by_chain.get(&cid).map(Vec::as_slice).unwrap_or(&[]),
            links_by_chain.get(&cid).map(Vec::as_slice).unwrap_or(&[]),
            &inbound_by_id,
        );
        if !node_uuid.is_empty() && !chain_on_node(&view, node_uuid) {
            continue;
        }
        views.push(view);
    }
    Ok(views)
}

pub(crate) fn get_chain_view_conn(conn: &Connection, id: &str) -> StoreResult<ChainView> {
    let row = get_chain_conn(conn, id)?;
    chain_view_conn(conn, row)
}

pub(crate) fn upsert_chain_conn(
    conn: &Connection,
    input: ChainUpsert,
) -> StoreResult<(ChainView, Vec<String>)> {
    let existing = if !input.id.trim().is_empty() {
        match get_chain_conn(conn, input.id.trim()) {
            Ok(row) => Some(row),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    let strategy_raw = input.strategy.trim();
    let mut strategy = normalize_chain_strategy(strategy_raw).to_string();
    if strategy_raw.is_empty() {
        if let Some(ref ex) = existing {
            strategy = normalize_chain_strategy(&ex.strategy).to_string();
        }
    }
    let mut backup_direct = if let Some(b) = input.backup_direct {
        b
    } else if strategy_raw.is_empty() {
        existing.as_ref().map(|e| e.backup_direct).unwrap_or(false)
    } else {
        false
    };

    let mut landings = unique_ids(&input.landing_inbound_ids);
    if strategy == CHAIN_STRATEGY_FAILOVER && (backup_direct || landings.len() < 2) {
        if landings.is_empty() {
            return Err(StoreError::invalid("chain_landing_required"));
        }
        landings.truncate(1);
        backup_direct = true;
    } else if strategy == CHAIN_STRATEGY_FAILOVER {
        landings.truncate(2);
        backup_direct = false;
    } else if strategy == CHAIN_STRATEGY_URLTEST {
        if landings.len() < 2 {
            return Err(StoreError::invalid("chain_pool_required"));
        }
        backup_direct = false;
    } else {
        if landings.is_empty() {
            return Err(StoreError::invalid("chain_landing_required"));
        }
        landings.truncate(1);
        backup_direct = false;
        strategy = CHAIN_STRATEGY_NONE.to_string();
    }

    let sources = unique_ids(&input.source_inbound_ids);
    if sources.is_empty() {
        return Err(StoreError::invalid("chain_source_required"));
    }
    let landing_set: HashSet<&str> = landings.iter().map(String::as_str).collect();
    for id in &sources {
        if landing_set.contains(id.as_str()) {
            return Err(StoreError::invalid("chain_same_inbound"));
        }
    }

    let mut landing_rows = Vec::with_capacity(landings.len());
    for id in &landings {
        landing_rows.push(get_inbound_conn(conn, id)?);
    }
    let mut source_rows = Vec::with_capacity(sources.len());
    for id in &sources {
        let row = get_inbound_conn(conn, id)?;
        for landing in &landing_rows {
            chain_core_ok(&row.core, &landing.protocol)?;
        }
        source_rows.push(row);
    }

    chain_graph_ok_conn(conn, input.id.trim(), &landings, &sources)?;

    let chain_enabled = input
        .enabled
        .or_else(|| existing.as_ref().map(|e| e.enabled))
        .unwrap_or(true);
    for id in &sources {
        inbound_has_manual_forwarding_conn(conn, id)?;
        if !chain_enabled {
            continue;
        }
        let fallback_priority = match managed_route_for_source_conn(conn, id) {
            Ok(managed) => managed.priority,
            Err(e) if e.is_not_found() => 0,
            Err(e) => return Err(e),
        };
        validate_source_user_overrides_ahead_of_conn(conn, id, fallback_priority)?;
    }

    let before = if let Some(ref ex) = existing {
        chain_node_fingerprints_conn(conn, &ex.id)?
    } else {
        HashMap::new()
    };
    let mut had_grant: HashMap<String, bool> = HashMap::new();
    for landing in &landing_rows {
        had_grant.insert(landing.id.clone(), relay_grant_exists_conn(conn, &landing.id)?);
    }

    let fallback_direct = if !backup_direct
        && (strategy == CHAIN_STRATEGY_URLTEST || strategy == CHAIN_STRATEGY_FAILOVER)
    {
        input.fallback_direct.unwrap_or(false)
    } else {
        false
    };

    let mut chain = ForwardChain {
        id: input.id.trim().to_string(),
        name: input.name.trim().to_string(),
        strategy: strategy.clone(),
        backup_direct,
        fallback_direct,
        enabled: input.enabled.unwrap_or(true),
        ..Default::default()
    };
    if chain.name.is_empty() {
        chain.name = landing_rows[0].name.trim().to_string();
    }
    if let Some(ref ex) = existing {
        chain.created_at = ex.created_at;
        if input.enabled.is_none() {
            chain.enabled = ex.enabled;
        }
        if input.name.trim().is_empty() {
            chain.name = ex.name.clone();
        }
        if strategy_raw.is_empty() {
            chain.strategy = normalize_chain_strategy(&ex.strategy).to_string();
            if input.backup_direct.is_none() {
                chain.backup_direct = ex.backup_direct;
            }
            if input.fallback_direct.is_none() {
                chain.fallback_direct = ex.fallback_direct;
            }
        }
    }

    save_chain_conn(conn, &mut chain)?;
    let chain_id = chain.id.clone();
    replace_landings_conn(conn, &chain, &landing_rows)?;

    let mut extra_landing_nodes = Vec::new();
    for landing in &landing_rows {
        let (_, extra_inbounds) = ensure_relay_user_conn(conn, landing)?;
        for iid in extra_inbounds {
            match get_inbound_conn(conn, &iid) {
                Ok(inb) => extra_landing_nodes.push(inb.node_uuid),
                Err(e) if e.is_not_found() => {}
                Err(e) => return Err(e),
            }
        }
    }

    let mut keep = HashSet::new();
    let mut by_node: BTreeMap<String, Vec<Inbound>> = BTreeMap::new();
    for source in source_rows {
        by_node
            .entry(source.node_uuid.clone())
            .or_default()
            .push(source);
    }
    for (node_uuid, node_sources) in by_node {
        let group =
            materialize_node_hops_conn(conn, &chain, &landing_rows, &node_uuid, &node_sources[0].core)?;
        for (i, source) in node_sources.iter().enumerate() {
            let link = materialize_link_conn(conn, &chain, source, &group, i as i32)?;
            keep.insert(link.source_inbound_id);
        }
    }
    let _ = drop_unkept_links_conn(conn, &chain_id, &keep)?;
    drop_unused_managed_outbounds_conn(conn, &chain_id)?;

    let mut affected = changed_chain_nodes_conn(conn, &chain_id, &before, &landing_rows, &had_grant)?;
    affected.extend(extra_landing_nodes);
    affected = unique_ids(&affected);
    let view = get_chain_view_conn(conn, &chain_id)?;
    Ok((view, affected))
}

pub(crate) fn delete_chain_conn(conn: &Connection, id: &str) -> StoreResult<Vec<String>> {
    let id = id.trim();
    if id.is_empty() {
        return Err(StoreError::not_found());
    }
    let _ = get_chain_conn(conn, id)?;
    let mut affected = Vec::new();
    let landings = list_landings_for_chain_conn(conn, id)?;
    for row in landings {
        if let Ok(landing) = get_inbound_conn(conn, &row.landing_inbound_id) {
            affected.push(landing.node_uuid);
        }
    }
    let dropped = drop_unkept_links_conn(conn, id, &HashSet::new())?;
    affected.extend(dropped);
    drop_unused_managed_outbounds_conn(conn, id)?;
    conn.execute("DELETE FROM nodemgt_forward_landings WHERE chain_id = ?1", [id])?;
    conn.execute("DELETE FROM nodemgt_forward_chains WHERE id = ?1", [id])?;
    Ok(unique_ids(&affected))
}

pub(crate) fn detach_inbound_chains_conn(
    conn: &Connection,
    inbound_id: &str,
) -> StoreResult<Vec<String>> {
    let inbound_id = inbound_id.trim();
    if inbound_id.is_empty() {
        return Ok(Vec::new());
    }
    let mut affected = Vec::new();
    let chains = chains_using_inbound_conn(conn, inbound_id)?;
    for chain in chains {
        let mut landing_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodemgt_forward_landings WHERE chain_id = ?1",
            [&chain.id],
            |r| r.get(0),
        )?;
        let mut source_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodemgt_forward_links WHERE chain_id = ?1",
            [&chain.id],
            |r| r.get(0),
        )?;
        let landing_hit = conn.execute(
            "DELETE FROM nodemgt_forward_landings WHERE chain_id = ?1 AND landing_inbound_id = ?2",
            params![&chain.id, inbound_id],
        )? as i64;
        match link_by_source_conn(conn, inbound_id) {
            Ok(link) if link.chain_id == chain.id => {
                if let Ok(source) = get_inbound_conn(conn, inbound_id) {
                    affected.push(source.node_uuid);
                }
                conn.execute("DELETE FROM nodemgt_forward_links WHERE id = ?1", [&link.id])?;
                delete_managed_route_conn(conn, &link.route_id)?;
                delete_outbound_if_unused_conn(conn, &link.outbound_id)?;
                source_count -= 1;
            }
            Ok(_) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }
        landing_count -= landing_hit;
        if landing_count <= 0 || source_count <= 0 {
            match delete_chain_conn(conn, &chain.id) {
                Ok(nodes) => affected.extend(nodes),
                Err(e) if e.is_not_found() => {}
                Err(e) => return Err(e),
            }
            continue;
        }
        let nodes = rebuild_chain_hops_conn(conn, &chain)?;
        affected.extend(nodes);
    }
    Ok(unique_ids(&affected))
}

pub(crate) fn sync_chains_for_landing_conn(
    conn: &Connection,
    inbound_id: &str,
) -> StoreResult<Vec<String>> {
    let inbound_id = inbound_id.trim();
    if inbound_id.is_empty() {
        return Ok(Vec::new());
    }
    let chains = chains_using_inbound_conn(conn, inbound_id)?;
    let mut affected = Vec::new();
    for chain in chains {
        let view = chain_view_conn(conn, chain.clone())?;
        let source_ids: Vec<String> = view.sources.iter().map(|h| h.source_inbound_id.clone()).collect();
        let landing_ids: Vec<String> = view
            .landings
            .iter()
            .map(|l| l.landing_inbound_id.clone())
            .collect();
        if source_ids.is_empty() || landing_ids.is_empty() {
            continue;
        }
        let (strategy, backup, fallback) = interpret_chain_ha(
            &chain.strategy,
            chain.backup_direct,
            chain.fallback_direct,
            landing_ids.len(),
        );
        let (_, nodes) = upsert_chain_conn(
            conn,
            ChainUpsert {
                id: chain.id,
                name: chain.name,
                strategy: strategy.to_string(),
                backup_direct: Some(backup),
                fallback_direct: Some(fallback),
                landing_inbound_ids: landing_ids,
                source_inbound_ids: source_ids,
                enabled: Some(chain.enabled),
            },
        )?;
        affected.extend(nodes);
    }
    Ok(unique_ids(&affected))
}

pub(crate) fn chain_managed_outbound_conn(conn: &Connection, id: &str) -> bool {
    get_outbound_conn(conn, id)
        .map(|row| settings_flag(&row.settings_json, "chain_managed"))
        .unwrap_or(false)
}

pub(crate) fn chain_managed_route_conn(conn: &Connection, id: &str) -> bool {
    get_route_conn(conn, id)
        .map(|row| settings_flag(&row.rule_json, "chain_managed"))
        .unwrap_or(false)
}

pub(crate) fn inbound_bound_to_chain_conn(conn: &Connection, id: &str) -> bool {
    let id = id.trim();
    if id.is_empty() {
        return false;
    }
    conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_forward_links WHERE source_inbound_id = ?1",
        [id],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .unwrap_or(false)
}

fn inbound_has_manual_forwarding_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Ok(());
    }
    for row in list_routes_conn(conn, "")? {
        if settings_flag(&row.rule_json, "chain_managed") || route_has_user_constraint(&row.rule_json) {
            continue;
        }
        if route_rule_inbound_id(&row.rule_json) == id {
            return Err(StoreError::conflict("chain_route_in_use"));
        }
    }
    for row in list_outbounds_conn(conn, "")? {
        if settings_flag(&row.settings_json, "chain_managed") {
            continue;
        }
        if settings_string(&row.settings_json, "source_inbound_id") == id
            || settings_string(&row.settings_json, "landing_inbound_id") == id
        {
            return Err(StoreError::conflict("chain_outbound_in_use"));
        }
    }
    Ok(())
}

// ---- Internal chain helpers ----

struct InboundSummary {
    name: String,
    node_uuid: String,
    protocol: String,
    port: i32,
}

fn load_inbound_summaries_conn(
    conn: &Connection,
    ids: &HashSet<String>,
) -> StoreResult<HashMap<String, InboundSummary>> {
    let mut map = HashMap::new();
    let list: Vec<String> = ids.iter().cloned().collect();
    for chunk in list.chunks(SQLITE_CHUNK_SIZE) {
        let ph = placeholders(chunk.len());
        let p: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let sql = format!(
            "SELECT id, name, node_uuid, protocol, port FROM nodemgt_inbounds WHERE id IN ({ph})"
        );
        let mut stmt = conn.prepare(&sql)?;
        for item in stmt.query_map(p.as_slice(), |r| {
            Ok((
                r.get::<_, String>(0)?,
                InboundSummary {
                    name: r.get(1)?,
                    node_uuid: r.get(2)?,
                    protocol: r.get(3)?,
                    port: r.get(4)?,
                },
            ))
        })? {
            let (id, sum) = item?;
            map.insert(id, sum);
        }
    }
    Ok(map)
}

fn assemble_chain_view(
    mut row: ForwardChain,
    landings: &[ForwardLanding],
    links: &[ForwardLink],
    inbound_by_id: &HashMap<String, InboundSummary>,
) -> ChainView {
    row.strategy = normalize_chain_strategy(&row.strategy).to_string();
    let mut landing_views = Vec::with_capacity(landings.len());
    let mut landing_names = Vec::new();
    for item in landings {
        let mut hop = ChainLandingView {
            id: item.id.clone(),
            landing_inbound_id: item.landing_inbound_id.clone(),
            ..Default::default()
        };
        if let Some(inb) = inbound_by_id.get(&item.landing_inbound_id) {
            hop.landing_name = inb.name.clone();
            hop.landing_node_uuid = inb.node_uuid.clone();
            hop.landing_protocol = inb.protocol.clone();
            hop.landing_port = inb.port;
        }
        if !hop.landing_name.is_empty() {
            landing_names.push(hop.landing_name.clone());
        }
        landing_views.push(hop);
    }

    let mut source_views = Vec::with_capacity(links.len());
    let mut source_names = Vec::new();
    for link in links {
        let mut hop = ChainHopView {
            id: link.id.clone(),
            source_inbound_id: link.source_inbound_id.clone(),
            outbound_id: link.outbound_id.clone(),
            route_id: link.route_id.clone(),
            ..Default::default()
        };
        if let Some(inb) = inbound_by_id.get(&link.source_inbound_id) {
            hop.source_name = inb.name.clone();
            hop.source_node_uuid = inb.node_uuid.clone();
            hop.source_protocol = inb.protocol.clone();
            hop.source_port = inb.port;
        }
        if !hop.source_name.is_empty() {
            source_names.push(hop.source_name.clone());
        }
        source_views.push(hop);
    }

    let (st, bd, fd) = interpret_chain_ha(
        &row.strategy,
        row.backup_direct,
        row.fallback_direct,
        landing_views.len(),
    );
    row.strategy = st.to_string();
    row.backup_direct = bd;
    row.fallback_direct = fd;
    ChainView {
        chain: row,
        landings: landing_views,
        landing_names,
        sources: source_views,
        source_names,
    }
}

fn chain_view_conn(conn: &Connection, row: ForwardChain) -> StoreResult<ChainView> {
    let landings = list_landings_for_chain_conn(conn, &row.id)?;
    let links = list_links_for_chain_conn(conn, &row.id)?;
    let mut ids = HashSet::new();
    for l in &landings {
        if !l.landing_inbound_id.is_empty() {
            ids.insert(l.landing_inbound_id.clone());
        }
    }
    for l in &links {
        if !l.source_inbound_id.is_empty() {
            ids.insert(l.source_inbound_id.clone());
        }
    }
    let map = load_inbound_summaries_conn(conn, &ids)?;
    Ok(assemble_chain_view(row, &landings, &links, &map))
}

fn chain_on_node(view: &ChainView, node_uuid: &str) -> bool {
    view.landings.iter().any(|l| l.landing_node_uuid == node_uuid)
        || view.sources.iter().any(|s| s.source_node_uuid == node_uuid)
}

fn get_chain_conn(conn: &Connection, id: &str) -> StoreResult<ForwardChain> {
    let id = id.trim();
    if id.is_empty() {
        return Err(StoreError::not_found());
    }
    conn.query_row(
        "SELECT id, name, strategy, backup_direct, fallback_direct, enabled, revision, created_at, updated_at
         FROM nodemgt_forward_chains WHERE id = ?1",
        [id],
        row_to_chain,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

fn save_chain_conn(conn: &Connection, row: &mut ForwardChain) -> StoreResult<()> {
    if row.id.is_empty() {
        row.id = new_id();
    }
    keep_created_at_conn(conn, "nodemgt_forward_chains", &row.id, &mut row.created_at);
    row.updated_at = now();
    if is_zero_time(&row.created_at) {
        row.created_at = row.updated_at;
    }
    conn.execute(
        "INSERT INTO nodemgt_forward_chains
            (id, name, strategy, backup_direct, fallback_direct, enabled, revision, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(id) DO UPDATE SET
            name=excluded.name, strategy=excluded.strategy, backup_direct=excluded.backup_direct,
            fallback_direct=excluded.fallback_direct, enabled=excluded.enabled, revision=excluded.revision,
            created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &row.id,
            &row.name,
            &row.strategy,
            if row.backup_direct { 1 } else { 0 },
            if row.fallback_direct { 1 } else { 0 },
            if row.enabled { 1 } else { 0 },
            row.revision as i64,
            format_db_time(row.created_at),
            format_db_time(row.updated_at),
        ],
    )?;
    Ok(())
}

fn list_landings_for_chain_conn(
    conn: &Connection,
    chain_id: &str,
) -> StoreResult<Vec<ForwardLanding>> {
    let mut stmt = conn.prepare(
        "SELECT id, chain_id, landing_inbound_id, sort_index, created_at, updated_at
         FROM nodemgt_forward_landings WHERE chain_id = ?1 ORDER BY sort_index ASC, created_at ASC",
    )?;
    let rows = stmt
        .query_map([chain_id], row_to_landing)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn list_links_for_chain_conn(conn: &Connection, chain_id: &str) -> StoreResult<Vec<ForwardLink>> {
    let mut stmt = conn.prepare(
        "SELECT id, chain_id, source_inbound_id, outbound_id, route_id, sort_index, created_at, updated_at
         FROM nodemgt_forward_links WHERE chain_id = ?1 ORDER BY sort_index ASC, created_at ASC",
    )?;
    let rows = stmt
        .query_map([chain_id], row_to_link)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn chains_using_inbound_conn(
    conn: &Connection,
    inbound_id: &str,
) -> StoreResult<Vec<ForwardChain>> {
    let inbound_id = inbound_id.trim();
    let mut ids: HashSet<String> = HashSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT chain_id FROM nodemgt_forward_landings WHERE landing_inbound_id = ?1",
        )?;
        for item in stmt.query_map([inbound_id], |r| r.get::<_, String>(0))? {
            ids.insert(item?);
        }
    }
    match link_by_source_conn(conn, inbound_id) {
        Ok(link) => {
            ids.insert(link.chain_id);
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<String> = ids.into_iter().collect();
    let ph = placeholders(keys.len());
    let p: Vec<&dyn rusqlite::ToSql> = keys.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let sql = format!(
        "SELECT id, name, strategy, backup_direct, fallback_direct, enabled, revision, created_at, updated_at
         FROM nodemgt_forward_chains WHERE id IN ({ph}) ORDER BY created_at ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(p.as_slice(), row_to_chain)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn replace_landings_conn(
    conn: &Connection,
    chain: &ForwardChain,
    landings: &[Inbound],
) -> StoreResult<()> {
    conn.execute("DELETE FROM nodemgt_forward_landings WHERE chain_id = ?1", [&chain.id])?;
    let ts = format_db_time(now());
    for (i, landing) in landings.iter().enumerate() {
        conn.execute(
            "INSERT INTO nodemgt_forward_landings (id, chain_id, landing_inbound_id, sort_index, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![new_id(), &chain.id, &landing.id, i as i32, &ts, &ts],
        )?;
    }
    Ok(())
}

fn chain_graph_ok_conn(
    conn: &Connection,
    chain_id: &str,
    landings: &[String],
    sources: &[String],
) -> StoreResult<()> {
    let mut landings_of: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT chain_id, landing_inbound_id FROM nodemgt_forward_landings")?;
        for item in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (cid, lid) = item?;
            if cid == chain_id {
                continue;
            }
            landings_of.entry(cid).or_default().push(lid);
        }
    }
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT chain_id, source_inbound_id FROM nodemgt_forward_links")?;
        for item in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (cid, sid) = item?;
            if cid == chain_id {
                continue;
            }
            if let Some(ls) = landings_of.get(&cid) {
                edges.entry(sid).or_default().extend(ls.iter().cloned());
            }
        }
    }
    let mut source_set = HashSet::new();
    for source in sources {
        source_set.insert(source.clone());
        match link_by_source_conn(conn, source) {
            Ok(owned) if owned.chain_id != chain_id => {
                return Err(StoreError::conflict("chain_source_in_use"));
            }
            Ok(_) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e),
        }
        edges
            .entry(source.clone())
            .or_default()
            .extend(landings.iter().cloned());
    }
    for landing in landings {
        if chain_reaches_any(&edges, landing, &source_set) {
            return Err(StoreError::invalid("chain_cycle"));
        }
    }
    Ok(())
}

fn chain_reaches_any(
    edges: &HashMap<String, Vec<String>>,
    start: &str,
    targets: &HashSet<String>,
) -> bool {
    let mut seen = HashSet::new();
    let mut q = VecDeque::new();
    q.push_back(start.to_string());
    while let Some(cur) = q.pop_front() {
        if targets.contains(&cur) {
            return true;
        }
        if !seen.insert(cur.clone()) {
            continue;
        }
        if let Some(nexts) = edges.get(&cur) {
            for n in nexts {
                q.push_back(n.clone());
            }
        }
    }
    false
}

fn link_by_source_conn(conn: &Connection, source_id: &str) -> StoreResult<ForwardLink> {
    conn.query_row(
        "SELECT id, chain_id, source_inbound_id, outbound_id, route_id, sort_index, created_at, updated_at
         FROM nodemgt_forward_links WHERE source_inbound_id = ?1",
        [source_id.trim()],
        row_to_link,
    )
    .optional()?
    .ok_or_else(StoreError::not_found)
}

fn materialize_node_hops_conn(
    conn: &Connection,
    chain: &ForwardChain,
    landings: &[Inbound],
    node_uuid: &str,
    core: &str,
) -> StoreResult<Outbound> {
    let mut hops = Vec::with_capacity(landings.len());
    let mut ids = Vec::with_capacity(landings.len());
    for landing in landings {
        let hop = upsert_hop_outbound_conn(conn, chain, landing, node_uuid, core)?;
        ids.push(hop.id.clone());
        hops.push(hop);
    }
    if !chain_needs_group(chain, hops.len()) {
        return Ok(hops.remove(0));
    }
    upsert_group_outbound_conn(conn, chain, node_uuid, core, &ids)
}

fn chain_needs_group(chain: &ForwardChain, landing_count: usize) -> bool {
    match normalize_chain_strategy(&chain.strategy) {
        CHAIN_STRATEGY_FAILOVER => chain.backup_direct || landing_count > 1 || chain.fallback_direct,
        CHAIN_STRATEGY_URLTEST => landing_count > 1 || chain.fallback_direct,
        _ => false,
    }
}

fn materialize_link_conn(
    conn: &Connection,
    chain: &ForwardChain,
    source: &Inbound,
    outbound: &Outbound,
    sort: i32,
) -> StoreResult<ForwardLink> {
    let mut link = match link_by_source_conn(conn, &source.id) {
        Ok(mut existing) => {
            existing.chain_id = chain.id.clone();
            existing.sort_index = sort;
            existing
        }
        Err(e) if e.is_not_found() => ForwardLink {
            chain_id: chain.id.clone(),
            source_inbound_id: source.id.clone(),
            sort_index: sort,
            ..Default::default()
        },
        Err(e) => return Err(e),
    };
    let route = upsert_managed_route_conn(conn, chain, source, outbound)?;
    link.outbound_id = outbound.id.clone();
    link.route_id = route.id;
    if link.id.is_empty() {
        link.id = new_id();
    }
    keep_created_at_conn(conn, "nodemgt_forward_links", &link.id, &mut link.created_at);
    link.updated_at = now();
    if is_zero_time(&link.created_at) {
        link.created_at = link.updated_at;
    }
    conn.execute(
        "INSERT INTO nodemgt_forward_links
            (id, chain_id, source_inbound_id, outbound_id, route_id, sort_index, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(id) DO UPDATE SET
            chain_id=excluded.chain_id, source_inbound_id=excluded.source_inbound_id,
            outbound_id=excluded.outbound_id, route_id=excluded.route_id,
            sort_index=excluded.sort_index, created_at=excluded.created_at, updated_at=excluded.updated_at",
        params![
            &link.id,
            &link.chain_id,
            &link.source_inbound_id,
            &link.outbound_id,
            &link.route_id,
            link.sort_index,
            format_db_time(link.created_at),
            format_db_time(link.updated_at),
        ],
    )?;
    Ok(link)
}

fn upsert_hop_outbound_conn(
    conn: &Connection,
    chain: &ForwardChain,
    landing: &Inbound,
    node_uuid: &str,
    core: &str,
) -> StoreResult<Outbound> {
    let settings = outbound_settings_from_landing_conn(conn, &chain.id, landing)?;
    let mut row = Outbound {
        node_uuid: node_uuid.to_string(),
        core: core.to_string(),
        name: managed_outbound_name(landing),
        protocol: landing.protocol.clone(),
        settings_json: settings,
        enabled: chain.enabled,
        ..Default::default()
    };
    match managed_outbound_on_node_conn(conn, node_uuid, &landing.id) {
        Ok(existing) if !settings_flag(&existing.settings_json, "chain_group") => {
            row.id = existing.id.clone();
            row.created_at = existing.created_at;
            row.name = existing.name.clone();
            if outbound_config_equal(&existing, &row) {
                return Ok(existing);
            }
        }
        Ok(_) => {}
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    upsert_outbound_conn(conn, &mut row)?;
    Ok(row)
}

fn upsert_group_outbound_conn(
    conn: &Connection,
    chain: &ForwardChain,
    node_uuid: &str,
    core: &str,
    member_ids: &[String],
) -> StoreResult<Outbound> {
    let strategy = normalize_chain_strategy(&chain.strategy);
    let proto = if strategy == CHAIN_STRATEGY_FAILOVER {
        "failover"
    } else {
        CHAIN_GROUP_PROTOCOL
    };
    let settings = json!({
        "chain_id": chain.id,
        "chain_managed": true,
        "chain_group": true,
        "strategy": strategy,
        "backup_direct": chain.backup_direct,
        "fallback_direct": chain.fallback_direct,
        "member_ids": member_ids,
        "interval": "1m",
    })
    .to_string();
    let mut row = Outbound {
        node_uuid: node_uuid.to_string(),
        core: core.to_string(),
        name: format!("chain-{}-{}", short_id(&chain.id), short_id(node_uuid)),
        protocol: proto.to_string(),
        settings_json: settings,
        enabled: chain.enabled,
        ..Default::default()
    };
    match managed_group_on_node_conn(conn, node_uuid, &chain.id) {
        Ok(existing) => {
            row.id = existing.id.clone();
            row.created_at = existing.created_at;
            row.name = existing.name.clone();
            if outbound_config_equal(&existing, &row) {
                return Ok(existing);
            }
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    upsert_outbound_conn(conn, &mut row)?;
    Ok(row)
}

fn managed_group_on_node_conn(
    conn: &Connection,
    node_uuid: &str,
    chain_id: &str,
) -> StoreResult<Outbound> {
    for row in list_outbounds_conn(conn, node_uuid)? {
        if settings_string(&row.settings_json, "chain_id") == chain_id
            && settings_flag(&row.settings_json, "chain_group")
        {
            return Ok(row);
        }
    }
    Err(StoreError::not_found())
}

fn drop_unused_managed_outbounds_conn(conn: &Connection, chain_id: &str) -> StoreResult<()> {
    let rows = list_outbounds_conn(conn, "")?;
    let links = list_links_for_chain_conn(conn, chain_id)?;
    let used: HashSet<String> = links.into_iter().map(|l| l.outbound_id).collect();
    for row in &rows {
        if settings_string(&row.settings_json, "chain_id") != chain_id
            || !settings_flag(&row.settings_json, "chain_managed")
        {
            continue;
        }
        if settings_flag(&row.settings_json, "chain_group") {
            if !used.contains(&row.id) {
                conn.execute("DELETE FROM nodemgt_outbounds WHERE id = ?1", [&row.id])?;
            }
            continue;
        }
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nodemgt_forward_links WHERE outbound_id = ?1",
            [&row.id],
            |r| r.get(0),
        )?;
        if n > 0 {
            continue;
        }
        let mut keep = false;
        for other in &rows {
            if !settings_flag(&other.settings_json, "chain_group") {
                continue;
            }
            // Only active groups (skip groups just deleted above)
            if settings_string(&other.settings_json, "chain_id") == chain_id && !used.contains(&other.id) {
                continue;
            }
            if settings_string_list(&other.settings_json, "member_ids")
                .iter()
                .any(|id| id == &row.id)
            {
                keep = true;
                break;
            }
        }
        if !keep {
            conn.execute("DELETE FROM nodemgt_outbounds WHERE id = ?1", [&row.id])?;
        }
    }
    Ok(())
}

fn upsert_managed_route_conn(
    conn: &Connection,
    chain: &ForwardChain,
    source: &Inbound,
    outbound: &Outbound,
) -> StoreResult<Route> {
    let rule = json!({
        "inbound_id": source.id,
        "outbound_id": outbound.id,
        "chain_id": chain.id,
        "chain_managed": true,
        "domain": "",
        "ip": "",
        "network": "",
        "protocol": "",
        "port": "",
        "source": "",
    })
    .to_string();
    let mut row = Route {
        node_uuid: source.node_uuid.clone(),
        name: managed_route_name(source),
        priority: 0,
        rule_json: rule,
        enabled: chain.enabled,
        ..Default::default()
    };
    match managed_route_for_source_conn(conn, &source.id) {
        Ok(existing) => {
            row.id = existing.id.clone();
            row.created_at = existing.created_at;
            row.name = existing.name.clone();
            row.priority = existing.priority;
            if route_config_equal(&existing, &row) {
                return Ok(existing);
            }
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    upsert_route_conn(conn, &mut row)?;
    Ok(row)
}

fn managed_outbound_on_node_conn(
    conn: &Connection,
    node_uuid: &str,
    landing_id: &str,
) -> StoreResult<Outbound> {
    for row in list_outbounds_conn(conn, node_uuid)? {
        if settings_flag(&row.settings_json, "chain_group") {
            continue;
        }
        if settings_string(&row.settings_json, "landing_inbound_id") == landing_id
            && settings_flag(&row.settings_json, "chain_managed")
        {
            return Ok(row);
        }
    }
    Err(StoreError::not_found())
}

pub(crate) fn managed_route_for_source_conn(
    conn: &Connection,
    source_id: &str,
) -> StoreResult<Route> {
    for row in list_routes_conn(conn, "")? {
        if settings_string(&row.rule_json, "inbound_id") == source_id
            && settings_flag(&row.rule_json, "chain_managed")
        {
            return Ok(row);
        }
    }
    Err(StoreError::not_found())
}

fn drop_unkept_links_conn(
    conn: &Connection,
    chain_id: &str,
    keep: &HashSet<String>,
) -> StoreResult<Vec<String>> {
    let links = list_links_for_chain_conn(conn, chain_id)?;
    let mut affected = Vec::new();
    for link in links {
        if keep.contains(&link.source_inbound_id) {
            continue;
        }
        if let Ok(source) = get_inbound_conn(conn, &link.source_inbound_id) {
            affected.push(source.node_uuid);
        }
        conn.execute("DELETE FROM nodemgt_forward_links WHERE id = ?1", [&link.id])?;
        delete_managed_route_conn(conn, &link.route_id)?;
        delete_outbound_if_unused_conn(conn, &link.outbound_id)?;
    }
    Ok(affected)
}

fn delete_managed_route_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Ok(());
    }
    conn.execute("DELETE FROM nodemgt_routes WHERE id = ?1", [id])?;
    Ok(())
}

fn delete_outbound_if_unused_conn(conn: &Connection, id: &str) -> StoreResult<()> {
    let id = id.trim();
    if id.is_empty() {
        return Ok(());
    }
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_forward_links WHERE outbound_id = ?1",
        [id],
        |r| r.get(0),
    )?;
    if n == 0 {
        conn.execute("DELETE FROM nodemgt_outbounds WHERE id = ?1", [id])?;
    }
    Ok(())
}

fn rebuild_chain_hops_conn(conn: &Connection, chain: &ForwardChain) -> StoreResult<Vec<String>> {
    let before = chain_node_fingerprints_conn(conn, &chain.id)?;
    let view = chain_view_conn(conn, chain.clone())?;
    let mut landing_rows = Vec::with_capacity(view.landings.len());
    for l in &view.landings {
        landing_rows.push(get_inbound_conn(conn, &l.landing_inbound_id)?);
    }
    let mut by_node: BTreeMap<String, Vec<Inbound>> = BTreeMap::new();
    for hop in &view.sources {
        let src = get_inbound_conn(conn, &hop.source_inbound_id)?;
        by_node.entry(src.node_uuid.clone()).or_default().push(src);
    }
    let mut keep = HashSet::new();
    for (node_uuid, node_sources) in by_node {
        let group = materialize_node_hops_conn(
            conn,
            chain,
            &landing_rows,
            &node_uuid,
            &node_sources[0].core,
        )?;
        for (i, src) in node_sources.iter().enumerate() {
            let link = materialize_link_conn(conn, chain, src, &group, i as i32)?;
            keep.insert(link.source_inbound_id);
        }
    }
    let _ = drop_unkept_links_conn(conn, &chain.id, &keep)?;
    drop_unused_managed_outbounds_conn(conn, &chain.id)?;
    let after = chain_node_fingerprints_conn(conn, &chain.id)?;
    Ok(diff_node_fingerprints(&before, &after))
}

fn ensure_relay_user_conn(
    conn: &Connection,
    landing: &Inbound,
) -> StoreResult<(NodeUser, Vec<String>)> {
    let (user, extra_inbounds) = match shared_relay_user_conn(conn) {
        Ok(res) => res,
        Err(e) if e.is_not_found() => {
            let mut u = NodeUser {
                username: RELAY_USERNAME_PREFIX.to_string(),
                display_name: "relay".to_string(),
                kind: USER_KIND_RELAY.to_string(),
                status: USER_ACTIVE.to_string(),
                ..Default::default()
            };
            upsert_user_conn(conn, &mut u)?;
            let _ = issue_credential_conn(conn, &u.id, "uuid", "", None)?;
            (u, Vec::new())
        }
        Err(e) => return Err(e),
    };
    ensure_grant_conn(conn, &user.id, &landing.id)?;
    hide_relay_subscriptions_conn(conn)?;
    Ok((user, extra_inbounds))
}

fn shared_relay_user_conn(conn: &Connection) -> StoreResult<(NodeUser, Vec<String>)> {
    let prefix = format!("{RELAY_USERNAME_PREFIX}%");
    let sql = format!(
        "SELECT {USER_SELECT_COLS} FROM nodemgt_node_users
         WHERE kind = ?1 OR username LIKE ?2 ORDER BY created_at ASC"
    );
    let users: Vec<NodeUser> = {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![USER_KIND_RELAY, &prefix], row_to_user)?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    if users.is_empty() {
        return Err(StoreError::not_found());
    }
    let keeper = users
        .iter()
        .find(|u| u.username == RELAY_USERNAME_PREFIX)
        .cloned()
        .unwrap_or_else(|| users[0].clone());
    let mut extra_inbounds = Vec::new();
    for u in &users {
        if u.id == keeper.id {
            continue;
        }
        let iids: Vec<String> = {
            let mut stmt = conn.prepare("SELECT inbound_id FROM nodemgt_grants WHERE user_id = ?1")?;
            let rows = stmt
                .query_map([&u.id], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        for iid in iids {
            extra_inbounds.push(iid.clone());
            ensure_grant_conn(conn, &keeper.id, &iid)?;
        }
        delete_user_conn(conn, &u.id)?;
    }
    Ok((keeper, unique_ids(&extra_inbounds)))
}

fn relay_user_for_inbound_conn(conn: &Connection, inbound_id: &str) -> StoreResult<NodeUser> {
    let sql = format!(
        "SELECT u.{cols} FROM nodemgt_node_users u
         JOIN nodemgt_grants g ON g.user_id = u.id
         WHERE g.inbound_id = ?1 AND u.kind = ?2
         ORDER BY u.created_at ASC LIMIT 1",
        cols = USER_SELECT_COLS
            .split(',')
            .map(|c| format!("u.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ")
            .trim_start_matches("u.")
    );
    conn.query_row(&sql, params![inbound_id, USER_KIND_RELAY], row_to_user)
        .optional()?
        .ok_or_else(StoreError::not_found)
}

pub(crate) fn ensure_grant_conn(
    conn: &Connection,
    user_id: &str,
    inbound_id: &str,
) -> StoreResult<()> {
    let user_id = user_id.trim();
    let inbound_id = inbound_id.trim();
    if user_id.is_empty() || inbound_id.is_empty() {
        return Err(StoreError::invalid("grant required"));
    }
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM nodemgt_grants WHERE user_id = ?1 AND inbound_id = ?2",
        params![user_id, inbound_id],
        |r| r.get(0),
    )?;
    if n > 0 {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO nodemgt_grants (id, user_id, inbound_id, created_at) VALUES (?1,?2,?3,?4)",
        params![new_id(), user_id, inbound_id, format_db_time(now())],
    )?;
    Ok(())
}

fn outbound_settings_from_landing_conn(
    conn: &Connection,
    chain_id: &str,
    landing: &Inbound,
) -> StoreResult<String> {
    let opened = open_inbound_secrets(landing.clone());
    let cfg = inboundcfg::parse(&opened.settings_json);
    let Some((host, port)) = landing_dial_conn(conn, landing, &cfg) else {
        return Err(StoreError::invalid("chain_no_address"));
    };
    let (user, _) = ensure_relay_user_conn(conn, landing)?;
    let creds = list_credentials_conn(conn, &user.id)?;
    let (uuid, mut secret) = relay_secret(&creds);
    if uuid.is_empty() && secret.is_empty() && !http_like(&landing.protocol) {
        return Err(StoreError::invalid("empty secret"));
    }
    if secret.is_empty() {
        secret = uuid.clone();
    }
    let mut password = secret.clone();
    if landing.protocol.eq_ignore_ascii_case("shadowsocks") {
        let method = if cfg.ss_method.is_empty() {
            inboundcfg::default_ss_method().to_string()
        } else {
            cfg.ss_method.clone()
        };
        if inboundcfg::is_ss2022(&method) {
            password = inboundcfg::ss2022_share_password(&cfg.ss_password, &secret, &landing.id, &method);
        }
    }
    let mut username = String::new();
    if http_like(&landing.protocol) {
        if let Some(acc) = cfg.accounts.first() {
            username = acc.user.clone();
            if !acc.pass.is_empty() {
                password = acc.pass.clone();
            }
        } else {
            username = user.username.clone();
        }
    }
    let transport = if cfg.transport.is_empty() {
        inboundcfg::default_transport(&landing.protocol).to_string()
    } else {
        cfg.transport.clone()
    };
    let security = if cfg.security.is_empty() {
        inboundcfg::default_security(&landing.protocol).to_string()
    } else {
        cfg.security.clone()
    };
    let mut sni = inboundcfg::share_sni(&cfg);
    if sni.is_empty() && security.eq_ignore_ascii_case("tls") {
        sni = cert_domain_conn(conn, &landing.node_uuid, &cfg.cert_id);
    }
    let fingerprint = if landing.protocol.eq_ignore_ascii_case("hysteria2")
        || landing.protocol.eq_ignore_ascii_case("tuic")
    {
        String::new()
    } else {
        cfg.fingerprint.clone()
    };

    let mut item = serde_json::Map::new();
    item.insert("address".into(), json!(host));
    item.insert("port".into(), json!(port));
    item.insert("username".into(), json!(username));
    item.insert("password".into(), json!(password));
    item.insert("uuid".into(), json!(uuid));
    item.insert("flow".into(), json!(cfg.flow));
    item.insert("domain_strategy".into(), json!("AsIs"));
    item.insert("transport".into(), json!(transport));
    item.insert("security".into(), json!(security));
    item.insert("sni".into(), json!(sni));
    item.insert("alpn".into(), json!(cfg.alpn.trim()));
    item.insert("fingerprint".into(), json!(fingerprint));
    item.insert("ws_path".into(), json!(cfg.ws_path));
    item.insert("ws_host".into(), json!(cfg.ws_host));
    item.insert("grpc_service".into(), json!(cfg.grpc_service));
    item.insert("ss_method".into(), json!(cfg.ss_method));
    item.insert("reality_public_key".into(), json!(cfg.reality_public_key));
    item.insert("reality_short_id".into(), json!(cfg.reality_short_id));
    item.insert("spider_x".into(), json!(cfg.spider_x));
    item.insert("source_inbound_id".into(), json!(landing.id));
    item.insert("landing_inbound_id".into(), json!(landing.id));
    item.insert("chain_id".into(), json!(chain_id));
    item.insert("chain_managed".into(), json!(true));
    if landing.protocol.eq_ignore_ascii_case("shadowsocks") {
        let method = if cfg.ss_method.is_empty() {
            inboundcfg::default_ss_method().to_string()
        } else {
            cfg.ss_method.clone()
        };
        item.insert("ss_method".into(), json!(method));
        item.insert("ss_network".into(), json!(inboundcfg::effective_ss_network(&cfg)));
        item.insert("transport".into(), json!("tcp"));
    }
    Ok(Value::Object(item).to_string())
}

fn landing_dial_conn(
    conn: &Connection,
    landing: &Inbound,
    cfg: &inboundcfg::Settings,
) -> Option<(String, i32)> {
    let (ipv4, ipv6) = node_ips_conn(conn, &landing.node_uuid);
    let cert_dom = cert_domain_conn(conn, &landing.node_uuid, &cfg.cert_id);
    let raw_host = match inboundcfg::normalize_share_strategy(&cfg.share_strategy) {
        "listen" => unwrap_host(&landing.listen),
        "other" => cfg.public_host.trim().to_string(),
        "none" => {
            if !cfg.public_host.trim().is_empty() {
                cfg.public_host.trim().to_string()
            } else if !cfg.tls_domain.trim().is_empty() {
                cfg.tls_domain.trim().to_string()
            } else if !cert_dom.is_empty() {
                cert_dom
            } else {
                let sh = stack_host(&cfg.stack, &ipv4, &ipv6);
                if !sh.is_empty() {
                    sh
                } else {
                    unwrap_host(&landing.listen)
                }
            }
        }
        _ => {
            if !cfg.tls_domain.trim().is_empty() {
                cfg.tls_domain.trim().to_string()
            } else if !cert_dom.is_empty() {
                cert_dom
            } else {
                stack_host(&cfg.stack, &ipv4, &ipv6)
            }
        }
    };
    let host = canonical_host(&raw_host);
    let port = if cfg.public_port > 0 && cfg.public_port <= 65535 {
        cfg.public_port
    } else {
        landing.port
    };
    if inboundcfg::is_wildcard_listen(&host) || host.is_empty() || port <= 0 || port > 65535 {
        None
    } else {
        Some((host, port))
    }
}

pub(crate) fn node_ips_conn(conn: &Connection, node_uuid: &str) -> (String, String) {
    let node_uuid = node_uuid.trim();
    if node_uuid.is_empty() {
        return (String::new(), String::new());
    }
    conn.query_row(
        "SELECT COALESCE(ipv4, ''), COALESCE(ipv6, '') FROM clients WHERE uuid = ?1 LIMIT 1",
        [node_uuid],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )
    .map(|(v4, v6)| (v4.trim().to_string(), v6.trim().to_string()))
    .unwrap_or_default()
}

fn cert_domain_conn(conn: &Connection, node_uuid: &str, cert_id: &str) -> String {
    let Ok(certs) = list_certs_conn(conn, node_uuid) else {
        return String::new();
    };
    if !cert_id.is_empty() {
        for row in &certs {
            if row.status.trim().eq_ignore_ascii_case(CERT_ISSUED) && row.id == cert_id {
                let d = cert::usable_share_host(&row.domain, &row.share_domain);
                if !d.is_empty() {
                    return d;
                }
            }
        }
    }
    for row in &certs {
        if row.status.trim().eq_ignore_ascii_case(CERT_ISSUED) {
            let d = cert::usable_share_host(&row.domain, &row.share_domain);
            if !d.is_empty() {
                return d;
            }
        }
    }
    String::new()
}

fn chain_core_ok(source_core: &str, landing_proto: &str) -> StoreResult<()> {
    if source_core.trim().eq_ignore_ascii_case(CORE_XRAY)
        && matches!(
            landing_proto.trim().to_ascii_lowercase().as_str(),
            "hysteria2" | "tuic" | "anytls"
        )
    {
        return Err(StoreError::invalid("chain_core_mismatch"));
    }
    Ok(())
}

fn http_like(protocol: &str) -> bool {
    matches!(protocol.trim().to_ascii_lowercase().as_str(), "http" | "socks")
}

fn relay_secret(creds: &[Credential]) -> (String, String) {
    let mut id = String::new();
    let mut secret = String::new();
    for c in creds {
        if !c.enabled {
            continue;
        }
        if id.is_empty() && !c.uuid.trim().is_empty() {
            id = c.uuid.trim().to_string();
        }
        if secret.is_empty() && !c.secret_material.trim().is_empty() {
            secret = c.secret_material.trim().to_string();
        }
    }
    (id, secret)
}

pub(crate) fn normalize_chain_strategy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        CHAIN_STRATEGY_URLTEST => CHAIN_STRATEGY_URLTEST,
        CHAIN_STRATEGY_FAILOVER => CHAIN_STRATEGY_FAILOVER,
        _ => CHAIN_STRATEGY_NONE,
    }
}

fn interpret_chain_ha(
    strategy: &str,
    backup_direct: bool,
    fallback_direct: bool,
    landing_count: usize,
) -> (&'static str, bool, bool) {
    let strategy = normalize_chain_strategy(strategy);
    if landing_count <= 1 {
        if strategy == CHAIN_STRATEGY_URLTEST {
            return (CHAIN_STRATEGY_NONE, false, false);
        }
        if strategy == CHAIN_STRATEGY_FAILOVER && !backup_direct {
            if fallback_direct {
                return (CHAIN_STRATEGY_FAILOVER, true, false);
            }
            return (CHAIN_STRATEGY_NONE, false, false);
        }
    }
    if strategy == CHAIN_STRATEGY_NONE || backup_direct {
        return (
            strategy,
            backup_direct && strategy == CHAIN_STRATEGY_FAILOVER,
            false,
        );
    }
    (strategy, false, fallback_direct)
}

fn managed_outbound_name(landing: &Inbound) -> String {
    let short = short_id(&landing.id);
    let name = landing.name.trim();
    if name.is_empty() || reserved_outbound_tag(&format!("relay-{name}")) {
        format!("relay-{short}")
    } else {
        format!("relay-{name}-{short}")
    }
}

fn managed_route_name(source: &Inbound) -> String {
    let name = source.name.trim();
    if name.is_empty() {
        format!("chain-{}", short_id(&source.id))
    } else {
        format!("chain-{name}")
    }
}

pub(crate) fn short_id(id: &str) -> String {
    let cleaned = id.trim().replace('-', "");
    cleaned.chars().take(8).collect()
}

pub(crate) fn settings_flag(raw: &str, key: &str) -> bool {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    match m.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        _ => false,
    }
}

pub(crate) fn settings_string(raw: &str, key: &str) -> String {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(raw) else {
        return String::new();
    };
    m.get(key)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn settings_string_list(raw: &str, key: &str) -> Vec<String> {
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(Value::Array(arr)) = m.get(key) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            let t = s.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
    }
    out
}

fn changed_chain_nodes_conn(
    conn: &Connection,
    chain_id: &str,
    before: &HashMap<String, String>,
    landings: &[Inbound],
    had_grant: &HashMap<String, bool>,
) -> StoreResult<Vec<String>> {
    let after = chain_node_fingerprints_conn(conn, chain_id)?;
    let mut affected = diff_node_fingerprints(before, &after);
    for landing in landings {
        if had_grant.get(&landing.id).copied().unwrap_or(false) {
            continue;
        }
        if relay_grant_exists_conn(conn, &landing.id)? {
            affected.push(landing.node_uuid.clone());
        }
    }
    Ok(unique_ids(&affected))
}

fn chain_node_fingerprints_conn(
    conn: &Connection,
    chain_id: &str,
) -> StoreResult<HashMap<String, String>> {
    let chain_id = chain_id.trim();
    if chain_id.is_empty() {
        return Ok(HashMap::new());
    }
    let mut parts: HashMap<String, Vec<String>> = HashMap::new();
    for row in list_outbounds_conn(conn, "")? {
        if settings_string(&row.settings_json, "chain_id") == chain_id
            && settings_flag(&row.settings_json, "chain_managed")
        {
            parts
                .entry(row.node_uuid.clone())
                .or_default()
                .push(format!("o:{}", outbound_config_fp(&row)));
        }
    }
    for row in list_routes_conn(conn, "")? {
        if settings_string(&row.rule_json, "chain_id") == chain_id
            && settings_flag(&row.rule_json, "chain_managed")
        {
            parts
                .entry(row.node_uuid.clone())
                .or_default()
                .push(format!("r:{}", route_config_fp(&row)));
        }
    }
    let mut out = HashMap::new();
    for (node, mut items) in parts {
        items.sort();
        out.insert(node, items.join("\n"));
    }
    Ok(out)
}

fn relay_grant_exists_conn(conn: &Connection, inbound_id: &str) -> StoreResult<bool> {
    match relay_user_for_inbound_conn(conn, inbound_id) {
        Ok(_) => Ok(true),
        Err(e) if e.is_not_found() => Ok(false),
        Err(e) => Err(e),
    }
}

fn diff_node_fingerprints(
    before: &HashMap<String, String>,
    after: &HashMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (node, fp) in after {
        if before.get(node) != Some(fp) && seen.insert(node.clone()) {
            out.push(node.clone());
        }
    }
    for node in before.keys() {
        if !after.contains_key(node) && seen.insert(node.clone()) {
            out.push(node.clone());
        }
    }
    out
}

pub(crate) fn outbound_config_equal(existing: &Outbound, next: &Outbound) -> bool {
    outbound_config_fp(existing) == outbound_config_fp(next)
}

fn route_config_equal(existing: &Route, next: &Route) -> bool {
    route_config_fp(existing) == route_config_fp(next)
}

fn outbound_config_fp(row: &Outbound) -> String {
    let opened = open_outbound_secrets(row.clone());
    [
        opened.node_uuid,
        opened.core,
        opened.protocol,
        opened.name,
        opened.enabled.to_string(),
        canon_json(&opened.settings_json),
    ]
    .join("\x1f")
}

fn route_config_fp(row: &Route) -> String {
    [
        row.node_uuid.clone(),
        row.name.clone(),
        row.priority.to_string(),
        row.enabled.to_string(),
        canon_json(&row.rule_json),
    ]
    .join("\x1f")
}

fn canon_json(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    fn sort_val(v: Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
                for (k, val) in m {
                    sorted.insert(k, sort_val(val));
                }
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(a) => Value::Array(a.into_iter().map(sort_val).collect()),
            other => other,
        }
    }
    serde_json::from_str::<Value>(trimmed)
        .map(|v| serde_json::to_string(&sort_val(v)).unwrap_or_else(|_| trimmed.to_string()))
        .unwrap_or_else(|_| trimmed.to_string())
}

pub(crate) fn unique_ids(ids: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(ids.len());
    let mut seen = HashSet::new();
    for raw in ids {
        let id = raw.trim();
        if !id.is_empty() && seen.insert(id.to_string()) {
            out.push(id.to_string());
        }
    }
    out
}

fn unwrap_host(host: &str) -> String {
    let host = host.trim();
    if host.starts_with('[') && host.ends_with(']') && host.len() > 2 {
        host[1..host.len() - 1].to_string()
    } else {
        host.to_string()
    }
}

fn stack_host(stack: &str, ipv4: &str, ipv6: &str) -> String {
    let v4 = ipv4.trim();
    let v6 = ipv6.trim();
    match stack.trim().to_ascii_lowercase().as_str() {
        "ipv4" => {
            if !v4.is_empty() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
        _ => {
            if !v6.is_empty() {
                v6.to_string()
            } else {
                v4.to_string()
            }
        }
    }
}

fn canonical_host(host: &str) -> String {
    let mut s = host.trim();
    if s.is_empty() {
        return String::new();
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        s = &s["https://".len()..];
    } else if lower.starts_with("http://") {
        s = &s["http://".len()..];
    }
    if let Some((before, _)) = s.split_once('/') {
        s = before;
    }
    let unwrapped = unwrap_host(s.trim());
    if let Ok(ip) = unwrapped.parse::<IpAddr>() {
        return ip.to_string();
    }
    if let Some((h, p)) = unwrapped.rsplit_once(':') {
        if !h.contains(':') && p.parse::<u16>().is_ok() {
            let uh = unwrap_host(h);
            if let Ok(ip) = uh.parse::<IpAddr>() {
                return ip.to_string();
            }
            return uh;
        }
    }
    unwrapped
}
