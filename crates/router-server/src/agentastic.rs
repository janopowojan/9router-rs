//! Agentastic (free Particle-1 models) lane: browser PKCE
//! sign-in, `OpenAI` Responses inference and usage read.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use std::io::Read as _;

use serde_json::{Value, json};

use crate::providers::oauth::OAuthCredentials;
use crate::state::AppState;

pub(crate) const PROVIDER: &str = "agentastic";
pub(crate) const PREFIX: &str = "agt";

const AUTH_BASE: &str = "https://auth.agentastic.ai/auth/v1";
const API_BASE: &str = "https://api.agentastic.ai/v1";
const ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFkYWlqdmV3cm5sbGJ2dWlsYXZnIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NDcwMTkyMDIsImV4cCI6MjA2MjU5NTIwMn0.UZiNOfW1I8D5AIqdp6GXyouxHdVKRsehc38vr4J2ZrU";
const SIGNUP_URL: &str = "https://agentastic.com/signup";
const LOGIN_URL: &str = "https://agentastic.com/agent-login.html";

const MODELS: &[(&str, &str)] = &[
    ("particle", "Particle 1 (free)"),
    ("code-free", "Code Free (Particle-1)"),
    ("free", "Free (Agentastic)"),
];

const ALLOWED_TOOL_TYPES: [&str; 2] = ["function", "custom"];

fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn random_bytes(n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buf))
        .ok()?;
    Some(buf)
}

fn random_uuid() -> String {
    let bytes = random_bytes(16).unwrap_or_default();
    let hex: String = bytes.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    });
    if hex.len() < 32 {
        return String::new();
    }
    format!(
        "{}-{}-4{}-a{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

fn now_iso() -> String {
    crate::keys::rfc3339_utc(crate::now_ms())
}

// --- catalog ---

pub(crate) fn models() -> Vec<crate::ModelDef> {
    MODELS
        .iter()
        .map(|(bare, name)| crate::ModelDef {
            id: format!("{PREFIX}/{bare}"),
            name: (*name).to_string(),
            source: PROVIDER.to_string(),
            reasoning: false,
            context_window: 200_000,
            max_tokens: 32_000,
            input: vec!["text".to_string()],
            compat: router_providers::zen::catalog::Compatibility::default(),
            cost: router_providers::zen::catalog::ModelCost::default(),
            wire_api: "responses".to_string(),
            supports_tools: Some(true),
            efforts: Vec::new(),
            paid: false,
            kind: String::new(),
            aliases: Vec::new(),
        })
        .collect()
}

pub(crate) fn has_active(state: &AppState) -> bool {
    !active_ids(state).is_empty()
}

pub(crate) fn active_ids(state: &AppState) -> Vec<String> {
    crate::checkin::active_accounts(state, &[PROVIDER])
        .into_iter()
        .filter(|creds| creds.auth_type == "oauth" && !creds.access.trim().is_empty())
        .map(|creds| creds.id)
        .collect()
}

pub(crate) fn fetch_models_all(
    state: &AppState,
) -> Vec<(String, Result<Vec<crate::ModelDef>, String>)> {
    active_ids(state)
        .into_iter()
        .map(|id| (id, Ok(models())))
        .collect()
}

// --- PKCE browser sign-in ---

/// `GET /api/oauth/pkce/authorize?provider=agentastic` view.
pub(crate) fn authorize() -> Result<Value, (u16, String)> {
    let random_err = || (500, "random source unavailable".to_string());
    let state = base64url(&random_bytes(32).ok_or_else(random_err)?);
    let verifier = crate::oauth::pkce_verifier().ok_or_else(random_err)?;
    let challenge = crate::oauth::pkce_challenge(&verifier);
    let callback = format!("{LOGIN_URL}?state={}", crate::oauth::encode(&state));
    let url = format!(
        "{SIGNUP_URL}?agent_callback={}&agent_challenge={}&agent_flow=3",
        crate::oauth::encode(&callback),
        crate::oauth::encode(&challenge),
    );
    Ok(json!({
        "url": url, "authUrl": url,
        "state": state,
        "codeVerifier": verifier,
        "codeChallenge": challenge,
        "redirectUri": LOGIN_URL,
        "flowType": "authorization_code_pkce",
        "provider": PROVIDER,
    }))
}

struct TokenResponse {
    access: String,
    refresh: String,
    expires_in: i64,
    email: String,
}

fn parse_tokens(payload: &Value) -> Option<TokenResponse> {
    let access = payload["access_token"]
        .as_str()
        .filter(|text| !text.is_empty())?
        .to_string();
    let refresh = payload["refresh_token"].as_str().unwrap_or("").to_string();
    let expires_in = payload["expires_in"]
        .as_i64()
        .filter(|n| *n > 0)
        .unwrap_or(3600);
    let email = payload["user"]["email"].as_str().unwrap_or("").to_string();
    Some(TokenResponse {
        access,
        refresh,
        expires_in,
        email,
    })
}

async fn post_token(grant: &str, body: Value) -> Result<(u16, Value), String> {
    let client = crate::checkin::client()?;
    let response = client
        .post(format!("{AUTH_BASE}/token?grant_type={grant}"))
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("apikey", ANON_KEY)
        .header("authorization", format!("Bearer {ANON_KEY}"))
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    crate::checkin::bounded_json(response).await
}

fn parse_pasted_code(raw: &str) -> String {
    let text = raw.trim();
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("agentastic") {
        parts[2..].join(":")
    } else {
        text.to_string()
    }
}

/// Exchange the pasted one-time code for tokens.
pub(crate) async fn exchange(code: &str, verifier: &str) -> Result<Exchanged, (u16, String)> {
    let auth_code = parse_pasted_code(code);
    if auth_code.is_empty() {
        return Err((400, "missing authorization code".to_string()));
    }
    if verifier.trim().is_empty() {
        return Err((400, "missing codeVerifier".to_string()));
    }
    let (status, payload) = post_token(
        "pkce",
        json!({"auth_code": auth_code, "code_verifier": verifier}),
    )
    .await
    .map_err(|e| (502, format!("Agentastic token exchange failed: {e}")))?;
    let Some(tokens) = parse_tokens(&payload) else {
        let detail = payload["error_description"]
            .as_str()
            .or_else(|| payload["msg"].as_str())
            .or_else(|| payload["error"].as_str())
            .unwrap_or("");
        return Err((
            if status >= 400 { status } else { 502 },
            format!("Agentastic token exchange failed ({status} {detail})"),
        ));
    };
    let name = if tokens.email.is_empty() {
        "Agentastic".to_string()
    } else {
        format!("Agentastic ({})", tokens.email)
    };
    Ok(Exchanged {
        access: tokens.access,
        refresh: tokens.refresh,
        expires_at_ms: crate::now_ms() + tokens.expires_in * 1000,
        email: tokens.email,
        name,
        data: json!({"method": "browser_oauth", "connectedAt": now_iso()}).to_string(),
    })
}

/// Tokens from one Agentastic PKCE exchange.
pub(crate) struct Exchanged {
    pub(crate) access: String,
    pub(crate) refresh: String,
    pub(crate) expires_at_ms: i64,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) data: String,
}

/// Refresh an expired Agentastic access token; persists rotated tokens.
pub(crate) async fn refresh(state: &AppState, creds: &OAuthCredentials) -> Result<String, String> {
    if creds.refresh.trim().is_empty() {
        return Err("no refresh token".to_string());
    }
    let (status, payload) = post_token(
        "refresh_token",
        json!({"refresh_token": creds.refresh.trim()}),
    )
    .await?;
    let Some(tokens) = parse_tokens(&payload) else {
        return Err(format!("Agentastic refresh failed (HTTP {status})"));
    };
    let rotated = if tokens.refresh.is_empty() {
        creds.refresh.clone()
    } else {
        tokens.refresh
    };
    let now = crate::now_ms();
    if let Ok(mut guard) = state.providers.lock()
        && let Some(store) = guard.as_mut()
    {
        let _ = store.oauth_update_tokens(
            &creds.id,
            &tokens.access,
            &rotated,
            now + tokens.expires_in * 1000,
            now,
        );
    }
    Ok(tokens.access)
}

// --- usage ---

pub(crate) fn parse_usage(payload: &Value) -> Value {
    let num = |key: &str| payload[key].as_f64().unwrap_or(0.0);
    let tokens = num("total_tokens_used");
    let requests = num("total_requests");
    let ok_requests = num("successful_requests");
    let average = payload["average_daily_requests"].as_f64();
    let cost = num("total_cost");
    let average_cost = payload["average_daily_cost"].as_f64();
    let usd = |value: f64| {
        if value > 0.0 && value < 0.01 {
            format!("${value:.4}")
        } else {
            format!("${value:.2}")
        }
    };
    let row = |extra: Value| {
        let mut base = json!({
            "total": 0,
            "unlimited": true,
            "showFullBar": true,
            "emptyMessage": "\u{221e} Unlimited",
        });
        if let (Some(base_map), Value::Object(extra_map)) = (base.as_object_mut(), extra) {
            for (key, value) in extra_map {
                base_map.insert(key, value);
            }
        }
        base
    };
    let requests_row = row(json!({
        "used": requests,
        "detailLeft": format!("{ok_requests:.0} ok"),
        "detailRight": average.map(|avg| format!("avg {avg:.2}/day")),
    }));
    let tokens_row = row(json!({"used": tokens}));
    let cost_row = row(json!({
        "used": cost,
        "usedDisplay": usd(cost),
        "detailLeft": "total_cost reported by Agentastic",
        "detailRight": average_cost.map(|avg| format!("avg {}/day", usd(avg))),
    }));
    json!({
        "plan": "Agentastic Free",
        "quotas": {
            "Requests (30d)": requests_row,
            "Tokens (30d)": tokens_row,
            "Estimated Value (30d)": cost_row,
        }
    })
}

pub(crate) async fn usage_for(state: &AppState, id: &str) -> Result<Value, String> {
    let creds = {
        let guard = state
            .providers
            .lock()
            .map_err(|_| "providers store unavailable".to_string())?;
        guard
            .as_ref()
            .and_then(|store| store.oauth_credentials(id).ok().flatten())
            .ok_or("connection not found")?
    };
    if creds.provider != PROVIDER {
        return Err("unknown Agentastic connection".into());
    }
    let token = creds.access.trim();
    if token.is_empty() {
        return Ok(json!({"plan": "Agentastic", "message": "No Agentastic token available"}));
    }
    let response = crate::checkin::client()?
        .get(format!("{API_BASE}/usage?days=30"))
        .header("authorization", format!("Bearer {token}"))
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let (status, payload) = crate::checkin::bounded_json(response).await?;
    if matches!(status, 401 | 403) {
        return Ok(json!({
            "plan": "Agentastic Free",
            "message": "Agentastic session expired. Reconnect the provider.",
        }));
    }
    if !(200..300).contains(&status) {
        return Ok(json!({
            "plan": "Agentastic Free",
            "message": "Agentastic usage unavailable.",
        }));
    }
    Ok(parse_usage(&payload))
}

// --- inference ---

fn sanitize_tool_name(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn flatten_tools(tools: &Value) -> Vec<Value> {
    let Some(items) = tools.as_array() else {
        return Vec::new();
    };
    let mut used: BTreeSet<String> = items
        .iter()
        .filter(|tool| tool["type"] != "namespace")
        .filter_map(|tool| {
            tool["name"]
                .as_str()
                .or_else(|| tool["function"]["name"].as_str())
                .map(str::to_string)
        })
        .collect();
    let mut out = Vec::new();
    for tool in items {
        let kind = tool["type"].as_str().unwrap_or("");
        if ALLOWED_TOOL_TYPES.contains(&kind) {
            out.push(tool.clone());
            continue;
        }
        if kind != "namespace" {
            continue;
        }
        let Some(children) = tool["tools"].as_array() else {
            continue;
        };
        let namespace = tool["name"].as_str().unwrap_or("ns");
        for child in children {
            let child_kind = child["type"].as_str().unwrap_or("");
            if !ALLOWED_TOOL_TYPES.contains(&child_kind) {
                continue;
            }
            let Some(child_name) = child["name"]
                .as_str()
                .or_else(|| child["function"]["name"].as_str())
            else {
                continue;
            };
            let base = sanitize_tool_name(&format!("{namespace}__{child_name}"));
            let mut flat = base.clone();
            let mut index = 1;
            while used.contains(&flat) {
                flat = sanitize_tool_name(&format!("{namespace}__{child_name}_{index}"));
                index += 1;
            }
            used.insert(flat.clone());
            let mut clone = child.clone();
            if let Some(map) = clone.as_object_mut() {
                map.insert("name".to_string(), Value::String(flat));
            }
            out.push(clone);
        }
    }
    out
}

fn filter_tool_choice(choice: &Value, allowed: &BTreeSet<String>) -> Value {
    if choice.is_string() || choice.is_null() {
        return choice.clone();
    }
    let Some(map) = choice.as_object() else {
        return choice.clone();
    };
    if map.get("type").and_then(Value::as_str) == Some("namespace") {
        let namespace = map
            .get("namespace")
            .or_else(|| map.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let child = if map.contains_key("namespace") {
            map.get("name")
                .or_else(|| map.get("tool_name"))
                .and_then(Value::as_str)
                .unwrap_or("")
        } else {
            map.get("tool_name").and_then(Value::as_str).unwrap_or("")
        };
        if namespace.is_empty() || child.is_empty() {
            return json!("auto");
        }
        let flat = sanitize_tool_name(&format!("{namespace}__{child}"));
        return if allowed.contains(&flat) {
            json!({"type": "function", "name": flat})
        } else {
            json!("auto")
        };
    }
    let kind = map.get("type").and_then(Value::as_str).unwrap_or("");
    if !ALLOWED_TOOL_TYPES.contains(&kind) {
        return json!("auto");
    }
    let name = map
        .get("name")
        .or_else(|| map.get("function").and_then(|f| f.get("name")))
        .and_then(Value::as_str);
    if name.is_some_and(|name| !allowed.contains(name)) {
        return json!("auto");
    }
    choice.clone()
}

/// Chat → Responses body, with the free-coding contract
/// (explicit input array, turn id, flattened local tools).
fn responses_body(parsed: &Value, bare: &str) -> (Value, String) {
    let chat = router_translator::value::Value::parse(&parsed.to_string())
        .unwrap_or(router_translator::value::Value::Null);
    let converted =
        router_translator::responses::chat_to_responses_body(&chat, &format!("agentastic:{bare}"));
    let mut body: Value = serde_json::from_str(&converted.to_json_string()).unwrap_or(Value::Null);
    let thread_id = random_uuid();
    if let Some(map) = body.as_object_mut() {
        map.insert("stream".to_string(), Value::Bool(true));
        let mut metadata = map
            .get("client_metadata")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if metadata
            .get("turn_id")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            metadata.insert("turn_id".to_string(), Value::String(random_uuid()));
        }
        map.insert("client_metadata".to_string(), Value::Object(metadata));
        if let Some(text) = map.get("input").and_then(Value::as_str).map(str::to_string) {
            map.insert(
                "input".to_string(),
                json!([{"type": "message", "role": "user",
                    "content": [{"type": "input_text", "text": text}]}]),
            );
        }
        if map.contains_key("tools") {
            let flat = flatten_tools(map.get("tools").unwrap_or(&Value::Null));
            let names: BTreeSet<String> = flat
                .iter()
                .filter_map(|tool| {
                    tool["name"]
                        .as_str()
                        .or_else(|| tool["function"]["name"].as_str())
                        .map(str::to_string)
                })
                .collect();
            if let Some(choice) = map.get("tool_choice") {
                let filtered = filter_tool_choice(choice, &names);
                map.insert("tool_choice".to_string(), filtered);
            }
            if flat.is_empty() {
                map.remove("tools");
            } else {
                map.insert("tools".to_string(), Value::Array(flat));
            }
        }
        if let Some(items) = map.get_mut("input").and_then(Value::as_array_mut) {
            for item in items.iter_mut() {
                if item["type"] == "additional_tools" {
                    let flat = flatten_tools(&item["tools"]);
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("tools".to_string(), Value::Array(flat));
                    }
                }
            }
        }
    }
    (body, thread_id)
}

fn chat_headers(token: &str, thread_id: &str) -> BTreeMap<String, String> {
    [
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "text/event-stream".to_string()),
        (
            "authorization".to_string(),
            format!("Bearer {}", token.trim()),
        ),
        ("x-agentastic-protocol-version".to_string(), "3".to_string()),
        (
            "user-agent".to_string(),
            "agentastic-cli/0.28.1".to_string(),
        ),
        ("thread-id".to_string(), thread_id.to_string()),
    ]
    .into_iter()
    .collect()
}

fn reply_for(
    model: &crate::ModelDef,
    connection_id: &str,
    status: u16,
    bytes: Vec<u8>,
) -> crate::UpstreamReply {
    crate::UpstreamReply {
        status,
        content_type: Some(if (200..300).contains(&status) {
            "text/event-stream".to_string()
        } else {
            "application/json".to_string()
        }),
        headers: BTreeMap::new(),
        body: bytes,
        model_id: model.id.clone(),
        source: PROVIDER.to_string(),
        connection_id: connection_id.to_string(),
        responses_wire: true,
        extra_activity: Vec::new(),
        guardrail_stream_block: false,
        warp: crate::WarpMark::new(false, false),
        egress: crate::EgressAttribution::default(),
        provider_request_payload: String::new(),
        provider_request_headers: BTreeMap::new(),
        provider_response_payload: String::new(),
    }
}

async fn dial(
    url: &str,
    body: &Value,
    headers: &BTreeMap<String, String>,
    capture: &crate::ProviderCapture,
) -> Result<(u16, Vec<u8>), Box<crate::ForwardError>> {
    crate::capture_provider_request(capture, body.to_string().as_bytes(), headers.clone());
    let mut request = crate::checkin::client()
        .map_err(|e| crate::forward_error(502, e))?
        .post(url)
        .timeout(std::time::Duration::from_secs(120));
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let response = request.body(body.to_string()).send().await.map_err(|e| {
        crate::forward_error(502, format!("Agentastic upstream request failed ({e})"))
    })?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| crate::forward_error(502, format!("Agentastic upstream read failed ({e})")))?
        .to_vec();
    crate::capture_provider_response(capture, &bytes);
    Ok((status, bytes))
}

/// Buffered chat send on the Responses wire.
pub(crate) async fn send_chat(
    state: &AppState,
    model: &crate::ModelDef,
    parsed: &Value,
    disable_fallback: bool,
    capture: &crate::ProviderCapture,
) -> Result<crate::UpstreamReply, Box<crate::ForwardError>> {
    let bare = model.id.rsplit('/').next().unwrap_or(&model.id).to_string();
    let accounts: Vec<OAuthCredentials> = crate::checkin::active_accounts(state, &[PROVIDER])
        .into_iter()
        .filter(|creds| creds.auth_type == "oauth" && !creds.access.trim().is_empty())
        .collect();
    if accounts.is_empty() {
        return Err(crate::forward_error(
            401,
            "no active agentastic connection; connect first".to_string(),
        ));
    }
    let (body, thread_id) = responses_body(parsed, &bare);
    let url = format!("{API_BASE}/responses");
    let tries = if disable_fallback { 1 } else { accounts.len() };
    let mut last: Option<crate::UpstreamReply> = None;
    for creds in accounts.iter().take(tries) {
        let mut token = creds.access.clone();
        if creds.expires_at_ms > 0
            && creds.expires_at_ms - crate::now_ms() < 600_000
            && let Ok(fresh) = refresh(state, creds).await
        {
            token = fresh;
        }
        for attempt in 0..2 {
            let headers = chat_headers(&token, &thread_id);
            let (status, bytes) = dial(&url, &body, &headers, capture).await?;
            if status == 401
                && attempt == 0
                && !disable_fallback
                && let Ok(fresh) = refresh(state, creds).await
            {
                token = fresh;
                continue;
            }
            let reply = reply_for(model, &creds.id, status, bytes);
            if (200..300).contains(&status) || disable_fallback {
                return Ok(reply);
            }
            last = Some(reply);
            break;
        }
    }
    Ok(last.expect("at least one account"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_code_strips_provider_prefix() {
        assert_eq!(parse_pasted_code("agentastic:STATE:abc123"), "abc123");
        assert_eq!(parse_pasted_code("  abc123  "), "abc123");
    }

    #[test]
    fn authorize_url_carries_challenge_and_flow() {
        let view = authorize().expect("view");
        let url = view["url"].as_str().unwrap_or_default();
        assert!(url.contains("agent_challenge="), "{url}");
        assert!(url.contains("agent_flow=3"), "{url}");
        assert!(url.contains("agent_callback="), "{url}");
        assert_eq!(view["state"].as_str().map(str::len), Some(43));
        assert_eq!(view["flowType"], "authorization_code_pkce");
    }

    #[test]
    fn usage_rows_are_unlimited_with_real_counts() {
        let view = parse_usage(&json!({
            "total_tokens_used": 1200,
            "total_requests": 12,
            "successful_requests": 10,
            "average_daily_requests": 0.5,
            "total_cost": 0.004,
            "average_daily_cost": 0.001,
        }));
        assert_eq!(view["plan"], "Agentastic Free");
        let quotas = view["quotas"].as_object().expect("quotas");
        assert_eq!(quotas.len(), 3);
        assert_eq!(quotas["Requests (30d)"]["unlimited"], true);
        assert_eq!(quotas["Requests (30d)"]["used"], 12.0);
        assert_eq!(quotas["Tokens (30d)"]["used"], 1200.0);
        assert_eq!(quotas["Estimated Value (30d)"]["usedDisplay"], "$0.0040");
    }

    #[test]
    fn namespace_tools_flatten_to_function_names() {
        let tools = json!([
            {"type": "web_search"},
            {"type": "namespace", "name": "fs", "tools": [
                {"type": "function", "name": "read", "parameters": {}},
                {"type": "web_search"}
            ]}
        ]);
        let flat = flatten_tools(&tools);
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0]["name"], "fs__read");
    }

    #[test]
    fn responses_body_has_turn_id_and_flattened_tools() {
        let parsed = json!({
            "model": "agt/code-free",
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "run", "parameters": {}}}]
        });
        let (body, thread) = responses_body(&parsed, "code-free");
        assert_eq!(body["model"], "agentastic:code-free");
        assert_eq!(body["stream"], true);
        assert!(body["client_metadata"]["turn_id"].as_str().is_some());
        assert!(body["input"].is_array());
        assert_eq!(body["tools"][0]["name"], "run");
        assert_ne!(thread, String::new());
    }
}
