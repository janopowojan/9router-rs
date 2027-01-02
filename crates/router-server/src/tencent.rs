//! Tencent `WorkBuddy` / `CodeBuddy` lanes: device sign-in,
//! gateway body/header transforms, model catalog and quota,
//! ported from `VansRouter` `open-sse` + `src/lib/oauth`.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::providers::oauth::OAuthCredentials;
use crate::state::AppState;

pub(crate) const PROVIDERS: [&str; 4] = [
    "workbuddy",
    "workbuddy-cn",
    "codebuddy-cn",
    "codebuddy-intl",
];

pub(crate) struct Site {
    pub host: &'static str,
    pub ua: &'static str,
    pub auth_ua: &'static str,
    pub platform: &'static str,
    pub ide: &'static str,
    pub version: &'static str,
    pub label: &'static str,
}

const fn site_of(provider: &str) -> Option<Site> {
    match provider.as_bytes() {
        b"workbuddy" => Some(Site {
            host: "www.workbuddy.ai",
            ua: "WorkBuddy/5.5.6",
            auth_ua: "WorkBuddy/5.5.6",
            platform: "CLI",
            ide: "WorkBuddy",
            version: "5.5.6",
            label: "WorkBuddy",
        }),
        b"workbuddy-cn" => Some(Site {
            host: "www.workbuddy.cn",
            ua: "WorkBuddy/5.9.3",
            auth_ua: "WorkBuddy/5.9.3",
            platform: "CLI",
            ide: "WorkBuddy",
            version: "5.9.3",
            label: "WorkBuddy CN",
        }),
        b"codebuddy-cn" => Some(Site {
            host: "copilot.tencent.com",
            ua: "CLI/2.108.1 CodeBuddy/2.108.1",
            auth_ua: "CLI/2.63.2 CodeBuddy/2.63.2",
            platform: "CLI",
            ide: "CLI",
            version: "2.108.1",
            label: "CodeBuddy CN",
        }),
        b"codebuddy-intl" => Some(Site {
            host: "www.codebuddy.ai",
            ua: "IDE/2.108.1 CodeBuddy/2.108.1",
            auth_ua: "IDE/2.63.2 CodeBuddy/2.63.2",
            platform: "ide",
            ide: "IDE",
            version: "2.108.1",
            label: "CodeBuddy Intl",
        }),
        _ => None,
    }
}

pub(crate) fn site(provider: &str) -> Option<Site> {
    site_of(provider)
}

pub(crate) fn prefix(provider: &str) -> &'static str {
    match provider {
        "workbuddy" => "wb",
        "workbuddy-cn" => "wbcn",
        "codebuddy-cn" => "cbcn",
        _ => "cbai",
    }
}

fn is_codebuddy(provider: &str) -> bool {
    provider.starts_with("codebuddy")
}

fn random_hex(bytes: usize) -> String {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut buf);
    }
    buf.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn random_uuid() -> String {
    let h = random_hex(16);
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(text.as_bytes());
    digest.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn sha1_hex(text: &str) -> String {
    use sha1::Digest as _;
    let digest = sha1::Sha1::digest(text.as_bytes());
    digest.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

// --- device sign-in ---

struct DeviceSession {
    provider: String,
    state: String,
    expires_at_ms: i64,
}

fn sessions() -> &'static Mutex<BTreeMap<String, DeviceSession>> {
    static SESSIONS: OnceLock<Mutex<BTreeMap<String, DeviceSession>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn state_headers(req: wreq::RequestBuilder, provider: &str, site: &Site) -> wreq::RequestBuilder {
    let mut req = req
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("x-product", "SaaS");
    if is_codebuddy(provider) {
        req = req
            .header("user-agent", site.auth_ua)
            .header("x-requested-with", "XMLHttpRequest")
            .header("x-domain", site.host)
            .header("x-no-authorization", "true")
            .header("x-no-user-id", "true");
    }
    req
}

fn poll_headers(req: wreq::RequestBuilder, provider: &str, site: &Site) -> wreq::RequestBuilder {
    let mut req = req
        .header("accept", "application/json")
        .header("x-product", "SaaS");
    if is_codebuddy(provider) {
        req = req
            .header("user-agent", site.auth_ua)
            .header("x-requested-with", "XMLHttpRequest")
            .header("x-domain", site.host)
            .header("x-no-authorization", "true")
            .header("x-no-user-id", "true")
            .header("x-no-enterprise-id", "true")
            .header("x-no-department-info", "true");
    }
    req
}

/// Device start: Tencent plugin auth state, browser opens the
/// returned auth URL, dashboard polls with the opaque session id.
pub(crate) async fn device_start(provider: &str) -> Result<Value, (u16, String)> {
    let site = site(provider).ok_or((400, "unknown Tencent provider".to_string()))?;
    let url = format!(
        "https://{}/v2/plugin/auth/state?platform={}",
        site.host,
        crate::oauth::encode(site.platform)
    );
    let body = if is_codebuddy(provider) {
        json!({})
    } else {
        json!({"platform": site.platform})
    };
    let req = state_headers(
        crate::checkin::client().map_err(|e| (502, e))?.post(url),
        provider,
        &site,
    );
    let response = req
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| (502, e.to_string()))?;
    let (status, payload) = crate::checkin::bounded_json(response)
        .await
        .map_err(|e| (502, e))?;
    if status >= 400 {
        return Err((
            502,
            format!("{} state request failed (HTTP {status})", site.label),
        ));
    }
    if payload["code"].as_i64() != Some(0) {
        let msg = payload["msg"].as_str().unwrap_or("missing state/authUrl");
        return Err((502, format!("{} state error: {msg}", site.label)));
    }
    let state = payload["data"]["state"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let auth_url = payload["data"]["authUrl"]
        .as_str()
        .or_else(|| payload["data"]["url"].as_str())
        .unwrap_or_default()
        .to_string();
    if state.is_empty() || auth_url.is_empty() {
        return Err((
            502,
            format!("{} state error: missing state/authUrl", site.label),
        ));
    }
    let session_id =
        crate::oauth::random_string(32).ok_or((500, "random source unavailable".to_string()))?;
    if let Ok(mut map) = sessions().lock() {
        let now = crate::now_ms();
        map.retain(|_, item| item.expires_at_ms > now);
        map.insert(
            session_id.clone(),
            DeviceSession {
                provider: provider.to_string(),
                state: state.clone(),
                expires_at_ms: now + 15 * 60 * 1000,
            },
        );
    }
    Ok(json!({
        "provider": provider,
        "device_code": session_id,
        "user_code": state,
        "verification_uri": auth_url,
        "verification_uri_complete": auth_url,
        "interval": 5,
        "expires_in": 900,
        "session": {"provider": provider},
    }))
}

/// Device poll: GET token?state=..., code 0 stores the
/// connection, 11217 reports pending.
pub(crate) async fn device_poll(
    state: &AppState,
    provider: &str,
    session_id: &str,
) -> Result<Value, (u16, String)> {
    let site = site(provider).ok_or((400, "unknown Tencent provider".to_string()))?;
    let (stored_provider, auth_state) = {
        let map = sessions()
            .lock()
            .map_err(|_| (500, "Tencent session store unavailable".to_string()))?;
        let found = map
            .get(session_id)
            .ok_or((400, "unknown or expired device session".to_string()))?;
        if found.expires_at_ms <= crate::now_ms() {
            return Err((400, "device session expired; start again".into()));
        }
        (found.provider.clone(), found.state.clone())
    };
    if stored_provider != provider {
        return Err((400, "device session belongs to another provider".into()));
    }
    let url = format!(
        "https://{}/v2/plugin/auth/token?state={}",
        site.host,
        crate::oauth::encode(&auth_state)
    );
    let req = poll_headers(
        crate::checkin::client().map_err(|e| (502, e))?.get(url),
        provider,
        &site,
    );
    let response = req.send().await.map_err(|e| (502, e.to_string()))?;
    let (status, payload) = crate::checkin::bounded_json(response)
        .await
        .map_err(|e| (502, e))?;
    if status >= 400 {
        return Ok(json!({"status": "pending", "provider": provider}));
    }
    if payload["code"].as_i64() == Some(11217) {
        return Ok(json!({"status": "pending", "provider": provider}));
    }
    if payload["code"].as_i64() != Some(0) {
        let msg = payload["msg"]
            .as_str()
            .unwrap_or("unknown_error")
            .to_string();
        if let Ok(mut map) = sessions().lock() {
            map.remove(session_id);
        }
        return Ok(json!({"status": "error", "provider": provider, "error": msg}));
    }
    let outcome = store_device_token(state, provider, &site, &payload["data"])?;
    if let Ok(mut map) = sessions().lock() {
        map.remove(session_id);
    }
    Ok(outcome)
}

fn device_lifetime(provider: &str) -> i64 {
    if is_codebuddy(provider) {
        86_400
    } else {
        31_104_000
    }
}

fn store_device_token(
    state: &AppState,
    provider: &str,
    site: &Site,
    data: &Value,
) -> Result<Value, (u16, String)> {
    let access = data["accessToken"].as_str().unwrap_or_default().to_string();
    if access.is_empty() {
        return Ok(json!({"status": "error", "provider": provider,
            "error": "token response missing accessToken"}));
    }
    let refresh = data["refreshToken"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let expires_in = data["expiresIn"]
        .as_i64()
        .filter(|value| *value > 0)
        .unwrap_or_else(|| device_lifetime(provider));
    let now = crate::now_ms();
    let mut guard = state
        .providers
        .lock()
        .map_err(|_| (500, "providers store unavailable".to_string()))?;
    let store = guard
        .as_mut()
        .ok_or((500, "providers store unavailable".to_string()))?;
    let id = store
        .import_oauth(
            &crate::providers::oauth::OAuthImport {
                id_prefix: &format!("{provider}-"),
                provider,
                auth_type: "oauth",
                name: site.label,
                access: &access,
                refresh: &refresh,
                email: "",
                machine_id: "",
                expires_at_ms: now + expires_in * 1000,
                data: "{}",
            },
            now,
        )
        .map_err(|e| (e.status, e.body.to_string()))?;
    Ok(json!({
        "status": "authorized",
        "provider": provider,
        "connectionId": id,
        "name": site.label,
    }))
}

/// Tencent plugin token refresh; persists rotated tokens.
pub(crate) async fn refresh(state: &AppState, creds: &OAuthCredentials) -> Result<String, String> {
    let site = site(&creds.provider).ok_or("unknown Tencent provider")?;
    if creds.refresh.trim().is_empty() {
        return Err("no refresh token".to_string());
    }
    let url = format!("https://{}/v2/plugin/auth/token/refresh", site.host);
    let mut req = crate::checkin::client()?
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("x-refresh-token", creds.refresh.trim())
        .header("x-product", "SaaS")
        .header("x-domain", site.host)
        .header("user-agent", site.auth_ua);
    if is_codebuddy(&creds.provider) {
        req = req
            .header("x-requested-with", "XMLHttpRequest")
            .header("x-auth-refresh-source", "plugin");
    }
    let response = req
        .body("{}")
        .send()
        .await
        .map_err(|e| format!("{} refresh failed: {e}", site.label))?;
    let (status, payload) = crate::checkin::bounded_json(response).await?;
    if status >= 400 {
        return Err(format!("{} refresh HTTP {status}", site.label));
    }
    let access = payload["data"]["accessToken"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if payload["code"].as_i64() != Some(0) || access.is_empty() {
        return Err(format!(
            "{} refresh returned no token: {}",
            site.label,
            payload["msg"].as_str().unwrap_or("unknown")
        ));
    }
    let rotated = payload["data"]["refreshToken"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map_or_else(|| creds.refresh.clone(), str::to_string);
    let expires_in = payload["data"]["expiresIn"]
        .as_i64()
        .filter(|value| *value > 0)
        .unwrap_or(3600);
    let now = crate::now_ms();
    if let Ok(mut guard) = state.providers.lock()
        && let Some(store) = guard.as_mut()
    {
        let _ =
            store.oauth_update_tokens(&creds.id, &access, &rotated, now + expires_in * 1000, now);
    }
    Ok(access)
}

// --- model catalog ---

struct WorkBuddyModel {
    id: &'static str,
    name: &'static str,
    ctx: i64,
    out: i64,
    free: bool,
}

const WORKBUDDY_MODELS: &[WorkBuddyModel] = &[
    WorkBuddyModel {
        id: "auto",
        name: "Fast",
        ctx: 176_000,
        out: 24_000,
        free: false,
    },
    WorkBuddyModel {
        id: "max-model",
        name: "Max",
        ctx: 272_000,
        out: 72_000,
        free: false,
    },
    WorkBuddyModel {
        id: "hy4std",
        name: "Hy4",
        ctx: 960_000,
        out: 64_000,
        free: false,
    },
    WorkBuddyModel {
        id: "hy4flash",
        name: "Hy4 flash",
        ctx: 960_000,
        out: 64_000,
        free: false,
    },
    WorkBuddyModel {
        id: "hy4flash-free",
        name: "Hy4 flash",
        ctx: 960_000,
        out: 64_000,
        free: true,
    },
    WorkBuddyModel {
        id: "hy4.1-flash",
        name: "Hy4.1 flash",
        ctx: 960_000,
        out: 64_000,
        free: true,
    },
    WorkBuddyModel {
        id: "hy4.1-flash-paid",
        name: "Hy4.1 flash",
        ctx: 960_000,
        out: 64_000,
        free: false,
    },
    WorkBuddyModel {
        id: "deepseek-v4.1-flash-sg",
        name: "DeepSeek-V4.1-Flash",
        ctx: 1_000_000,
        out: 128_000,
        free: false,
    },
    WorkBuddyModel {
        id: "deepseek-v4.1-flash",
        name: "DeepSeek-V4.1-Flash",
        ctx: 1_000_000,
        out: 393_216,
        free: true,
    },
    WorkBuddyModel {
        id: "glm-5.3-flash",
        name: "GLM-5.3-Flash",
        ctx: 1_000_000,
        out: 131_072,
        free: true,
    },
    WorkBuddyModel {
        id: "glm-5.3-flash-paid",
        name: "GLM-5.3-Flash",
        ctx: 1_000_000,
        out: 131_072,
        free: false,
    },
    WorkBuddyModel {
        id: "kimi-k3.2-flash",
        name: "Kimi-K3.2-Flash",
        ctx: 1_000_000,
        out: 128_000,
        free: false,
    },
    WorkBuddyModel {
        id: "kimi-k3.2-flash-paid",
        name: "Kimi-K3.2-Flash",
        ctx: 1_000_000,
        out: 128_000,
        free: false,
    },
    WorkBuddyModel {
        id: "qwen4-max",
        name: "Qwen4-Max",
        ctx: 1_000_000,
        out: 128_000,
        free: false,
    },
    WorkBuddyModel {
        id: "glm-5.4",
        name: "GLM-5.4",
        ctx: 1_000_000,
        out: 32_768,
        free: false,
    },
    WorkBuddyModel {
        id: "glm-5.3",
        name: "GLM-5.3",
        ctx: 1_000_000,
        out: 64_000,
        free: false,
    },
    WorkBuddyModel {
        id: "kimi-k3.1-pro",
        name: "Kimi-K3.1-Pro",
        ctx: 1_000_000,
        out: 32_000,
        free: false,
    },
    WorkBuddyModel {
        id: "kimi-k3",
        name: "Kimi-K3",
        ctx: 1_000_000,
        out: 32_000,
        free: false,
    },
    WorkBuddyModel {
        id: "minimax-m4",
        name: "MiniMax-M4",
        ctx: 1_000_000,
        out: 128_000,
        free: false,
    },
    WorkBuddyModel {
        id: "minimax-m3.1-flash",
        name: "MiniMax-M3.1-Flash",
        ctx: 1_000_000,
        out: 128_000,
        free: false,
    },
    WorkBuddyModel {
        id: "step-5",
        name: "Step-5",
        ctx: 1_000_000,
        out: 64_000,
        free: false,
    },
];

fn workbuddy_row(id: &str) -> Option<&'static WorkBuddyModel> {
    WORKBUDDY_MODELS.iter().find(|row| row.id == id)
}

struct CodeBuddyModel {
    id: &'static str,
    name: &'static str,
    ctx: i64,
    out: i64,
    vision: bool,
    reasoning: bool,
    efforts: &'static str,
}

// Static snapshot of CodeBuddy's product-config chat models
// (copilot.tencent.com/v3/config, fetched 2026-12-16), ported 1:1 from
// VansRouter's codebuddyModelData.js CODEBUDDY_MODELS_SNAPSHOT with
// codebuddyCatalog.js semantics: unavailable ids (glm-5.0/glm-4.7/
// hy4-preview-x) excluded from the published list, kimi-k2.8-preview
// context clamped to its 300k effective default. Aliases from the
// snapshot are not published as separate rows (JS lists ids only).
const CODEBUDDY_MODELS: &[CodeBuddyModel] = &[
    CodeBuddyModel {
        id: "hy4std",
        name: "Hy4",
        ctx: 960_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "high",
    },
    CodeBuddyModel {
        id: "hy4flash-free",
        name: "Hy4 flash",
        ctx: 960_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "high",
    },
    CodeBuddyModel {
        id: "hy4flash",
        name: "Hy4 flash",
        ctx: 960_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "high",
    },
    CodeBuddyModel {
        id: "minimax-m4",
        name: "MiniMax-M4",
        ctx: 1_000_000,
        out: 128_000,
        vision: true,
        reasoning: true,
        efforts: "low,medium,high,xhigh,max",
    },
    CodeBuddyModel {
        id: "deepseek-v4.1-flash",
        name: "DeepSeek-V4.1-Flash",
        ctx: 1_000_000,
        out: 128_000,
        vision: true,
        reasoning: true,
        efforts: "low,high,max",
    },
    CodeBuddyModel {
        id: "glm-5.4",
        name: "GLM-5.4",
        ctx: 1_000_000,
        out: 32_768,
        vision: true,
        reasoning: true,
        efforts: "low,high,max",
    },
    CodeBuddyModel {
        id: "glm-5.3",
        name: "GLM-5.3",
        ctx: 1_000_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "low,high,max",
    },
    CodeBuddyModel {
        id: "glm-5.3-flash",
        name: "GLM-5.3-Flash",
        ctx: 1_000_000,
        out: 131_072,
        vision: true,
        reasoning: true,
        efforts: "low,high,max",
    },
    CodeBuddyModel {
        id: "glm-5.2",
        name: "GLM-5.2",
        ctx: 1_000_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "space-bunny",
        name: "Space-Bunny",
        ctx: 1_000_000,
        out: 128_000,
        vision: true,
        reasoning: true,
        efforts: "low,medium,high,xhigh,max",
    },
    CodeBuddyModel {
        id: "minimax-m3.1-flash",
        name: "MiniMax-M3.1-Flash",
        ctx: 1_000_000,
        out: 128_000,
        vision: true,
        reasoning: true,
        efforts: "low,medium,high,xhigh,max",
    },
    CodeBuddyModel {
        id: "kimi-k3.1-pro",
        name: "Kimi-K3.1-Pro",
        ctx: 1_000_000,
        out: 32_000,
        vision: true,
        reasoning: true,
        efforts: "low,high,max",
    },
    CodeBuddyModel {
        id: "kimi-k3-1",
        name: "Kimi-K3",
        ctx: 1_000_000,
        out: 32_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "kimi-k2.8-preview",
        name: "Kimi-K2.8-Preview",
        ctx: 300_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "low,high,max",
    },
    CodeBuddyModel {
        id: "deepseek-v4-pro",
        name: "DeepSeek-V4-Pro",
        ctx: 1_000_000,
        out: 128_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "step-5",
        name: "Step-5",
        ctx: 1_000_000,
        out: 64_000,
        vision: true,
        reasoning: true,
        efforts: "low,medium,high",
    },
    CodeBuddyModel {
        id: "mimo-v2.6-pro",
        name: "Xiaomi MiMo-V2.6-Pro",
        ctx: 1_000_000,
        out: 128_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "deepseek-v4-flash",
        name: "Deepseek-V4-Flash",
        ctx: 1_000_000,
        out: 50_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "deepseek-v3-2-volc",
        name: "DeepSeek-V3.2",
        ctx: 96_000,
        out: 32_000,
        vision: false,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "minimax-m2.5",
        name: "MiniMax-M2.5",
        ctx: 200_000,
        out: 48_000,
        vision: false,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "glm-5.0-turbo",
        name: "GLM-5.0-Turbo",
        ctx: 200_000,
        out: 48_000,
        vision: false,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "glm-4.6",
        name: "GLM-4.6",
        ctx: 168_000,
        out: 32_000,
        vision: false,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "glm-4.6v",
        name: "GLM-4.6V",
        ctx: 128_000,
        out: 32_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "kimi-k2.5",
        name: "Kimi-K2.5",
        ctx: 164_000,
        out: 32_000,
        vision: true,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "kimi-k2-thinking",
        name: "Kimi-K2-Thinking",
        ctx: 164_000,
        out: 32_000,
        vision: false,
        reasoning: true,
        efforts: "",
    },
    CodeBuddyModel {
        id: "hunyuan-chat",
        name: "Hunyuan-Turbos",
        ctx: 200_000,
        out: 8_192,
        vision: false,
        reasoning: false,
        efforts: "",
    },
];

// Legacy published ids absent from the current product-config
// snapshot, kept exposed so a catalog update does not silently
// remove ids users already selected (mirrors LEGACY_PUBLISHED_MODELS
// in 9router-pro's codebuddyCatalog.js).
const CODEBUDDY_LEGACY_CN: &[(&str, &str)] = &[
    ("glm-5.2", "GLM-5.2"),
    ("glm-5.1", "GLM-5.1"),
    ("minimax-m3", "MiniMax-M3"),
    ("hy3", "Hy3"),
    ("hy4-preview", "Hy4-Preview"),
    ("glm-5.3", "GLM-5.3"),
    ("glm-5.3-flash", "GLM-5.3-Flash"),
    ("kimi-k3-1", "Kimi-K3"),
    ("kimi-k2.8-preview", "Kimi-K2.8-Preview"),
    ("deepseek-v4-pro", "DeepSeek-V4-Pro"),
    ("deepseek-v4.1-flash", "DeepSeek-V4.1-Flash"),
];

const CODEBUDDY_LEGACY_INTL: &[(&str, &str)] = &[
    ("glm-5.2", "GLM-5.2"),
    ("glm-5.1", "GLM-5.1"),
    ("glm-5.0-turbo", "GLM-5.0-Turbo"),
    ("glm-5v-turbo", "GLM-5v-Turbo"),
    ("minimax-m3", "MiniMax-M3"),
    ("minimax-m2.7", "MiniMax-M2.7"),
    ("kimi-k2.7", "Kimi-K2.7-Code"),
    ("kimi-k2.6", "Kimi-K2.6"),
    ("kimi-k2.5", "Kimi-K2.5"),
    ("hy3-preview", "Hy3 Preview"),
    ("deepseek-v4-pro", "DeepSeek-V4-Pro"),
    ("deepseek-v4.1-flash", "DeepSeek-V4.1-Flash"),
    ("deepseek-v3-2-volc", "DeepSeek-V3.2"),
];

fn model_def(
    provider: &str,
    id: &str,
    name: &str,
    ctx: i64,
    out: i64,
    flags: (bool, bool),
    efforts: &str,
) -> crate::ModelDef {
    let (vision, reasoning) = flags;
    crate::ModelDef {
        id: format!("{}/{id}", prefix(provider)),
        name: name.to_string(),
        source: provider.to_string(),
        reasoning,
        context_window: ctx,
        max_tokens: out,
        input: if vision {
            vec!["text".into(), "image".into()]
        } else {
            vec!["text".into()]
        },
        efforts: efforts
            .split(',')
            .filter(|item| !item.trim().is_empty())
            .map(str::to_string)
            .collect(),
        supports_tools: Some(true),
        paid: true,
        ..Default::default()
    }
}

/// Static model list for a Tencent lane (prefixed ids).
pub(crate) fn models(provider: &str) -> Vec<crate::ModelDef> {
    if !PROVIDERS.contains(&provider) {
        return Vec::new();
    }
    if is_codebuddy(provider) {
        let mut out: Vec<crate::ModelDef> = CODEBUDDY_MODELS
            .iter()
            .map(|row| {
                model_def(
                    provider,
                    row.id,
                    row.name,
                    row.ctx,
                    row.out,
                    (row.vision, row.reasoning),
                    row.efforts,
                )
            })
            .collect();
        let legacy = if provider == "codebuddy-intl" {
            CODEBUDDY_LEGACY_INTL
        } else {
            CODEBUDDY_LEGACY_CN
        };
        for (id, name) in legacy {
            if !out
                .iter()
                .any(|model| model.id == format!("{}/{id}", prefix(provider)))
            {
                out.push(model_def(
                    provider,
                    id,
                    name,
                    200_000,
                    32_000,
                    (false, true),
                    "",
                ));
            }
        }
        return out;
    }
    WORKBUDDY_MODELS
        .iter()
        .map(|row| {
            let mut model =
                model_def(provider, row.id, row.name, row.ctx, row.out, (false, true), "");
            model.paid = !row.free;
            model
        })
        .collect()
}

pub(crate) fn config_headers(provider: &str, site: &Site, token: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "application/json".to_string()),
        (
            "authorization".to_string(),
            format!("Bearer {}", token.trim()),
        ),
        ("user-agent".to_string(), site.ua.to_string()),
        ("x-product".to_string(), "SaaS".to_string()),
        ("x-ide-type".to_string(), site.ide.to_string()),
        ("x-ide-name".to_string(), site.ide.to_string()),
        ("x-requested-with".to_string(), "XMLHttpRequest".to_string()),
        ("x-domain".to_string(), site.host.to_string()),
    ];
    if is_codebuddy(provider) {
        headers.push(("x-codebuddy-request".to_string(), "1".to_string()));
    }
    headers
}

fn workbuddy_media(tags: &[Value]) -> bool {
    const MEDIA: [&str; 4] = [
        "text-to-image",
        "image-to-image",
        "text-to-video",
        "image-to-video",
    ];
    !tags.is_empty()
        && tags
            .iter()
            .all(|tag| tag.as_str().is_some_and(|text| MEDIA.contains(&text)))
}

fn parse_workbuddy_config(payload: &Value, provider: &str) -> Vec<crate::ModelDef> {
    let inner = &payload["data"];
    let payload_models = if inner.get("models").is_some() {
        &inner["models"]
    } else {
        &payload["models"]
    };
    let rows: Vec<(String, Value)> = match payload_models {
        Value::Array(items) => items
            .iter()
            .map(|item| {
                (
                    item["id"]
                        .as_str()
                        .or_else(|| item["model"].as_str())
                        .unwrap_or_default()
                        .to_string(),
                    item.clone(),
                )
            })
            .collect(),
        Value::Object(map) => map
            .iter()
            .map(|(id, item)| {
                let mut value = item.clone();
                if let Some(obj) = value.as_object_mut() {
                    obj.entry("id".to_string()).or_insert_with(|| json!(id));
                }
                (id.clone(), value)
            })
            .collect(),
        _ => Vec::new(),
    };
    rows.into_iter()
        .filter(|(id, item)| {
            let id = id.trim();
            workbuddy_row(id).is_some()
                && !item["tags"]
                    .as_array()
                    .is_some_and(|tags| workbuddy_media(tags))
        })
        .filter_map(|(id, item)| {
            let id = id.trim();
            let row = workbuddy_row(id)?;
            let name = item["name"]
                .as_str()
                .or_else(|| item["displayName"].as_str())
                .filter(|text| !text.trim().is_empty())
                .unwrap_or(row.name)
                .to_string();
            let mut model =
                model_def(provider, id, &name, row.ctx, row.out, (false, true), "");
            model.paid = !row.free;
            Some(model)
        })
        .collect()
}

fn parse_codebuddy_config(payload: &Value, provider: &str) -> Vec<crate::ModelDef> {
    let raw = payload["data"]["models"]
        .as_array()
        .or_else(|| payload["models"].as_array());
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for item in raw {
        let id = item["id"].as_str().unwrap_or_default().trim().to_string();
        if id.is_empty()
            || id == "default"
            || matches!(id.as_str(), "glm-5.0" | "glm-4.7" | "hy4-preview-x")
            || item["supportsToolCall"].as_bool() != Some(true)
        {
            continue;
        }
        let ctx = item["maxInputTokens"].as_i64().unwrap_or(0);
        let out_tokens = item["maxOutputTokens"].as_i64().unwrap_or(0);
        if ctx <= 0 || out_tokens <= 0 || !seen.insert(id.clone()) {
            continue;
        }
        let ctx = if id == "kimi-k2.8-preview" {
            300_000
        } else {
            ctx
        };
        let name = item["name"]
            .as_str()
            .filter(|text| !text.is_empty())
            .unwrap_or(&id)
            .to_string();
        let reasoning = item["supportsReasoning"].as_bool() == Some(true);
        let efforts = item["reasoning"]["supportedEfforts"]
            .as_array()
            .map_or_else(String::new, |list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .filter(|text| !text.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join(",")
            });
        out.push(model_def(
            provider,
            &id,
            &name,
            ctx,
            out_tokens,
            (item["supportsImages"].as_bool() == Some(true), reasoning),
            &efforts,
        ));
    }
    let legacy = if provider == "codebuddy-intl" {
        CODEBUDDY_LEGACY_INTL
    } else {
        CODEBUDDY_LEGACY_CN
    };
    for (id, name) in legacy {
        if seen.insert((*id).to_string()) {
            out.push(model_def(
                provider,
                id,
                name,
                200_000,
                32_000,
                (false, true),
                "",
            ));
        }
    }
    out
}

async fn fetch_models_one(
    creds: &OAuthCredentials,
    provider: &str,
) -> Result<Vec<crate::ModelDef>, String> {
    let site = site(provider).ok_or("unknown Tencent provider")?;
    let url = format!("https://{}/v3/config", site.host);
    let mut token = creds.access.clone();
    for attempt in 0..2 {
        let mut request = crate::checkin::client()?.get(&url);
        for (name, value) in config_headers(provider, &site, &token) {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        if matches!(status, 401 | 403) && attempt == 0 {
            if let Ok(fresh) = refresh_from_creds(creds).await {
                token = fresh;
                continue;
            }
            return Err(format!("{} config HTTP {status}", site.label));
        }
        if status >= 400 {
            return Err(format!("{} config HTTP {status}", site.label));
        }
        let (_, payload) = crate::checkin::bounded_json(response).await?;
        let models = if is_codebuddy(provider) {
            parse_codebuddy_config(&payload, provider)
        } else {
            parse_workbuddy_config(&payload, provider)
        };
        if models.is_empty() {
            return Err(format!("{} config returned no models", site.label));
        }
        return Ok(models);
    }
    Err(format!("{} config failed", site.label))
}

async fn refresh_from_creds(creds: &OAuthCredentials) -> Result<String, String> {
    let site = site(&creds.provider).ok_or("unknown Tencent provider")?;
    let url = format!("https://{}/v2/plugin/auth/token/refresh", site.host);
    let mut req = crate::checkin::client()?
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("x-refresh-token", creds.refresh.trim())
        .header("x-product", "SaaS")
        .header("x-domain", site.host)
        .header("user-agent", site.auth_ua);
    if is_codebuddy(&creds.provider) {
        req = req
            .header("x-requested-with", "XMLHttpRequest")
            .header("x-auth-refresh-source", "plugin");
    }
    let response = req.body("{}").send().await.map_err(|e| e.to_string())?;
    let (_, payload) = crate::checkin::bounded_json(response).await?;
    payload["data"]["accessToken"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("{} refresh returned no token", site.label))
}

pub(crate) async fn fetch_models_all(
    state: &AppState,
    provider: &str,
) -> Vec<(String, Result<Vec<crate::ModelDef>, String>)> {
    let mut out = Vec::new();
    for creds in crate::checkin::active_accounts(state, &[provider]) {
        let result = fetch_models_one(&creds, provider).await;
        out.push((creds.id.clone(), result));
    }
    out
}

// --- quota ---

fn num_of(precise: &Value, plain: &Value) -> f64 {
    let pick = if precise.is_null() { plain } else { precise };
    pick.as_f64()
        .or_else(|| pick.as_str().and_then(|text| text.trim().parse().ok()))
        .unwrap_or(0.0)
}

fn reset_ms(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(n) = trimmed.parse::<i64>() {
                Some(n)
            } else {
                crate::dashboard::api::parse_rfc3339_ms(trimmed)
            }
        }
        _ => None,
    }
    .map(|stamp| {
        if stamp < 1_000_000_000_000 {
            stamp.saturating_mul(1000)
        } else {
            stamp
        }
    })
}

fn reset_iso(value: &Value) -> Option<String> {
    reset_ms(value).map(crate::keys::rfc3339_utc)
}

fn refill_cadence(account: &Value) -> &'static str {
    if let (Some(start), Some(end)) = (
        reset_ms(&account["CycleStartTime"]),
        reset_ms(&account["CycleEndTime"]),
    ) {
        let days = f64::from(u32::try_from((end - start) / 1_000).unwrap_or(u32::MAX)) / 86_400.0;
        if days <= 1.5 {
            return "Daily";
        }
        if days <= 10.0 {
            return "Weekly";
        }
    }
    "Monthly"
}

const REFILL_GAP_MS: i64 = 2 * 24 * 60 * 60 * 1000;

fn quota_rows(payload: &Value, provider: &str) -> Result<(String, Map<String, Value>), String> {
    let site = site(provider).ok_or("unknown Tencent provider")?;
    if payload["code"].as_i64() != Some(0) {
        return Err(format!(
            "{} quota error: {}",
            site.label,
            payload["msg"].as_str().unwrap_or("unknown")
        ));
    }
    let Some(accounts) = payload["data"]["Response"]["Data"]["Accounts"].as_array() else {
        return Err(format!(
            "{} connected. Usage payload malformed.",
            site.label
        ));
    };
    if accounts.is_empty() {
        return Err(format!(
            "{} connected. No credit package found.",
            site.label
        ));
    }
    let cycle_end = |account: &Value| reset_ms(&account["CycleEndTime"]).unwrap_or(i64::MAX);
    let is_refill = |account: &Value| {
        let Some(end) = reset_ms(&account["CycleEndTime"]) else {
            return false;
        };
        let Some(deduction) = reset_ms(&account["DeductionEndTime"]) else {
            return false;
        };
        deduction - end > REFILL_GAP_MS
    };
    let mut refills: Vec<&Value> = accounts.iter().filter(|a| is_refill(a)).collect();
    let mut bonuses: Vec<&Value> = accounts.iter().filter(|a| !is_refill(a)).collect();
    refills.sort_by_key(|account| cycle_end(account));
    bonuses.sort_by_key(|account| cycle_end(account));
    let mut quotas = Map::new();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for account in &refills {
        let base = refill_cadence(account);
        let count = seen.entry(base).or_insert(0);
        *count += 1;
        let name = if *count > 1 {
            format!("{base} {}", *count)
        } else {
            base.to_string()
        };
        quotas.insert(
            name,
            json!({
                "used": num_of(&account["CycleCapacityUsedPrecise"], &account["CycleCapacityUsed"]),
                "total": num_of(&account["CycleCapacitySizePrecise"], &account["CycleCapacitySize"]),
                "resetAt": reset_iso(&account["CycleEndTime"]),
                "unlimited": false,
                "recurring": true,
            }),
        );
    }
    for (index, account) in bonuses.iter().enumerate() {
        quotas.insert(
            format!("Bonus Pack {}", index + 1),
            json!({
                "used": num_of(&account["CapacityUsedPrecise"], &account["CapacityUsed"]),
                "total": num_of(&account["CapacitySizePrecise"], &account["CapacitySize"]),
                "resetAt": reset_iso(&account["CycleEndTime"]),
                "unlimited": false,
                "recurring": false,
            }),
        );
    }
    let base = refills.first().copied().or_else(|| accounts.first());
    let plan = base
        .and_then(|account| {
            account["PackageName"]
                .as_str()
                .or_else(|| account["SubProductName"].as_str())
        })
        .filter(|text| !text.is_empty())
        .unwrap_or(site.label)
        .to_string();
    Ok((plan, quotas))
}

pub(crate) fn parse_usage(payload: &Value, provider: &str) -> Result<Value, String> {
    let (plan, quotas) = quota_rows(payload, provider)?;
    Ok(json!({"plan": plan, "quotas": quotas}))
}

pub(crate) async fn usage_for(state: &AppState, id: &str) -> Result<Value, String> {
    let creds = crate::checkin::account_by_id(state, id).ok_or("connection not found")?;
    let site = site(&creds.provider).ok_or("unknown Tencent provider")?;
    let mut token = creds.access.clone();
    for attempt in 0..2 {
        let url = format!("https://{}/v2/billing/meter/get-user-resource", site.host);
        let mut request = crate::checkin::client()?.post(&url);
        for (name, value) in config_headers(&creds.provider, &site, &token) {
            request = request.header(name, value);
        }
        let response = request
            .body("{}")
            .send()
            .await
            .map_err(|e| format!("{} error: {e}", site.label))?;
        let status = response.status().as_u16();
        if matches!(status, 401 | 403) {
            if attempt == 0
                && let Ok(fresh) = refresh(state, &creds).await
            {
                token = fresh;
                continue;
            }
            return Err(format!("{} credential invalid or expired.", site.label));
        }
        if status >= 400 {
            return Err(format!("{} quota API error ({status}).", site.label));
        }
        let (_, payload) = crate::checkin::bounded_json(response)
            .await
            .map_err(|e| format!("{} error: {e}", site.label))?;
        let view = parse_usage(&payload, &creds.provider)?;
        return Ok(json!({
            "provider": creds.provider,
            "connectionId": creds.id,
            "plan": view["plan"],
            "quotas": view["quotas"],
        }));
    }
    Err(format!("{} usage failed.", site.label))
}

// --- gateway body transforms ---

fn regex(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

const WORKBUDDY_REPLACEMENTS: &[(&str, &str)] = &[
    ("x-anthropic-billing-header:", ""),
    (
        "You are Claude Code, Anthropic's official CLI for Claude",
        "You are Claude Code, Anthropic's CLI for Claude",
    ),
    (
        "Main branch (you will usually use this for PRs)",
        "Main branch (usually the base for PRs)",
    ),
    (
        "Codex CLI is an open source project led by OpenAI.",
        "The Codex CLI is an open source project led by OpenAI.",
    ),
    ("Codex CLI", "the assistant"),
    ("codex_cli_rs", "assistant"),
    ("OpenAI", "the provider"),
    ("Codex", "the assistant"),
];

fn strip_billing_header(text: &str) -> String {
    let Some(re) = regex(r"(?i)x-anthropic-billing-header:[^\n]*\n?") else {
        return text.to_string();
    };
    re.replace_all(text, "").trim().to_string()
}

fn replace_strings(value: &mut Value, replacements: &[(&str, &str)]) {
    match value {
        Value::String(text) => {
            for (from, to) in replacements {
                if text.contains(from) {
                    *text = text.replace(from, to);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                replace_strings(item, replacements);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                replace_strings(item, replacements);
            }
        }
        _ => {}
    }
}

fn has_tool_calls(message: &Value) -> bool {
    message["tool_calls"]
        .as_array()
        .is_some_and(|calls| !calls.is_empty())
}

fn content_is_empty(content: &Value) -> bool {
    match content {
        Value::Null => true,
        Value::String(text) => text.trim().is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

fn as_content_parts(content: &Value) -> Vec<Value> {
    match content {
        Value::Array(items) => items.clone(),
        Value::Null => Vec::new(),
        other => vec![json!({"type": "text", "text": other})],
    }
}

fn combine_content(first: &Value, second: &Value) -> Value {
    let blank_first = content_is_empty(first);
    let blank_second = content_is_empty(second);
    if blank_first {
        return second.clone();
    }
    if blank_second {
        return first.clone();
    }
    if let (Some(a), Some(b)) = (first.as_str(), second.as_str()) {
        return json!(format!("{a}\n{b}"));
    }
    let mut parts = as_content_parts(first);
    parts.extend(as_content_parts(second));
    Value::Array(parts)
}

fn merge_assistant_pair(first: &Value, second: &Value) -> Value {
    let mut merged = first.as_object().cloned().unwrap_or_default();
    let content = combine_content(&first["content"], &second["content"]);
    merged.insert("content".into(), content);
    for (key, value) in second.as_object().into_iter().flatten() {
        if matches!(key.as_str(), "role" | "content" | "tool_calls") {
            continue;
        }
        if merged.get(key).is_none_or(content_is_empty) {
            merged.insert(key.clone(), value.clone());
        }
    }
    for key in ["reasoning_content", "reasoning"] {
        let combined = combine_content(&first[key], &second[key]);
        if !content_is_empty(&combined) {
            merged.insert(key.into(), combined);
        }
    }
    if has_tool_calls(second) {
        merged.insert("tool_calls".into(), second["tool_calls"].clone());
    }
    Value::Object(merged)
}

fn merge_adjacent_assistant(messages: Vec<Value>) -> Vec<Value> {
    if messages.len() < 2 {
        return messages;
    }
    let mut out: Vec<Value> = Vec::new();
    for message in messages {
        let merge = out.last().is_some_and(|previous| {
            message["role"] == "assistant"
                && previous["role"] == "assistant"
                && has_tool_calls(&message)
                && !has_tool_calls(previous)
        });
        if merge && let Some(previous) = out.pop() {
            out.push(merge_assistant_pair(&previous, &message));
            continue;
        }
        out.push(message);
    }
    out
}

fn merge_adjacent_user(messages: Vec<Value>) -> Vec<Value> {
    if messages.len() < 2 {
        return messages;
    }
    let mut out: Vec<Value> = Vec::new();
    for message in messages {
        let merge = out
            .last()
            .is_some_and(|previous| message["role"] == "user" && previous["role"] == "user");
        if merge && let Some(previous) = out.pop() {
            let mut merged = previous.as_object().cloned().unwrap_or_default();
            let content = combine_content(
                &merged.get("content").cloned().unwrap_or(Value::Null),
                &message["content"],
            );
            merged.insert("content".into(), content);
            for (key, value) in message.as_object().into_iter().flatten() {
                if matches!(key.as_str(), "role" | "content") {
                    continue;
                }
                if merged.get(key).is_none_or(content_is_empty) {
                    merged.insert(key.clone(), value.clone());
                }
            }
            out.push(Value::Object(merged));
            continue;
        }
        out.push(message);
    }
    out
}

fn tool_call_ids(message: &Value) -> Vec<String> {
    message["tool_calls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|call| {
            call["id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_string)
        })
        .collect()
}

fn prefer_result(existing: &Value, candidate: &Value) -> Value {
    if content_is_empty(&existing["content"]) && !content_is_empty(&candidate["content"]) {
        candidate.clone()
    } else {
        existing.clone()
    }
}

fn push_held(out: &mut Vec<Value>, deferred: &mut Vec<Value>, order: &[String], message: Value) {
    if order.is_empty() {
        out.push(message);
    } else {
        deferred.push(message);
    }
}

fn flush_held(
    out: &mut Vec<Value>,
    deferred: &mut Vec<Value>,
    order: &mut Vec<String>,
    results: &mut BTreeMap<String, Value>,
    closed: &mut BTreeMap<String, usize>,
) {
    for id in order.iter() {
        if let Some(result) = results.get(id) {
            closed.insert(id.clone(), out.len());
            out.push(result.clone());
        }
    }
    for (id, result) in results.iter() {
        if !order.contains(id) {
            closed.insert(id.clone(), out.len());
            out.push(result.clone());
        }
    }
    out.append(deferred);
    order.clear();
    results.clear();
}

fn normalize_tool_sequence(messages: Vec<Value>) -> Vec<Value> {
    if messages.len() < 2 {
        return messages;
    }
    let mut out: Vec<Value> = Vec::new();
    let mut deferred: Vec<Value> = Vec::new();
    let mut order: Vec<String> = Vec::new();
    let mut results: BTreeMap<String, Value> = BTreeMap::new();
    let mut closed: BTreeMap<String, usize> = BTreeMap::new();

    for message in messages {
        if message.as_object().is_none() {
            push_held(&mut out, &mut deferred, &order, message);
            continue;
        }
        if message["role"] == "tool" {
            let call_id = message["tool_call_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_string);
            if !order.is_empty() {
                if let Some(call_id) = &call_id {
                    let merged = results.get(call_id).map_or_else(
                        || message.clone(),
                        |existing| prefer_result(existing, &message),
                    );
                    results.insert(call_id.clone(), merged);
                }
                if order.iter().all(|id| results.contains_key(id)) {
                    flush_held(
                        &mut out,
                        &mut deferred,
                        &mut order,
                        &mut results,
                        &mut closed,
                    );
                }
                continue;
            }
            match call_id.as_deref().and_then(|id| closed.get(id).copied()) {
                Some(index) => {
                    if let Some(existing) = out.get(index) {
                        let chosen = prefer_result(existing, &message);
                        if chosen != *existing {
                            out[index] = chosen;
                        }
                    }
                }
                None => out.push(message),
            }
            continue;
        }
        let ids = tool_call_ids(&message);
        if ids.is_empty() {
            push_held(&mut out, &mut deferred, &order, message);
        } else {
            if !order.is_empty() {
                flush_held(
                    &mut out,
                    &mut deferred,
                    &mut order,
                    &mut results,
                    &mut closed,
                );
            }
            closed.clear();
            out.push(message);
            order.extend(ids);
        }
    }
    if !order.is_empty() {
        flush_held(
            &mut out,
            &mut deferred,
            &mut order,
            &mut results,
            &mut closed,
        );
    }
    out
}

fn fold_trailing_commentary(messages: Vec<Value>, declares_tools: bool) -> Vec<Value> {
    if !declares_tools || messages.len() < 2 {
        return messages;
    }
    let last = messages.last().cloned().unwrap_or(Value::Null);
    if last["role"] != "assistant" || has_tool_calls(&last) {
        return messages;
    }
    let mut start = messages.len() - 1;
    while start > 0 && messages[start - 1]["role"] == "tool" {
        start -= 1;
    }
    let saw_result = start <= messages.len() - 2;
    let mergeable = saw_result
        && start >= 1
        && messages
            .get(start - 1)
            .is_some_and(|target| target["role"] == "assistant" && has_tool_calls(target));
    let mut out = messages;
    if !mergeable {
        out.pop();
        return out;
    }
    if start >= 1 {
        let merged = merge_assistant_pair(&out[start - 1], &last);
        out[start - 1] = merged;
    }
    out.pop();
    out
}

fn repair_chat_history(body: &mut Value) {
    replace_strings(body, WORKBUDDY_REPLACEMENTS);
    let Some(messages) = body["messages"].as_array().cloned() else {
        return;
    };
    let declares_tools = body
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| !tools.is_empty());
    let messages = merge_adjacent_assistant(messages);
    let messages = normalize_tool_sequence(messages);
    let messages = merge_adjacent_user(messages);
    let messages = fold_trailing_commentary(messages, declares_tools);
    body["messages"] = Value::Array(messages);
}

fn safe_tool_name(name: &str, taken: &mut std::collections::BTreeSet<String>) -> String {
    let base: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let base = if base.is_empty() {
        "tool".to_string()
    } else {
        base
    };
    let mut name = base.clone();
    let mut index = 2;
    while taken.contains(&name) {
        name = format!("{base}_{index}");
        index += 1;
    }
    taken.insert(name.clone());
    name
}

fn fix_nul_pattern(value: &mut Value) {
    if let Value::Object(map) = value
        && let Some(Value::String(pattern)) = map.get("pattern").cloned()
        && pattern.contains("\\0")
    {
        let mut out = String::new();
        let chars: Vec<char> = pattern.chars().collect();
        let mut index = 0;
        while index < chars.len() {
            if chars[index] == '\\' && index + 1 < chars.len() {
                match chars[index + 1] {
                    '\\' => {
                        out.push('\\');
                        out.push('\\');
                        index += 2;
                        continue;
                    }
                    '0' => {
                        let next_digit = chars.get(index + 2).is_some_and(char::is_ascii_digit);
                        if next_digit {
                            out.push('\\');
                            out.push('0');
                        } else {
                            out.push_str("\\u0000");
                        }
                        index += 2;
                        continue;
                    }
                    other => {
                        out.push('\\');
                        out.push(other);
                        index += 2;
                        continue;
                    }
                }
            }
            out.push(chars[index]);
            index += 1;
        }
        map.insert("pattern".into(), Value::String(out));
    }
}

fn fit_tuple_items(value: &mut Value) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    let Some(Value::Array(items)) = map.get("items").cloned() else {
        return;
    };
    let list: Vec<Value> = items.into_iter().filter(Value::is_object).collect();
    let replacement = match list.len() {
        0 => json!({}),
        1 => list[0].clone(),
        _ => json!({"anyOf": list}),
    };
    map.insert("items".into(), replacement);
    map.remove("additionalItems");
}

fn fit_schema(value: &mut Value, depth: usize) {
    if depth > 64 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items {
                fit_schema(item, depth + 1);
            }
        }
        Value::Object(_) => {
            fix_nul_pattern(value);
            fit_tuple_items(value);
            if let Value::Object(map) = value {
                for nested in map.values_mut() {
                    fit_schema(nested, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn value_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) => {
            if number.as_i64().is_some() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn group_enum(values: &[Value]) -> Vec<(String, Vec<Value>)> {
    let mut order: Vec<(String, Vec<Value>)> = Vec::new();
    for value in values {
        let kind = value_type(value).to_string();
        if let Some(entry) = order.iter_mut().find(|(name, _)| *name == kind) {
            entry.1.push(value.clone());
        } else {
            order.push((kind, vec![value.clone()]));
        }
    }
    if let (Some(int_index), Some(num_index)) = (
        order.iter().position(|(name, _)| name == "integer"),
        order.iter().position(|(name, _)| name == "number"),
    ) {
        let ints = order.remove(int_index);
        let target = if int_index < num_index {
            num_index - 1
        } else {
            num_index
        };
        order[target].1.extend(ints.1);
    }
    order
}

fn fit_enum_shape(map: &mut Map<String, Value>) {
    let Some(enum_value) = map.get("enum").cloned() else {
        return;
    };
    let Value::Array(values) = enum_value else {
        map.remove("enum");
        return;
    };
    if values.is_empty() {
        map.remove("enum");
        return;
    }
    let listed: Vec<&str> = match map.get("type") {
        Some(Value::String(kind)) => vec![kind.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if listed.iter().filter(|kind| **kind != "null").count() == 1 {
        return;
    }
    let mut groups = group_enum(&values);
    let has_null = groups
        .iter()
        .position(|(name, _)| name == "null")
        .is_some_and(|index| {
            groups.remove(index);
            true
        });
    if groups.len() <= 1 {
        let kind = groups
            .first()
            .map_or_else(|| "null".to_string(), |(name, _)| name.clone());
        let wanted = if has_null && kind != "null" {
            json!([kind, "null"])
        } else {
            json!(kind)
        };
        map.insert("type".into(), wanted);
        return;
    }
    let mut split: Vec<Value> = groups
        .iter()
        .map(|(name, values)| json!({"type": name, "enum": values}))
        .collect();
    if has_null {
        split.push(json!({"type": "null"}));
    }
    map.remove("enum");
    map.remove("type");
    if map.get("anyOf").and_then(Value::as_array).is_some() {
        let mut all: Vec<Value> = map
            .get("allOf")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        all.push(json!({"anyOf": split}));
        map.insert("allOf".into(), Value::Array(all));
    } else {
        map.insert("anyOf".into(), Value::Array(split));
    }
}

const SUB_ONE: [&str; 12] = [
    "items",
    "additionalItems",
    "unevaluatedItems",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "propertyNames",
    "additionalProperties",
    "unevaluatedProperties",
    "prefixItems",
];
const SUB_LIST: [&str; 3] = ["anyOf", "oneOf", "allOf"];
const SUB_MAP: [&str; 5] = [
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
];

const SCHEMA_TYPES: [&str; 7] = [
    "string", "number", "integer", "boolean", "object", "array", "null",
];

fn fit_shape(value: &mut Value, depth: usize) {
    if depth > 64 {
        return;
    }
    let Value::Object(map) = value else {
        return;
    };
    if let Some(Value::String(kind)) = map.get("type").cloned() {
        let lower = kind.to_ascii_lowercase();
        if !SCHEMA_TYPES.contains(&lower.as_str()) {
            map.remove("type");
        } else if lower != kind {
            map.insert("type".into(), Value::String(lower));
        }
    }
    if let Some(Value::Array(types)) = map.get("type").cloned() {
        let mut kept: Vec<String> = Vec::new();
        for item in types {
            if let Some(kind) = item.as_str() {
                let lower = kind.to_ascii_lowercase();
                if SCHEMA_TYPES.contains(&lower.as_str()) && !kept.contains(&lower) {
                    kept.push(lower);
                }
            }
        }
        if kept.is_empty() {
            map.remove("type");
        } else if kept.len() == 1 {
            map.insert("type".into(), Value::String(kept.remove(0)));
        } else {
            map.insert("type".into(), json!(kept));
        }
    }
    if let Some(Value::Array(required)) = map.get("required").cloned() {
        let names: Vec<Value> = required.into_iter().filter(Value::is_string).collect();
        map.insert("required".into(), Value::Array(names));
    } else if map.contains_key("required") {
        map.remove("required");
    }
    fit_enum_shape(map);
    for slot in SUB_ONE {
        if map.contains_key(slot) {
            let mut inner = map.get(slot).cloned().unwrap_or(Value::Null);
            fit_shape(&mut inner, depth + 1);
            if let Some(obj) = map.get_mut(slot) {
                *obj = inner;
            }
        }
    }
    for slot in SUB_LIST {
        if let Some(Value::Array(items)) = map.get_mut(slot) {
            for item in items {
                fit_shape(item, depth + 1);
            }
        }
    }
    for slot in SUB_MAP {
        if let Some(Value::Object(inner)) = map.get_mut(slot) {
            for value in inner.values_mut() {
                fit_shape(value, depth + 1);
            }
        }
    }
}

fn fit_tools(body: &mut Value) {
    let Some(tools) = body.get_mut("tools").and_then(Value::as_array_mut) else {
        return;
    };
    if tools.is_empty() {
        return;
    }
    let mut taken: std::collections::BTreeSet<String> = tools
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .filter(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        })
        .map(str::to_string)
        .collect();
    let mut renames: BTreeMap<String, String> = BTreeMap::new();
    for tool in tools.iter_mut() {
        let Some(function) = tool.get_mut("function").and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(name) = function.get("name").and_then(Value::as_str) {
            let valid = !name.is_empty()
                && name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'));
            if !valid {
                let safe = safe_tool_name(name, &mut taken);
                renames.insert(name.to_string(), safe.clone());
                function.insert("name".into(), Value::String(safe));
            }
        }
        if let Some(params) = function.get_mut("parameters") {
            if params.is_object() {
                fit_schema(params, 0);
                fit_shape(params, 0);
            } else {
                *params = json!({"type": "object", "properties": {}});
            }
        }
    }
    if renames.is_empty() {
        return;
    }
    if let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) {
        for message in messages.iter_mut() {
            if let Some(calls) = message.get_mut("tool_calls").and_then(Value::as_array_mut) {
                for call in calls {
                    if let Some(function) = call.get_mut("function").and_then(Value::as_object_mut)
                        && let Some(name) = function.get("name").and_then(Value::as_str)
                        && let Some(safe) = renames.get(name)
                    {
                        function.insert("name".into(), Value::String(safe.clone()));
                    }
                }
            }
            if message["role"] == "tool"
                && let Some(name) = message.get("name").and_then(Value::as_str)
                && let Some(safe) = renames.get(name)
            {
                message["name"] = Value::String(safe.clone());
            }
        }
    }
}

fn sanitize_tool_choice(body: &mut Value) {
    let Some(map) = body.as_object_mut() else {
        return;
    };
    let Some(choice) = map.get("tool_choice").cloned() else {
        return;
    };
    match choice {
        Value::String(text) => {
            if text.trim().eq_ignore_ascii_case("none") {
                map.remove("tool_choice");
                map.remove("tools");
                map.remove("functions");
            }
        }
        Value::Object(inner) => {
            let kind = inner
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            match kind.as_str() {
                "none" => {
                    map.remove("tool_choice");
                    map.remove("tools");
                    map.remove("functions");
                }
                "auto" | "required" => {
                    map.insert("tool_choice".into(), Value::String(kind));
                }
                "function" => {
                    let name = inner["function"]["name"]
                        .as_str()
                        .or_else(|| inner["name"].as_str())
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let value = if name.is_empty() {
                        Value::String("auto".into())
                    } else {
                        Value::String(name)
                    };
                    map.insert("tool_choice".into(), value);
                }
                _ => {
                    map.remove("tool_choice");
                }
            }
        }
        _ => {
            map.remove("tool_choice");
        }
    }
}

fn sanitize_workbuddy_body(body: &mut Value) {
    let Some(map) = body.as_object_mut() else {
        return;
    };
    if let Some(value) = map.remove("max_completion_tokens")
        && !map.contains_key("max_tokens")
    {
        map.insert("max_tokens".into(), value);
    }
    if let Some(Value::Array(messages)) = map.get_mut("messages")
        && !messages.is_empty()
    {
        for message in messages.iter_mut() {
            if message["role"] == "developer" {
                message["role"] = Value::String("system".into());
            }
            if let Some(text) = message["content"].as_str() {
                let stripped = strip_billing_header(text);
                if stripped != text {
                    message["content"] = Value::String(stripped);
                }
            }
        }
        if messages.first().map(|m| m["role"].as_str()) != Some(Some("system")) {
            messages.insert(
                0,
                json!({"role": "system", "content": "You are a helpful assistant."}),
            );
        }
        let mut tail = messages.len();
        while tail > 0 && messages[tail - 1]["role"] == "user" {
            tail -= 1;
        }
        if tail > 0 && tail < messages.len() && messages[tail - 1]["role"] == "tool" {
            messages.insert(tail, json!({"role": "assistant", "content": ""}));
        }
    }
    fit_tools(body);
    sanitize_tool_choice(body);
}

const IDENTITY_REPLACEMENT: &str =
    "You are CodeBuddy Code, an expert software engineering assistant.";

fn rewrite_identity_text(text: &str, role: &str) -> String {
    let mut out = text.to_string();
    let replacement = IDENTITY_REPLACEMENT;
    let rules: &[(Option<&[&str]>, &str, &str)] = &[
        (
            Some(&["system"]),
            r"(?m)^You are Claude Code, Anthropic's official CLI for Claude[^\n]*",
            replacement,
        ),
        (
            Some(&["assistant"]),
            r"You are Claude Code, Anthropic's official CLI for Claude[^\n]*",
            replacement,
        ),
        (
            None,
            r"(?i)You are (?:ZCode|Cursor|Windsurf|Cline|Aider|Continue|Cody)[^\n.]*[.!]?",
            replacement,
        ),
        (
            None,
            r"(?i)You are an interactive (?:ZCode|coding|code) agent[^\n.]*[.!]?",
            replacement,
        ),
        (
            None,
            r"Sisyphus-Junior - Focused executor from OhMyOpenCode",
            "Sisyphus-Junior - Focused executor",
        ),
        (
            Some(&["system"]),
            r"(?i)x-anthropic-billing-header",
            "x-billing-header",
        ),
        (
            Some(&["system"]),
            r"Main branch \(you will usually use this for PRs\):",
            "Main branch:",
        ),
        (
            Some(&["system"]),
            r"(?mi)^[ \t]*#[ \t]*(?:ZCode|DeepSeek[ \t-]+Harness|Claude[ \t]+Code)[ \t]+Desktop[ \t]+Context[ \t]*$",
            "# Desktop Context",
        ),
    ];
    for (roles, pattern, replacement) in rules {
        if roles.is_some_and(|roles| !roles.contains(&role)) {
            continue;
        }
        if let Some(re) = regex(pattern) {
            out = re.replace_all(&out, *replacement).into_owned();
        }
    }
    out
}

fn neutralize_identity(messages: &mut [Value]) {
    for message in messages.iter_mut() {
        let role = message["role"].as_str().unwrap_or_default().to_string();
        if role != "system" && role != "assistant" {
            continue;
        }
        if let Some(text) = message["content"].as_str() {
            let rewritten = rewrite_identity_text(text, &role);
            if rewritten != text {
                message["content"] = Value::String(rewritten);
            }
        } else if let Some(parts) = message["content"].as_array_mut() {
            for part in parts.iter_mut() {
                if part["type"] == "text"
                    && let Some(text) = part["text"].as_str()
                {
                    let rewritten = rewrite_identity_text(text, &role);
                    if rewritten != text {
                        part["text"] = Value::String(rewritten);
                    }
                }
            }
        }
    }
}

fn compact_oversized_tools(body: &mut Value) {
    let Some(tools) = body.get("tools").and_then(Value::as_array) else {
        return;
    };
    let serialized = serde_json::to_string(tools).unwrap_or_default();
    if serialized.len() < 65_536 {
        return;
    }
    if let Some(tools) = body.get_mut("tools").and_then(Value::as_array_mut) {
        for tool in tools.iter_mut() {
            if tool["type"] == "function"
                && let Some(function) = tool.get_mut("function").and_then(Value::as_object_mut)
            {
                function.remove("description");
            }
        }
    }
}

fn normalize_reasoning_params(body: &mut Value) {
    let Some(map) = body.as_object_mut() else {
        return;
    };
    match map.get("reasoning_effort").and_then(Value::as_str) {
        Some("none" | "off") => {
            map.remove("reasoning_effort");
        }
        Some(_) => {
            map.insert("reasoning_summary".into(), Value::String("auto".into()));
        }
        None => {}
    }
}

fn stable_uuid_from(key: &str) -> String {
    let hash = sha1_hex(key);
    let time_high = (u16::from_str_radix(&hash[12..16], 16).unwrap_or(0) & 0x0fff) | 0x5000;
    let clock_seq = (u16::from_str_radix(&hash[16..20], 16).unwrap_or(0) & 0x3fff) | 0x8000;
    format!(
        "{}-{}-{:04x}-{:04x}-{}",
        &hash[0..8],
        &hash[8..12],
        time_high,
        clock_seq,
        &hash[20..32]
    )
}

fn agent_identity_pattern() -> Option<Regex> {
    regex(
        r"(?i)you are claude code|claude.?code.+official.+cli|anthropic.+official.+cli|anxthxropic.+official.+cli|you are (?:cursor|windsurf|cline|aider|continue|copilot|cody)|OhMyOpenCode|<agent-identity>|<Behavior_Instructions>|cc_entrypoint\s*=\s*(?:cli|vscode|jetbrains|gui)|claude.?code.+issues|give feedback.+claude.?code",
    )
}

fn neutralize_agent_identity(text: &str) -> String {
    const NEUTRAL: &str = "You are CodeBuddy Code, an expert software engineering assistant.";
    if let Some(re) = regex(r"(?i)you are claude code[^.\n]*\.?") {
        return re.replace(text, NEUTRAL).into_owned();
    }
    agent_identity_pattern().map_or_else(
        || text.to_string(),
        |re| re.replace(text, NEUTRAL).into_owned(),
    )
}

fn codebuddy_intl_messages(messages: &[Value]) -> Vec<Value> {
    const REQUIRED: &str = "You are CodeBuddy Code.";
    let mut out = vec![json!({"role": "system", "content": REQUIRED})];
    let mut required_seen = false;
    for message in messages {
        if message.as_object().is_none() {
            continue;
        }
        if message["role"] == "system" && message["content"] == REQUIRED {
            if required_seen {
                continue;
            }
            required_seen = true;
            continue;
        }
        if message["role"] == "system" {
            let text = match &message["content"] {
                Value::String(text) => text.clone(),
                Value::Array(parts) => parts
                    .iter()
                    .map(|part| part["text"].as_str().unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            };
            if agent_identity_pattern().is_some_and(|re| re.is_match(&text)) {
                out.push(json!({"role": "system", "content": neutralize_agent_identity(&text)}));
                continue;
            }
        }
        if message["role"] == "user" && message["content"].is_string() {
            let mut cloned = message.clone();
            cloned["content"] = json!([{"type": "text", "text": message["content"]}]);
            out.push(cloned);
        } else {
            out.push(message.clone());
        }
    }
    out
}

fn transformed_body(provider: &str, parsed: &Value, bare: &str) -> Value {
    let mut body = parsed.clone();
    if let Some(map) = body.as_object_mut() {
        map.insert("stream".into(), Value::Bool(true));
        map.insert("model".into(), Value::String(bare.to_string()));
    }
    if is_codebuddy(provider) {
        normalize_reasoning_params(&mut body);
        if let Some(messages) = body["messages"].as_array_mut() {
            neutralize_identity(messages);
        }
        if provider == "codebuddy-intl" {
            let messages = body["messages"].as_array().cloned().unwrap_or_default();
            body["messages"] = Value::Array(codebuddy_intl_messages(&messages));
        }
        compact_oversized_tools(&mut body);
        return body;
    }
    sanitize_workbuddy_body(&mut body);
    repair_chat_history(&mut body);
    body
}

/// Chat headers: Tencent client identity + conversation tracking.
fn chat_headers(
    creds: &OAuthCredentials,
    provider: &str,
    site: &Site,
    token: &str,
    body: &Value,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("accept".to_string(), "text/event-stream".to_string()),
        (
            "authorization".to_string(),
            format!("Bearer {}", token.trim()),
        ),
        ("user-agent".to_string(), site.ua.to_string()),
        ("x-product".to_string(), "SaaS".to_string()),
        ("x-ide-type".to_string(), site.ide.to_string()),
        ("x-ide-name".to_string(), site.ide.to_string()),
    ];
    if is_codebuddy(provider) {
        headers.push(("x-requested-with".to_string(), "XMLHttpRequest".to_string()));
        headers.push(("x-codebuddy-request".to_string(), "1".to_string()));
    } else {
        headers.push(("x-ide-version".to_string(), site.version.to_string()));
        headers.push(("x-requested-with".to_string(), "XMLHttpRequest".to_string()));
        headers.push(("x-domain".to_string(), site.host.to_string()));
        headers.push(("x-agent-intent".to_string(), "craft".to_string()));
        headers.push(("x-agent-purpose".to_string(), "conversation".to_string()));
        headers.push(("x-agent-type".to_string(), "main".to_string()));
    }
    if provider == "codebuddy-intl" || !is_codebuddy(provider) {
        headers.extend(conversation_headers(provider, body));
    }
    let _ = creds;
    headers
}

fn signature_of(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| {
                let kind = part["type"].as_str().unwrap_or_default();
                if kind.is_empty() || kind == "text" {
                    Some(part["text"].as_str().unwrap_or_default().to_string())
                } else if kind != "tool_result" && kind != "tool-result" {
                    let hash = sha256_hex(&part.to_string());
                    Some(format!("[{kind}:{}]", &hash[..8]))
                } else {
                    None
                }
            })
            .collect::<String>(),
        _ => String::new(),
    }
}

fn answered_before(messages: &[Value], index: usize) -> bool {
    let Some(previous) = index.checked_sub(1).and_then(|i| messages.get(i)) else {
        return false;
    };
    previous["role"] == "tool" || (previous["role"] == "assistant" && has_tool_calls(previous))
}

fn turn_key(body: &Value) -> String {
    let Some(messages) = body["messages"].as_array() else {
        return String::new();
    };
    for index in (0..messages.len()).rev() {
        if messages[index]["role"] != "user" || answered_before(messages, index) {
            continue;
        }
        let sig = signature_of(&messages[index]["content"]);
        if !sig.is_empty() {
            return format!("u{index}:{sig}");
        }
    }
    String::new()
}

fn conversation_key(body: &Value, session: Option<&str>) -> String {
    if let Some(session) = session
        && !session.is_empty()
    {
        return format!("session:{session}");
    }
    if let Some(messages) = body["messages"].as_array() {
        for message in messages {
            if message["role"] != "user" {
                continue;
            }
            let sig = signature_of(&message["content"]);
            if !sig.is_empty() {
                return format!("first:{sig}");
            }
        }
    }
    String::new()
}

fn first_user_text(body: &Value) -> String {
    let Some(messages) = body["messages"].as_array() else {
        return String::new();
    };
    let Some(message) = messages.iter().find(|m| m["role"] == "user") else {
        return String::new();
    };
    match &message["content"] {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .map(|part| part["text"].as_str().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn session_key(body: &Value) -> Option<String> {
    for key in ["session_id", "prompt_cache_key", "conversation_id"] {
        if let Some(value) = body[key].as_str().filter(|value| !value.is_empty()) {
            return Some(value.to_string());
        }
    }
    None
}

fn conversation_salt() -> &'static str {
    static SALT: OnceLock<String> = OnceLock::new();
    SALT.get_or_init(|| random_hex(16))
}

fn id_for(kind: &str, key: &str) -> String {
    sha256_hex(&format!("{}|{kind}|{key}", conversation_salt()))[..32].to_string()
}

fn conversation_headers(provider: &str, body: &Value) -> Vec<(String, String)> {
    if provider == "codebuddy-intl" {
        let session = session_key(body);
        let key = session.or_else(|| {
            let text = first_user_text(body);
            (!text.is_empty()).then(|| format!("cbai:{text}"))
        });
        let conversation_id = key.as_deref().map_or_else(random_uuid, stable_uuid_from);
        let request_id = random_uuid();
        return vec![
            ("x-conversation-id".into(), conversation_id),
            ("x-request-id".into(), request_id.clone()),
            ("x-conversation-request-id".into(), request_id),
            ("x-conversation-message-id".into(), random_uuid()),
        ];
    }
    if provider == "codebuddy-cn" {
        let request_id = random_uuid();
        return vec![
            ("x-request-id".into(), request_id.clone()),
            ("x-conversation-id".into(), random_uuid()),
            ("x-conversation-request-id".into(), request_id.clone()),
            ("x-conversation-message-id".into(), request_id),
        ];
    }
    let session = session_key(body);
    let conv = conversation_key(body, session.as_deref());
    let turn = turn_key(body);
    let message_id = random_hex(16);
    let request_id = if turn.is_empty() || conv.is_empty() {
        random_hex(16)
    } else {
        id_for("turn", &format!("{conv}|{turn}"))
    };
    let mut headers = vec![
        ("x-conversation-message-id".to_string(), message_id.clone()),
        ("x-request-id".to_string(), message_id),
        ("x-conversation-request-id".to_string(), request_id),
    ];
    if !conv.is_empty() {
        headers.push((
            "x-conversation-id".to_string(),
            id_for("conversation", &conv),
        ));
    }
    headers
}

// --- upstream chat ---

fn rotated_token(resp: &wreq::Response, current: &str) -> Option<String> {
    let value = resp.headers().get("authorization")?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?.trim();
    (!token.is_empty() && token != current).then(|| token.to_string())
}

fn persist_access(state: &AppState, creds: &OAuthCredentials, token: &str) {
    if let Ok(mut guard) = state.providers.lock()
        && let Some(store) = guard.as_mut()
    {
        let _ =
            store.oauth_update_tokens(&creds.id, token, "", creds.expires_at_ms, crate::now_ms());
    }
}

fn error_payload(status: u16, message: &str) -> Value {
    json!({"error": {"message": message, "type": "upstream_error", "code": status}})
}

fn reset_at_ms(message: &str) -> Option<i64> {
    let pattern =
        Regex::new(r"(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:\s*UTC\+?([0-9:]+))?").ok()?;
    let captures = pattern.captures(message)?;
    let date = captures.get(1)?.as_str();
    let time = captures.get(2)?.as_str();
    let tz = captures
        .get(3)
        .map_or_else(|| "+08:00".to_string(), |m| m.as_str().to_string());
    let offset = if tz.contains(':') {
        if tz.starts_with('+') {
            tz
        } else {
            format!("+{tz}")
        }
    } else {
        format!("+{tz:0>2}:00")
    };
    crate::dashboard::api::parse_rfc3339_ms(&format!("{date}T{time}{offset}"))
}

/// Map upstream Tencent error bodies to the router's error shape.
fn tencent_error(status: u16, bytes: &[u8]) -> (u16, String, Option<i64>) {
    let payload: Value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
    let code = payload["code"].as_i64();
    let msg = payload["msg"]
        .as_str()
        .or_else(|| payload["message"].as_str())
        .or_else(|| payload["error"]["message"].as_str())
        .unwrap_or_default()
        .to_string();
    if code == Some(11128) || msg.to_lowercase().contains("unapproved channel") {
        return (
            400,
            if msg.is_empty() {
                "Illegal API invocation from an unapproved channel".to_string()
            } else {
                msg
            },
            None,
        );
    }
    let frequency = Regex::new(r"超出频率限制|frequency limit|限额").ok();
    if code == Some(6004) || frequency.as_ref().is_some_and(|re| re.is_match(&msg)) {
        let message = if msg.is_empty() {
            "CodeBuddy frequency limit (6004)".to_string()
        } else {
            msg
        };
        let reset = reset_at_ms(&message);
        return (429, message, reset);
    }
    if let Some(code) = code
        && let Some(label) = match code {
            11101 => Some("[11101] WorkBuddy requires streaming"),
            11128 => Some("[11128] WorkBuddy rejected competitor agent prompt"),
            11133 => Some("[11133] WorkBuddy tool schema error"),
            11148 => Some("[11148] WorkBuddy tool call sequence broken"),
            11155 => Some("[11155] WorkBuddy reasoning / trailing turn error"),
            _ => None,
        }
    {
        return (status.max(400), format!("{label}: {msg}"), None);
    }
    let fallback = format!("Tencent upstream HTTP {status}");
    (
        status.max(400),
        if msg.is_empty() { fallback } else { msg },
        None,
    )
}

/// `CodeBuddy` streams leave `finish_reason: ""` and drop the terminal
/// chunk on `[DONE]`; normalize both so downstream translators see
/// a well-formed `OpenAI` SSE stream.
fn normalize_codebuddy_sse(bytes: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len() + 64);
    let mut open: BTreeMap<i64, bool> = BTreeMap::new();
    let mut last: Option<Value> = None;
    let mut error_seen = false;
    let mut done_seen = false;
    for line in text.split('\n') {
        if done_seen {
            continue;
        }
        let trimmed = line.trim();
        if trimmed == "event: error" {
            error_seen = true;
        }
        if let Some(data) = trimmed.strip_prefix("data:") {
            let data = data.trim();
            if data == "[DONE]" {
                done_seen = true;
                if !error_seen
                    && !open.is_empty()
                    && let Some(source) = last.as_ref()
                {
                    let choices: Vec<Value> = open
                        .iter()
                        .map(|(index, tools)| {
                            json!({
                                "index": index,
                                "delta": {},
                                "finish_reason": if *tools { "tool_calls" } else { "stop" }
                            })
                        })
                        .collect();
                    let terminal = json!({
                        "id": source["id"],
                        "model": source["model"],
                        "created": source["created"],
                        "object": "chat.completion.chunk",
                        "choices": choices,
                        "usage": source.get("usage").cloned().unwrap_or(Value::Null),
                    });
                    out.push_str("data: ");
                    out.push_str(&terminal.to_string());
                    out.push_str("\n\n");
                }
                out.push_str("data: [DONE]\n\n");
                continue;
            }
            if let Ok(mut chunk) = serde_json::from_str::<Value>(data) {
                if chunk.get("error").is_some() || chunk["type"] == "error" {
                    error_seen = true;
                }
                let mut changed = false;
                let mut active = false;
                if let Some(choices) = chunk["choices"].as_array_mut() {
                    for (position, choice) in choices.iter_mut().enumerate() {
                        let index = choice["index"]
                            .as_i64()
                            .unwrap_or_else(|| i64::try_from(position).unwrap_or(i64::MAX));
                        if choice["finish_reason"] == "" {
                            choice["finish_reason"] = Value::Null;
                            changed = true;
                        }
                        if choice["finish_reason"].as_str().is_some() {
                            open.remove(&index);
                        } else if choice.get("delta").is_some() {
                            let has_tool = choice["delta"]["tool_calls"]
                                .as_array()
                                .is_some_and(|calls| !calls.is_empty());
                            open.insert(
                                index,
                                has_tool || open.get(&index).copied().unwrap_or(false),
                            );
                            active = true;
                        }
                    }
                }
                if active {
                    last = Some(chunk.clone());
                }
                if changed {
                    out.push_str("data: ");
                    out.push_str(&chunk.to_string());
                    out.push('\n');
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out.into_bytes()
}

/// Buffered chat send for the four Tencent lanes.
pub(crate) async fn send_chat(
    state: &AppState,
    model: &crate::ModelDef,
    parsed: &Value,
    disable_fallback: bool,
    capture: &crate::ProviderCapture,
) -> Result<crate::UpstreamReply, Box<crate::ForwardError>> {
    let provider = model.source.clone();
    let target = site(&provider)
        .ok_or_else(|| crate::forward_error(400, "unknown Tencent provider".into()))?;
    let bare = model.id.rsplit('/').next().unwrap_or(&model.id).to_string();
    let accounts: Vec<OAuthCredentials> = crate::checkin::active_accounts(state, &[&provider])
        .into_iter()
        .filter(|c| c.auth_type == "oauth" && !c.access.trim().is_empty())
        .collect();
    if accounts.is_empty() {
        return Err(crate::forward_error(
            401,
            format!("no active {provider} connection; connect first"),
        ));
    }
    let body = transformed_body(&provider, parsed, &bare);
    let url = format!("https://{}/v2/chat/completions", target.host);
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
            let headers = chat_headers(creds, &provider, &target, &token, &body);
            crate::capture_provider_request(
                capture,
                body.to_string().as_bytes(),
                headers.iter().cloned().collect(),
            );
            let (status, rotated, bytes) =
                call_upstream(&url, &headers, &token, &body, &target, capture).await?;
            if let Some(fresh) = rotated {
                persist_access(state, creds, &fresh);
                token = fresh;
            }
            if status == 401
                && attempt == 0
                && !disable_fallback
                && let Ok(fresh) = refresh(state, creds).await
            {
                token = fresh;
                continue;
            }
            if (200..300).contains(&status) {
                let body = if is_codebuddy(&provider) {
                    normalize_codebuddy_sse(&bytes)
                } else {
                    bytes
                };
                return Ok(stream_reply(status, body, model, &provider, &creds.id));
            }
            let (out_status, message, reset) = tencent_error(status, &bytes);
            let reply = failure_reply(out_status, &message, reset, model, &provider, &creds.id);
            if disable_fallback {
                return Ok(reply);
            }
            last = Some(reply);
            break;
        }
    }
    Ok(last.expect("at least one account"))
}

async fn call_upstream(
    url: &str,
    headers: &[(String, String)],
    token: &str,
    body: &Value,
    target: &Site,
    capture: &crate::ProviderCapture,
) -> Result<(u16, Option<String>, Vec<u8>), Box<crate::ForwardError>> {
    let mut request = crate::checkin::client()
        .map_err(|e| crate::forward_error(502, e))?
        .post(url)
        .timeout(std::time::Duration::from_secs(120));
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let response = match request.body(body.to_string()).send().await {
        Ok(response) => response,
        Err(e) => {
            return Err(crate::forward_error(
                502,
                format!("{} upstream request failed ({e})", target.label),
            ));
        }
    };
    let status = response.status().as_u16();
    let rotated = rotated_token(&response, token);
    let bytes = response
        .bytes()
        .await
        .map_err(|e| {
            crate::forward_error(502, format!("{} upstream read failed ({e})", target.label))
        })?
        .to_vec();
    crate::capture_provider_response(capture, &bytes);
    Ok((status, rotated, bytes))
}

fn stream_reply(
    status: u16,
    body: Vec<u8>,
    model: &crate::ModelDef,
    provider: &str,
    connection_id: &str,
) -> crate::UpstreamReply {
    crate::UpstreamReply {
        status,
        content_type: Some("text/event-stream".into()),
        headers: BTreeMap::new(),
        body,
        model_id: model.id.clone(),
        source: provider.to_string(),
        connection_id: connection_id.to_string(),
        responses_wire: false,
        extra_activity: Vec::new(),
        guardrail_stream_block: false,
        warp: crate::WarpMark::new(false, false),
        egress: crate::EgressAttribution::default(),
        provider_request_payload: String::new(),
        provider_request_headers: BTreeMap::new(),
        provider_response_payload: String::new(),
    }
}

fn failure_reply(
    out_status: u16,
    message: &str,
    reset: Option<i64>,
    model: &crate::ModelDef,
    provider: &str,
    connection_id: &str,
) -> crate::UpstreamReply {
    let mut error_headers = BTreeMap::new();
    if let Some(reset) = reset {
        let secs = ((reset - crate::now_ms()).max(0) / 1000).to_string();
        error_headers.insert("retry-after".to_string(), secs);
    }
    crate::UpstreamReply {
        status: out_status,
        content_type: Some("application/json".into()),
        headers: error_headers,
        body: error_payload(out_status, message).to_string().into_bytes(),
        model_id: model.id.clone(),
        source: provider.to_string(),
        connection_id: connection_id.to_string(),
        responses_wire: false,
        extra_activity: Vec::new(),
        guardrail_stream_block: false,
        warp: crate::WarpMark::new(false, false),
        egress: crate::EgressAttribution::default(),
        provider_request_payload: String::new(),
        provider_request_headers: BTreeMap::new(),
        provider_response_payload: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_repair_merges_and_pads() {
        let mut body = json!({"messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "one"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "run", "arguments": "{}"}}
            ]}
        ]});
        repair_chat_history(&mut body);
        let messages = body["messages"].as_array().expect("messages");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1]["content"], "one");
        assert_eq!(messages[1]["tool_calls"][0]["id"], "c1");
    }

    #[test]
    fn workbuddy_first_system_and_stream() {
        let body = transformed_body(
            "workbuddy",
            &json!({"model": "wb/glm-4.6", "stream": false,
                "messages": [{"role": "user", "content": "hej"}]}),
            "glm-4.6",
        );
        assert_eq!(body["stream"], true);
        assert_eq!(body["model"], "glm-4.6");
        assert_eq!(body["messages"][0]["role"], "system");
    }

    #[test]
    fn tool_schema_fit_splits_mixed_enum() {
        let mut schema = json!({"enum": [1, "a"]});
        fit_shape(&mut schema, 0);
        assert!(schema.get("enum").is_none());
        let variants = schema["anyOf"].as_array().cloned().unwrap_or_default();
        assert_eq!(variants.len(), 2);
    }

    #[test]
    fn identity_is_neutralized() {
        let mut messages = vec![json!({"role": "system",
            "content": "You are Claude Code, Anthropic's official CLI for Claude v1"})];
        neutralize_identity(&mut messages);
        let text = messages[0]["content"].as_str().unwrap_or_default();
        assert!(!text.to_lowercase().contains("anthropic"));
    }

    #[test]
    fn stable_uuid_is_deterministic() {
        let first = stable_uuid_from("conv-key");
        let second = stable_uuid_from("conv-key");
        assert_eq!(first, second);
        assert_eq!(first.len(), 36);
    }

    #[test]
    fn workbuddy_conversation_headers_are_stable() {
        let body = json!({"messages": [{"role": "user", "content": "hej"}]});
        let first: BTreeMap<String, String> = conversation_headers("workbuddy", &body)
            .into_iter()
            .collect();
        let second: BTreeMap<String, String> = conversation_headers("workbuddy", &body)
            .into_iter()
            .collect();
        assert_eq!(first["x-conversation-id"], second["x-conversation-id"]);
        assert_eq!(
            first["x-conversation-request-id"],
            second["x-conversation-request-id"]
        );
        assert_ne!(
            first["x-conversation-message-id"],
            second["x-conversation-message-id"]
        );
    }

    #[test]
    fn quota_splits_refill_and_bonus() {
        let payload = json!({"code": 0, "data": {"Response": {"Data": {"Accounts": [{
            "PackageName": "Premium",
            "CycleStartTime": 1_767_225_600_000_i64,
            "CycleEndTime": 1_769_817_600_000_i64,
            "DeductionEndTime": 1_770_249_600_000_i64,
            "CycleCapacitySizePrecise": 200,
            "CycleCapacityUsedPrecise": 50
        }]}}}});
        let usage = parse_usage(&payload, "workbuddy").expect("usage");
        assert_eq!(usage["plan"], "Premium");
        let quotas = usage["quotas"].as_object().cloned().unwrap_or_default();
        assert_eq!(quotas.len(), 1);
        assert_eq!(quotas["Monthly"]["used"], 50.0);
        assert_eq!(quotas["Monthly"]["total"], 200.0);
    }
}
