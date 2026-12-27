//! Cloudflare, where many households already keep their domain's DNS.
//!
//! API reference: <https://developers.cloudflare.com/api/resources/dns/>.
//! The token needs **Zone > DNS > Edit** and **Zone > Zone > Read**, limited to
//! the one domain. Account API tokens and user API tokens both work. Cloudflare
//! recommends account tokens for servers, because they don't belong to one
//! person. Cloudflare can't limit a token to a single record, so the
//! token can change any record in that domain. Households who want a narrower
//! token can point `_acme-challenge` at a deSEC name with a CNAME instead.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use hyper::{Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::{
    ADDRESS_TTL, DnsError, DnsProvider, Srv, address_type, plain_host, quoted_txt, short_detail,
    txt_value,
};
use crate::http::{BoxError, Client, Reply};

const PROVIDER: &str = "Cloudflare";
const API: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare's trace page, which says what address a request came from.
/// Its IPv4 address, so the answer is the home's public IPv4 address.
pub(crate) const TRACE_HOST: &str = "1.1.1.1";

/// The shortest TTL Cloudflare allows on most plans. Challenge records are
/// short-lived, so there's no reason to cache them longer.
const TTL: u32 = 60;

/// Cloudflare says changes usually reach all of its nameservers within
/// seconds. Accordion waits for the nearest ones, then this long more.
const PROPAGATION_DELAY: Duration = Duration::from_secs(10);

/// Cloudflare error codes that mean the token itself is wrong, rather than
/// missing a permission: an invalid token, and a malformed one.
const BAD_TOKEN_CODES: &[u32] = &[9109, 6003, 6111];

#[derive(Clone)]
pub struct Cloudflare {
    client: Client,
    api: String,
    token: String,
    /// The trace page, which tests point elsewhere.
    trace: String,
}

/// Every Cloudflare reply has this shape.
#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct ApiError {
    code: u32,
    message: String,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    ttl: u32,
    /// An MX record's preference.
    #[serde(default)]
    priority: Option<u16>,
    /// An SRV record's parts.
    #[serde(default)]
    data: Option<SrvData>,
}

#[derive(Deserialize)]
struct SrvData {
    priority: u16,
    weight: u16,
    port: u16,
    target: String,
}

impl Cloudflare {
    pub fn new(token: impl Into<String>) -> Result<Self, BoxError> {
        Ok(Self {
            client: Client::new()?,
            api: API.to_owned(),
            token: token.into(),
            trace: format!("https://{TRACE_HOST}/cdn-cgi/trace"),
        })
    }

    #[cfg(test)]
    fn with_api(api: &str, token: &str) -> Self {
        Self {
            client: Client::allowing_http(),
            api: api.to_owned(),
            token: token.to_owned(),
            trace: format!("{api}/cdn-cgi/trace"),
        }
    }

    /// The address this request comes from, as Cloudflare's trace page
    /// says: the home's public IPv4 address.
    pub(crate) async fn public_address(&self) -> Result<IpAddr, DnsError> {
        let reply = self
            .client
            .get(&self.trace)
            .await
            .map_err(|source| DnsError::Unreachable {
                provider: PROVIDER,
                source,
            })?;
        String::from_utf8_lossy(&reply.body)
            .lines()
            .find_map(|line| line.strip_prefix("ip=")?.trim().parse().ok())
            .filter(|_| reply.status.is_success())
            .ok_or_else(|| DnsError::Rejected {
                provider: PROVIDER,
                status: reply.status.as_u16(),
                detail: "The trace page didn't say what the address is.".into(),
            })
    }

    /// Finds the zone that holds `record` by trying the name, then each
    /// parent name, down to two labels, since a zone is never a bare
    /// top-level domain.
    async fn zone_for(&self, record: &str) -> Result<Zone, DnsError> {
        let mut candidate = record;
        while candidate.contains('.') {
            // A label such as _acme-challenge never starts a zone.
            if !candidate.starts_with('_') {
                let url = format!("{}/zones?name={candidate}", self.api);
                let zones: Vec<Zone> = self.call(Method::GET, &url, None, record).await?;
                if let Some(zone) = zones.into_iter().next() {
                    return Ok(zone);
                }
            }
            candidate = candidate.split_once('.').map_or("", |(_, parent)| parent);
        }
        Err(DnsError::NoZone {
            provider: PROVIDER,
            name: record.to_owned(),
        })
    }

    async fn records(
        &self,
        zone: &Zone,
        record_type: &str,
        name: &str,
    ) -> Result<Vec<Record>, DnsError> {
        let url = format!(
            "{}/zones/{}/dns_records?type={record_type}&name={name}",
            self.api, zone.id
        );
        self.call(Method::GET, &url, None, name).await
    }

    async fn delete(&self, zone: &Zone, records: Vec<Record>, name: &str) -> Result<(), DnsError> {
        for old in records {
            let url = format!("{}/zones/{}/dns_records/{}", self.api, zone.id, old.id);
            self.call::<serde_json::Value>(Method::DELETE, &url, None, name)
                .await?;
        }
        Ok(())
    }

    async fn create(
        &self,
        zone: &Zone,
        body: serde_json::Value,
        name: &str,
    ) -> Result<(), DnsError> {
        let url = format!("{}/zones/{}/dns_records", self.api, zone.id);
        self.call::<serde_json::Value>(Method::POST, &url, Some(body), name)
            .await?;
        Ok(())
    }

    pub(crate) async fn txt_records(&self, name: &str) -> Result<Vec<String>, DnsError> {
        let zone = self.zone_for(name).await?;
        let records = self.records(&zone, "TXT", name).await?;
        Ok(records
            .iter()
            .map(|record| txt_value(&record.content))
            .collect())
    }

    pub(crate) async fn set_txt_records(
        &self,
        name: &str,
        values: &[String],
    ) -> Result<(), DnsError> {
        let zone = self.zone_for(name).await?;
        let mut missing: Vec<&String> = values.iter().collect();
        let mut stale = Vec::new();
        for record in self.records(&zone, "TXT", name).await? {
            let value = txt_value(&record.content);
            match missing.iter().position(|wanted| **wanted == value) {
                Some(at) => {
                    missing.remove(at);
                }
                None => stale.push(record),
            }
        }
        for value in missing {
            let content = quoted_txt(value);
            // In place of an old one where there is one, so a name that has
            // SPF is never without it.
            if let Some(old) = stale.pop() {
                let url = format!("{}/zones/{}/dns_records/{}", self.api, zone.id, old.id);
                let body = Some(json!({ "content": content }));
                self.call::<serde_json::Value>(Method::PATCH, &url, body, name)
                    .await?;
                continue;
            }
            let body = json!({
                "type": "TXT",
                "name": name,
                "content": content,
                "ttl": ADDRESS_TTL,
            });
            self.create(&zone, body, name).await?;
        }
        self.delete(&zone, stale, name).await
    }

    pub(crate) async fn mx_records(&self, name: &str) -> Result<Vec<(u16, String)>, DnsError> {
        let zone = self.zone_for(name).await?;
        let records = self.records(&zone, "MX", name).await?;
        Ok(records
            .iter()
            .map(|record| (record.priority.unwrap_or(0), plain_host(&record.content)))
            .collect())
    }

    pub(crate) async fn set_mx_records(
        &self,
        name: &str,
        records: &[(u16, String)],
    ) -> Result<(), DnsError> {
        let zone = self.zone_for(name).await?;
        let mut missing: Vec<&(u16, String)> = records.iter().collect();
        let mut stale = Vec::new();
        for record in self.records(&zone, "MX", name).await? {
            let found = (record.priority.unwrap_or(0), plain_host(&record.content));
            match missing.iter().position(|wanted| **wanted == found) {
                Some(at) => {
                    missing.remove(at);
                }
                None => stale.push(record),
            }
        }
        // The new ones go in before the old ones go, so the domain always
        // has somewhere to take its mail.
        for (preference, host) in missing {
            let body = json!({
                "type": "MX",
                "name": name,
                "content": host,
                "priority": preference,
                "ttl": ADDRESS_TTL,
            });
            self.create(&zone, body, name).await?;
        }
        self.delete(&zone, stale, name).await
    }

    pub(crate) async fn srv_records(&self, name: &str) -> Result<Vec<Srv>, DnsError> {
        let zone = self.zone_for(name).await?;
        let records = self.records(&zone, "SRV", name).await?;
        Ok(records.iter().filter_map(srv_of).collect())
    }

    pub(crate) async fn set_srv_records(
        &self,
        name: &str,
        records: &[Srv],
    ) -> Result<(), DnsError> {
        let zone = self.zone_for(name).await?;
        let mut missing: Vec<&Srv> = records.iter().collect();
        let mut stale = Vec::new();
        for record in self.records(&zone, "SRV", name).await? {
            match srv_of(&record)
                .and_then(|found| missing.iter().position(|wanted| **wanted == found))
            {
                Some(at) => {
                    missing.remove(at);
                }
                None => stale.push(record),
            }
        }
        for srv in missing {
            let body = json!({
                "type": "SRV",
                "name": name,
                "data": {
                    "priority": srv.priority,
                    "weight": srv.weight,
                    "port": srv.port,
                    "target": srv.target,
                },
                "ttl": ADDRESS_TTL,
            });
            self.create(&zone, body, name).await?;
        }
        self.delete(&zone, stale, name).await
    }

    pub(crate) async fn alias(&self, name: &str) -> Result<Option<String>, DnsError> {
        let zone = self.zone_for(name).await?;
        let records = self.records(&zone, "CNAME", name).await?;
        Ok(records.first().map(|record| plain_host(&record.content)))
    }

    pub(crate) async fn set_alias(&self, name: &str, target: Option<&str>) -> Result<(), DnsError> {
        let zone = self.zone_for(name).await?;
        let existing = self.records(&zone, "CNAME", name).await?;
        if let (Some(target), [only]) = (target, existing.as_slice())
            && plain_host(&only.content) == plain_host(target)
            && !only.proxied
        {
            return Ok(());
        }
        self.delete(&zone, existing, name).await?;
        let Some(target) = target else {
            return Ok(());
        };
        let body = json!({
            "type": "CNAME",
            "name": name,
            "content": target,
            "ttl": ADDRESS_TTL,
            // Cloudflare's proxy can't reach a server on the home network.
            "proxied": false,
        });
        self.create(&zone, body, name).await
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<serde_json::Value>,
        record: &str,
    ) -> Result<T, DnsError> {
        let authorization = format!("Bearer {}", self.token);
        let reply = self
            .client
            .send_json(method, url, &authorization, body.as_ref())
            .await
            .map_err(|source| DnsError::Unreachable {
                provider: PROVIDER,
                source,
            })?;
        parse(&reply, record)
    }
}

/// An SRV record from Cloudflare's parts of it.
fn srv_of(record: &Record) -> Option<Srv> {
    let data = record.data.as_ref()?;
    Some(Srv {
        priority: data.priority,
        weight: data.weight,
        port: data.port,
        target: plain_host(&data.target),
    })
}

fn parse<T: DeserializeOwned>(reply: &Reply, record: &str) -> Result<T, DnsError> {
    let envelope: Option<Envelope<T>> = serde_json::from_slice(&reply.body).ok();
    let (success, errors, result) = match envelope {
        Some(envelope) => (envelope.success, envelope.errors, envelope.result),
        None => (false, Vec::new(), None),
    };
    if reply.status.is_success()
        && success
        && let Some(result) = result
    {
        return Ok(result);
    }

    let bad_token = errors
        .iter()
        .any(|error| BAD_TOKEN_CODES.contains(&error.code));
    match reply.status {
        StatusCode::UNAUTHORIZED => Err(DnsError::Unauthorized { provider: PROVIDER }),
        _ if bad_token => Err(DnsError::Unauthorized { provider: PROVIDER }),
        StatusCode::FORBIDDEN => Err(DnsError::Forbidden {
            provider: PROVIDER,
            record: record.to_owned(),
        }),
        status => {
            let detail = if errors.is_empty() {
                String::from_utf8_lossy(&reply.body).into_owned()
            } else {
                errors
                    .iter()
                    .map(|error| format!("{} (code {})", error.message, error.code))
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            Err(DnsError::Rejected {
                provider: PROVIDER,
                status: status.as_u16(),
                detail: short_detail(&detail),
            })
        }
    }
}

impl DnsProvider for Cloudflare {
    async fn set_txt(&self, record: &str, value: &str) -> Result<(), DnsError> {
        let zone = self.zone_for(record).await?;
        // Remove leftovers from an earlier attempt, so the authority sees
        // only the current value.
        let stale = self.records(&zone, "TXT", record).await?;
        self.delete(&zone, stale, record).await?;
        let body = json!({
            "type": "TXT",
            "name": record,
            // Cloudflare recommends quoting TXT content. ACME values are
            // base64url, so they never contain quotes or backslashes.
            "content": format!("\"{value}\""),
            "ttl": TTL,
        });
        self.create(&zone, body, record).await
    }

    async fn clear_txt(&self, record: &str) -> Result<(), DnsError> {
        let zone = self.zone_for(record).await?;
        let existing = self.records(&zone, "TXT", record).await?;
        self.delete(&zone, existing, record).await
    }

    async fn set_address(&self, name: &str, address: IpAddr) -> Result<(), DnsError> {
        let zone = self.zone_for(name).await?;
        let record_type = address_type(address);
        let content = address.to_string();
        let existing = self.records(&zone, record_type, name).await?;
        // Leave a correct record alone, so restarts don't change DNS.
        if let [only] = existing.as_slice()
            && only.content == content
            && only.ttl == ADDRESS_TTL
            && !only.proxied
        {
            return Ok(());
        }
        // Cloudflare can't replace a set of records in one call. The name
        // has no address for a moment between these calls, which is fine,
        // since the old address is wrong anyway.
        self.delete(&zone, existing, name).await?;
        let body = json!({
            "type": record_type,
            "name": name,
            "content": content,
            "ttl": ADDRESS_TTL,
            // Cloudflare's proxy can't reach an address on the home network.
            "proxied": false,
        });
        self.create(&zone, body, name).await
    }

    async fn clear_address(&self, name: &str, ipv6: bool) -> Result<(), DnsError> {
        let zone = self.zone_for(name).await?;
        let existing = self
            .records(&zone, if ipv6 { "AAAA" } else { "A" }, name)
            .await?;
        self.delete(&zone, existing, name).await
    }

    fn propagation_delay(&self) -> Duration {
        PROPAGATION_DELAY
    }
}

// Keeps the token out of logs.
impl fmt::Debug for Cloudflare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cloudflare")
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::{Path, Query, State};
    use axum::http::HeaderMap;
    use axum::http::header::AUTHORIZATION;
    use axum::routing::{delete, get};
    use serde_json::Value;

    use super::*;

    /// A stand-in for the Cloudflare API with one zone, `example.com`, that
    /// already has a stale challenge record. It records every change.
    #[derive(Clone, Default)]
    struct FakeCloudflare {
        changes: Arc<Mutex<Vec<String>>>,
        created: Arc<Mutex<Vec<Value>>>,
    }

    fn ok(result: Value) -> (StatusCode, String) {
        let body = json!({ "success": true, "errors": [], "result": result });
        (StatusCode::OK, body.to_string())
    }

    fn authorized(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
        if headers[AUTHORIZATION] == "Bearer secret" {
            return Ok(());
        }
        let body = json!({
            "success": false,
            "errors": [{ "code": 9109, "message": "Invalid access token" }],
            "result": null,
        });
        Err((StatusCode::FORBIDDEN, body.to_string()))
    }

    async fn start() -> (Cloudflare, FakeCloudflare) {
        let fake = FakeCloudflare::default();
        let app = Router::new()
            .route(
                "/zones",
                get(
                    |headers: HeaderMap, Query(query): Query<Vec<(String, String)>>| async move {
                        if let Err(denied) = authorized(&headers) {
                            return denied;
                        }
                        match query.iter().find(|(key, _)| key == "name") {
                            Some((_, name)) if name == "example.com" => {
                                ok(json!([{ "id": "zone1", "name": "example.com" }]))
                            }
                            _ => ok(json!([])),
                        }
                    },
                ),
            )
            .route(
                "/zones/zone1/dns_records",
                get(|Query(query): Query<Vec<(String, String)>>| async move {
                    let kind = |wanted: &str| query.iter().any(|(key, value)| key == "type" && value == wanted);
                    if kind("SRV") {
                        return ok(json!([
                            { "id": "old-imap", "content": "1 143 imap.example.net", "priority": 0,
                              "data": { "priority": 0, "weight": 1, "port": 143, "target": "imap.example.net" } },
                            { "id": "kept-imaps", "content": "1 993 home.example.com", "priority": 0,
                              "data": { "priority": 0, "weight": 1, "port": 993, "target": "home.example.com" } },
                        ]));
                    }
                    if kind("CNAME") {
                        return ok(json!([{ "id": "alias", "content": "old.example.net" }]));
                    }
                    if kind("MX") {
                        return ok(json!([
                            { "id": "google", "content": "ASPMX.L.GOOGLE.COM", "priority": 1 },
                            { "id": "kept", "content": "mail.home.example.com", "priority": 10 },
                        ]));
                    }
                    ok(json!([
                        { "id": "stale", "content": "\"v=spf1 include:a.example ~all\"" },
                        { "id": "other", "content": "site-verification=1" },
                    ]))
                })
                .post(
                    |State(fake): State<FakeCloudflare>, body: String| async move {
                        fake.changes.lock().unwrap().push("create".into());
                        fake.created
                            .lock()
                            .unwrap()
                            .push(serde_json::from_str(&body).unwrap());
                        ok(json!({ "id": "new" }))
                    },
                ),
            )
            .route(
                "/zones/zone1/dns_records/{id}",
                delete(
                    |State(fake): State<FakeCloudflare>, Path(id): Path<String>| async move {
                        fake.changes.lock().unwrap().push(format!("delete {id}"));
                        ok(json!({ "id": id }))
                    },
                )
                .patch(
                    |State(fake): State<FakeCloudflare>, Path(id): Path<String>, body: String| async move {
                        fake.changes.lock().unwrap().push(format!("change {id}: {body}"));
                        ok(json!({ "id": id }))
                    },
                ),
            )
            .route(
                "/cdn-cgi/trace",
                get(|| async { "fl=123\nh=1.1.1.1\nip=203.0.113.7\nts=1762180000\n" }),
            )
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Cloudflare::with_api(&api, "secret"), fake)
    }

    #[tokio::test]
    async fn finds_the_public_address_and_clears_records() {
        let (cloudflare, fake) = start().await;
        assert_eq!(
            cloudflare.public_address().await.unwrap(),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        cloudflare
            .clear_address("k3x9q2wm7f.accordion.example.com", false)
            .await
            .unwrap();
        assert_eq!(
            *fake.changes.lock().unwrap(),
            ["delete stale", "delete other"]
        );
    }

    #[tokio::test]
    async fn replaces_and_clears_the_challenge_record() {
        let (cloudflare, fake) = start().await;
        let record = "_acme-challenge.accordion.example.com";

        cloudflare.set_txt(record, "abc123").await.unwrap();
        cloudflare.clear_txt(record).await.unwrap();

        assert_eq!(
            *fake.changes.lock().unwrap(),
            [
                "delete stale",
                "delete other",
                "create",
                "delete stale",
                "delete other"
            ]
        );
        assert_eq!(
            fake.created.lock().unwrap()[0],
            json!({ "type": "TXT", "name": record, "content": "\"abc123\"", "ttl": 60 })
        );
    }

    #[tokio::test]
    async fn replaces_a_wrong_address() {
        let (cloudflare, fake) = start().await;

        cloudflare
            .set_address("accordion.example.com", "192.168.1.20".parse().unwrap())
            .await
            .unwrap();

        assert_eq!(
            *fake.changes.lock().unwrap(),
            ["delete stale", "delete other", "create"]
        );
        assert_eq!(
            fake.created.lock().unwrap()[0],
            json!({
                "type": "A",
                "name": "accordion.example.com",
                "content": "192.168.1.20",
                "ttl": 300,
                "proxied": false,
            })
        );
    }

    #[tokio::test]
    async fn changes_one_txt_record_and_leaves_the_rest() {
        let (cloudflare, fake) = start().await;
        let mut records = cloudflare.txt_records("example.com").await.unwrap();
        assert_eq!(
            records,
            ["v=spf1 include:a.example ~all", "site-verification=1"]
        );

        records[0] = "v=spf1 a:mail.example.com ~all".into();
        records.push("new".into());
        cloudflare
            .set_txt_records("example.com", &records)
            .await
            .unwrap();
        cloudflare
            .set_txt_records("example.com", &[records[1].clone()])
            .await
            .unwrap();
        // The stand-in goes on showing what it had.
        assert_eq!(
            *fake.changes.lock().unwrap(),
            [
                r#"change stale: {"content":"\"v=spf1 a:mail.example.com ~all\""}"#,
                "create",
                "delete stale"
            ]
        );
        assert_eq!(
            fake.created.lock().unwrap()[0],
            json!({ "type": "TXT", "name": "example.com", "content": "\"new\"", "ttl": 300 })
        );
    }

    #[tokio::test]
    async fn changes_service_records_and_aliases() {
        let (cloudflare, fake) = start().await;
        let name = "_imaps._tcp.example.com";
        let kept = Srv {
            priority: 0,
            weight: 1,
            port: 993,
            target: "home.example.com".into(),
        };
        let records = cloudflare.srv_records(name).await.unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1], kept);
        let added = Srv {
            port: 465,
            ..kept.clone()
        };
        cloudflare
            .set_srv_records(name, &[kept, added])
            .await
            .unwrap();
        assert_eq!(
            fake.created.lock().unwrap()[0],
            json!({ "type": "SRV", "name": name, "ttl": 300,
                    "data": { "priority": 0, "weight": 1, "port": 465, "target": "home.example.com" } })
        );

        assert_eq!(
            cloudflare
                .alias("autoconfig.example.com")
                .await
                .unwrap()
                .as_deref(),
            Some("old.example.net")
        );
        cloudflare
            .set_alias("autoconfig.example.com", Some("OLD.example.net."))
            .await
            .unwrap();
        cloudflare
            .set_alias("autoconfig.example.com", Some("home.example.com"))
            .await
            .unwrap();
        cloudflare
            .set_alias("autoconfig.example.com", None)
            .await
            .unwrap();
        assert_eq!(
            *fake.changes.lock().unwrap(),
            [
                "create",
                "delete old-imap",
                "delete alias",
                "create",
                "delete alias"
            ],
            "a correct alias is left alone"
        );
        assert_eq!(
            fake.created.lock().unwrap()[1],
            json!({ "type": "CNAME", "name": "autoconfig.example.com",
                    "content": "home.example.com", "ttl": 300, "proxied": false })
        );
    }

    #[tokio::test]
    async fn adds_mail_servers_before_taking_old_ones_away() {
        let (cloudflare, fake) = start().await;
        assert_eq!(
            cloudflare.mx_records("example.com").await.unwrap(),
            [
                (1, "aspmx.l.google.com".into()),
                (10, "mail.home.example.com".into())
            ]
        );
        let wanted = [
            (10, "mail.home.example.com".to_owned()),
            (20, "backup.example.net".to_owned()),
        ];
        cloudflare
            .set_mx_records("example.com", &wanted)
            .await
            .unwrap();
        assert_eq!(*fake.changes.lock().unwrap(), ["create", "delete google"]);
        assert_eq!(
            fake.created.lock().unwrap()[0],
            json!({ "type": "MX", "name": "example.com", "content": "backup.example.net",
                    "priority": 20, "ttl": 300 })
        );
    }

    #[tokio::test]
    async fn explains_problems() {
        let (cloudflare, _) = start().await;
        let missing = cloudflare
            .set_txt("_acme-challenge.example.org", "abc")
            .await;
        assert!(
            matches!(missing, Err(DnsError::NoZone { .. })),
            "{missing:?}"
        );

        let wrong_token = Cloudflare {
            token: "wrong".into(),
            ..cloudflare
        };
        let refused = wrong_token
            .set_txt("_acme-challenge.example.com", "abc")
            .await;
        assert!(
            matches!(refused, Err(DnsError::Unauthorized { .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn reports_cloudflare_errors() {
        let reply = Reply {
            status: StatusCode::BAD_REQUEST,
            body: json!({
                "success": false,
                "errors": [{ "code": 81058, "message": "An identical record already exists." }],
                "result": null,
            })
            .to_string()
            .into(),
        };
        let result = parse::<Value>(&reply, "_acme-challenge.example.com");
        match result {
            Err(DnsError::Rejected { status, detail, .. }) => {
                assert_eq!(status, 400);
                assert_eq!(detail, "An identical record already exists. (code 81058)");
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn debug_output_hides_the_token() {
        let cloudflare = Cloudflare::with_api("http://localhost", "secret");
        assert!(!format!("{cloudflare:?}").contains("secret"));
    }
}
