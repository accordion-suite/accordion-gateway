//! Looking things up in DNS for sending mail (decision 44 in the
//! `accordion` repo's `docs/decisions`): which servers take a domain's
//! mail, where they are, and what a domain's records say.
//!
//! Lookups go to the DNS servers this computer uses, as everything else on
//! it does, apart from [`Lookups::texts_now`].

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use hickory_resolver::TokioResolver;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};

use crate::propagation::{direct_resolver, find_nameservers};

/// Why a lookup found nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupError {
    /// There's no such name.
    NoName,
    /// The name is there, without a record of this kind.
    NoRecord,
    /// Nobody answered, so it may work later.
    Failed(String),
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoName => f.write_str("There's no such name."),
            Self::NoRecord => f.write_str("There's no such record."),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for LookupError {}

impl From<NetError> for LookupError {
    fn from(err: NetError) -> Self {
        if err.is_nx_domain() {
            Self::NoName
        } else if err.is_no_records_found() {
            Self::NoRecord
        } else {
            Self::Failed(err.to_string())
        }
    }
}

/// Cloning it is cheap.
#[derive(Clone, Default)]
pub struct Lookups {
    /// Made at the first lookup, so a server that sends no mail never reads
    /// the computer's DNS settings for it.
    resolver: Arc<OnceLock<TokioResolver>>,
}

impl Lookups {
    fn resolver(&self) -> Result<&TokioResolver, LookupError> {
        if let Some(resolver) = self.resolver.get() {
            return Ok(resolver);
        }
        let resolver = TokioResolver::builder_tokio()
            .and_then(|builder| builder.build())
            .map_err(|err| LookupError::Failed(err.to_string()))?;
        Ok(self.resolver.get_or_init(|| resolver))
    }

    /// What `pick` takes from the records of `kind` at `name`.
    async fn find<T>(
        &self,
        name: &str,
        kind: RecordType,
        pick: impl Fn(&RData) -> Option<T>,
    ) -> Result<Vec<T>, LookupError> {
        find(self.resolver()?, name, kind, pick).await
    }

    /// The servers that take mail for `domain`, each with its preference:
    /// the lowest goes first. An empty name says the domain takes no mail.
    pub async fn mail_servers(&self, domain: &str) -> Result<Vec<(u16, String)>, LookupError> {
        mail_servers(self.resolver()?, domain).await
    }

    /// A domain's mail servers, as its own name servers have them now, for
    /// checking a change.
    pub async fn mail_servers_now(&self, domain: &str) -> Result<Vec<(u16, String)>, LookupError> {
        for server in find_nameservers(domain).await.unwrap_or_default() {
            let Ok(resolver) = direct_resolver(server) else {
                continue;
            };
            match mail_servers(&resolver, domain).await {
                Err(LookupError::Failed(_)) => {}
                answer => return answer,
            }
        }
        self.mail_servers(domain).await
    }

    /// A host's addresses, IPv4 first.
    pub async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, LookupError> {
        let ipv4 = self.find(host, RecordType::A, |data| match data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            _ => None,
        });
        let ipv6 = self.find(host, RecordType::AAAA, |data| match data {
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        });
        match tokio::join!(ipv4, ipv6) {
            (Ok(mut addresses), ipv6) => {
                addresses.extend(ipv6.unwrap_or_default());
                Ok(addresses)
            }
            (Err(_), Ok(addresses)) => Ok(addresses),
            // What matters is whether it's worth trying again.
            (Err(LookupError::NoRecord), Err(failed @ LookupError::Failed(_))) => Err(failed),
            (Err(err), Err(_)) => Err(err),
        }
    }

    /// The names an address says it has, from its PTR records.
    pub async fn names(&self, address: IpAddr) -> Result<Vec<String>, LookupError> {
        let found = self.resolver()?.reverse_lookup(address).await?;
        Ok(found
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::PTR(name) => Some(plain(&name.0.to_ascii())),
                _ => None,
            })
            .collect())
    }

    /// The TXT records at `name`.
    pub async fn texts(&self, name: &str) -> Result<Vec<String>, LookupError> {
        texts(self.resolver()?, name).await
    }

    /// The TXT records at `name` as the domain's own name servers have them
    /// now. Others can go on giving an old answer for hours after a change.
    pub async fn texts_now(&self, name: &str) -> Result<Vec<String>, LookupError> {
        for server in find_nameservers(name).await.unwrap_or_default() {
            let Ok(resolver) = direct_resolver(server) else {
                continue;
            };
            match texts(&resolver, name).await {
                Err(LookupError::Failed(_)) => {}
                answer => return answer,
            }
        }
        // Some networks let nobody ask other name servers.
        self.texts(name).await
    }
}

async fn mail_servers(
    resolver: &TokioResolver,
    domain: &str,
) -> Result<Vec<(u16, String)>, LookupError> {
    find(resolver, domain, RecordType::MX, |data| match data {
        RData::MX(mx) => Some((mx.preference, plain(&mx.exchange.to_ascii()))),
        _ => None,
    })
    .await
}

async fn texts(resolver: &TokioResolver, name: &str) -> Result<Vec<String>, LookupError> {
    find(resolver, name, RecordType::TXT, |data| match data {
        RData::TXT(txt) => Some(String::from_utf8_lossy(&txt.txt_data.concat()).into_owned()),
        _ => None,
    })
    .await
}

async fn find<T>(
    resolver: &TokioResolver,
    name: &str,
    kind: RecordType,
    pick: impl Fn(&RData) -> Option<T>,
) -> Result<Vec<T>, LookupError> {
    // An absolute name, so the computer's search domains never apply.
    let name = format!("{}.", name.trim_end_matches('.'));
    let found: Vec<T> = resolver
        .lookup(name, kind)
        .await?
        .answers()
        .iter()
        .filter_map(|record| pick(&record.data))
        .collect();
    if found.is_empty() {
        return Err(LookupError::NoRecord);
    }
    Ok(found)
}

/// A name without the dot that ends it in DNS.
fn plain(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real lookups, such as Gmail's servers and this connection's own
    /// name. Run it by hand: `cargo test lookups -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "asks real DNS servers"]
    async fn asks_real_servers() {
        let lookups = Lookups::default();
        let servers = lookups.mail_servers("gmail.com").await.unwrap();
        println!("{servers:?}");
        assert!(
            servers
                .iter()
                .any(|(_, host)| host.ends_with(".google.com"))
        );
        let addresses = lookups.addresses(&servers[0].1).await.unwrap();
        println!("{addresses:?}");
        println!("{:?}", lookups.names(addresses[0]).await);
        let texts = lookups.texts_now("gmail.com").await.unwrap();
        println!("{texts:?}");
        assert!(texts.iter().any(|text| text.starts_with("v=spf1 ")));
        let now = lookups.mail_servers_now("gmail.com").await.unwrap();
        assert_eq!(now.len(), servers.len());
        assert_eq!(
            lookups.mail_servers("nothing-here.google.com").await,
            Err(LookupError::NoName)
        );
        println!("{:?}", lookups.mail_servers("example.com").await);
    }
}
