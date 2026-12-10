use std::{
    collections::HashSet,
    hash::{Hash, Hasher},
    net::IpAddr,
    str::FromStr,
};

use crate::dropship::DROPSHIP_API_URL;

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct Notice {
    pub title: String,
    pub date: String,
    pub paragraph: String,
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct ApiServers {
    pub overwatch: Vec<KnownServer>,
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct DropshipApiData {
    pub notices: Vec<Notice>,
    pub servers: ApiServers,
    // test: String,
}

#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct KnownServer {
    pub title: String,
    pub token: String,
    pub block: String,
    pub bit: u8,
    pub ping: String,
}

impl KnownServer {
    #[allow(dead_code)]
    pub fn bit(&self) -> u8 {
        self.bit
    }
}

impl PartialEq for KnownServer {
    fn eq(&self, other: &Self) -> bool {
        self.bit == other.bit
    }
}

impl Eq for KnownServer {}

impl Hash for KnownServer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bit.hash(state);
    }
}

pub async fn fetch_dropship_api_data() -> Result<DropshipApiData, String> {
    let client = reqwest::Client::builder()
        .user_agent("dropship")
        .build()
        .unwrap();

    #[cfg(debug_assertions)]
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let data = client
        .get(DROPSHIP_API_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<DropshipApiData>()
        .await
        .map_err(|e| {
            // dbg!(&e);
            e.to_string()
        })?;

    Ok(sanitize(data))
}

// NOTE (security hardening) everything below treats the remote server list as
// untrusted input. it is written into this pc's firewall configuration by a
// process with administrator rights, so entries are checked before they are used.

/// a server list this long is not a real one
const MAX_SERVERS: usize = 64;
const MAX_NOTICES: usize = 16;
/// networks in one server's block
const MAX_NETWORKS_PER_SERVER: usize = 1024;
const MAX_LABEL_LENGTH: usize = 64;
const MAX_NOTICE_LENGTH: usize = 8192;

/// the widest network that may be blocked. real entries are /16 (ipv4) and /44 (ipv6)
/// or narrower. anything wider would cut a game off from large parts of the internet
const MIN_PREFIX_LENGTH_V4: u8 = 12;
const MIN_PREFIX_LENGTH_V6: u8 = 32;

/// checks one server entry
pub fn validate_server(server: &KnownServer) -> Result<(), String> {
    // these are bitflags in a u64
    if server.bit >= 64 {
        return Err(format!("bit {} is out of range", server.bit));
    }

    if server.title.is_empty() || server.title.chars().count() > MAX_LABEL_LENGTH {
        return Err("title is empty or too long".to_string());
    }

    if server.token.is_empty() || server.token.chars().count() > MAX_LABEL_LENGTH {
        return Err("token is empty or too long".to_string());
    }

    IpAddr::from_str(&server.ping).map_err(|e| format!("ping address: {}", e))?;

    let mut n_networks = 0;

    for network in server.block.split(',') {
        n_networks += 1;

        if n_networks > MAX_NETWORKS_PER_SERVER {
            return Err("too many networks".to_string());
        }

        let network = ipnet::IpNet::from_str(network)
            .map_err(|e| format!("network \"{}\": {}", network.escape_debug(), e))?;

        let min_prefix_length = match network {
            ipnet::IpNet::V4(_) => MIN_PREFIX_LENGTH_V4,
            ipnet::IpNet::V6(_) => MIN_PREFIX_LENGTH_V6,
        };

        if network.prefix_len() < min_prefix_length {
            return Err(format!("network {} is too wide", network));
        }
    }

    Ok(())
}

/// drops anything from remote data that should not reach the firewall or the ui
pub fn sanitize(mut data: DropshipApiData) -> DropshipApiData {
    let mut seen_bits = HashSet::new();

    data.servers.overwatch.retain(|server| {
        if let Err(e) = validate_server(server) {
            log::warn!(
                "ignoring server \"{}\" from the server list. ({})",
                server.token.escape_debug().take(MAX_LABEL_LENGTH).collect::<String>(),
                e
            );
            return false;
        }

        if !seen_bits.insert(server.bit) {
            log::warn!(
                "ignoring server \"{}\" from the server list. (duplicate bit {})",
                server.token.escape_debug(),
                server.bit
            );
            return false;
        }

        true
    });

    if data.servers.overwatch.len() > MAX_SERVERS {
        log::warn!("server list is too long. ignoring the extra entries");
        data.servers.overwatch.truncate(MAX_SERVERS);
    }

    data.notices.truncate(MAX_NOTICES);
    data.notices.retain(|notice| {
        notice.title.chars().count() <= MAX_LABEL_LENGTH
            && notice.date.chars().count() <= MAX_LABEL_LENGTH
            && notice.paragraph.chars().count() <= MAX_NOTICE_LENGTH
    });

    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(bit: u8, block: &str) -> KnownServer {
        KnownServer {
            title: "netherlands".to_string(),
            token: "ams1".to_string(),
            block: block.to_string(),
            bit,
            ping: "137.221.78.60".to_string(),
        }
    }

    fn data(servers: Vec<KnownServer>) -> DropshipApiData {
        DropshipApiData {
            notices: vec![],
            servers: ApiServers { overwatch: servers },
        }
    }

    #[test]
    fn accepts_real_entries() {
        assert!(validate_server(&server(1, "64.224.26.0/23")).is_ok());
        assert!(validate_server(&server(10, "64.224.0.0/21,24.105.40.0/21")).is_ok());
        assert!(validate_server(&server(3, "34.88.0.0/16,2600:1900:4150::/44")).is_ok());
        assert!(validate_server(&server(63, "34.88.0.0/16")).is_ok());
    }

    #[test]
    fn rejects_bit_out_of_range() {
        assert!(validate_server(&server(64, "64.224.26.0/23")).is_err());
        assert!(validate_server(&server(255, "64.224.26.0/23")).is_err());
    }

    #[test]
    fn rejects_networks_that_are_too_wide() {
        assert!(validate_server(&server(1, "0.0.0.0/0")).is_err());
        assert!(validate_server(&server(1, "0.0.0.0/1")).is_err());
        assert!(validate_server(&server(1, "10.0.0.0/8")).is_err());
        assert!(validate_server(&server(1, "::/0")).is_err());
        assert!(validate_server(&server(1, "2600::/16")).is_err());
        // one bad network rejects the whole entry
        assert!(validate_server(&server(1, "64.224.26.0/23,0.0.0.0/0")).is_err());
    }

    #[test]
    fn rejects_malformed_networks() {
        assert!(validate_server(&server(1, "")).is_err());
        assert!(validate_server(&server(1, "*")).is_err());
        assert!(validate_server(&server(1, "64.224.26.0")).is_err());
        assert!(validate_server(&server(1, "64.224.26.0/23,")).is_err());
        assert!(validate_server(&server(1, "64.224.26.0/23, 24.105.40.0/21")).is_err());
        assert!(validate_server(&server(1, "example.com/24")).is_err());
    }

    #[test]
    fn rejects_bad_ping_address_and_labels() {
        let mut s = server(1, "64.224.26.0/23");
        s.ping = "example.com".to_string();
        assert!(validate_server(&s).is_err());

        let mut s = server(1, "64.224.26.0/23");
        s.title = "x".repeat(MAX_LABEL_LENGTH + 1);
        assert!(validate_server(&s).is_err());

        let mut s = server(1, "64.224.26.0/23");
        s.token = String::new();
        assert!(validate_server(&s).is_err());
    }

    #[test]
    fn sanitize_keeps_good_entries_and_drops_bad_ones() {
        let cleaned = sanitize(data(vec![
            server(1, "64.224.26.0/23"),
            server(2, "0.0.0.0/0"),
            server(1, "64.224.24.0/23"), // duplicate bit
            server(3, "158.115.196.0/23"),
            server(70, "5.42.160.0/22"),
        ]));

        let bits = cleaned
            .servers
            .overwatch
            .iter()
            .map(|s| s.bit)
            .collect::<Vec<_>>();

        assert_eq!(bits, vec![1, 3]);
        assert_eq!(cleaned.servers.overwatch[0].block, "64.224.26.0/23");
    }

    #[test]
    fn sanitize_limits_notices() {
        let mut d = data(vec![]);
        d.notices = (0..MAX_NOTICES + 5)
            .map(|_| Notice {
                title: "t".to_string(),
                date: "08/02/2026".to_string(),
                paragraph: "p".to_string(),
            })
            .collect();
        d.notices[0].paragraph = "x".repeat(MAX_NOTICE_LENGTH + 1);

        let cleaned = sanitize(d);
        assert_eq!(cleaned.notices.len(), MAX_NOTICES - 1);
    }
}
