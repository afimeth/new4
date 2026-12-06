//! Nodes file: which gateways to talk to and how. TOML (default) or JSON (by .json extension).
//! The same file configures the fabric router (fabric/src/fabric-router.mjs).
//!
//! ```toml
//! realm = "home"                              # optional here, required by the fabric router:
//!                                             # every gateway must report this realm
//! default_node = "room1"                      # optional; the router's target for calls that
//!                                             # name no node (default: the first node)
//! known_hosts = "/etc/new4/ssh/known_hosts"   # default for every ssh node
//!
//! [[node]]
//! name = "room1"
//! transport = "ssh"
//! host = "room1"
//! user = "new4"
//! port = 22                                  # optional, default 22
//! identity_file = "/etc/new4/ssh/id_ed25519"
//! prefix = "/home/new4/.local/share/new4-environment"
//! # known_hosts = "..."                      # optional per-node override
//!
//! [[node]]
//! name = "here"
//! transport = "local"
//! prefix = "/home/me/.local/share/new4-environment"
//! ```

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSpec {
    realm: Option<String>,
    default_node: Option<String>,
    known_hosts: Option<PathBuf>,
    #[serde(default)]
    node: Vec<NodeSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeSpec {
    name: String,
    transport: String,
    prefix: PathBuf,
    host: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<PathBuf>,
    known_hosts: Option<PathBuf>,
}

/// A loaded nodes file.
#[derive(Debug, Clone)]
pub struct Nodes {
    /// When set, every gateway must report exactly this realm.
    pub realm: Option<String>,
    pub list: Vec<Node>,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub name: String,
    pub prefix: PathBuf,
    pub transport: Transport,
}

#[derive(Debug, Clone)]
pub enum Transport {
    Local,
    Ssh(Ssh),
}

#[derive(Debug, Clone)]
pub struct Ssh {
    pub host: String,
    pub user: String,
    pub port: u16,
    pub identity_file: PathBuf,
    pub known_hosts: PathBuf,
}

fn plain(field: &str, v: &str) -> Result<(), String> {
    let ok = !v.is_empty()
        && !v.starts_with('-')
        && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'));
    if ok {
        Ok(())
    } else {
        Err(format!("{field} '{v}' must be letters, digits, '.', '_', '-' or ':' and not start with '-'"))
    }
}

/// Realm and router-facing node names are one URI segment: lowercase letters, digits and '-'.
fn segment(field: &str, v: &str) -> Result<(), String> {
    let ok = !v.is_empty()
        && v.len() <= 63
        && !v.starts_with('-')
        && v.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(())
    } else {
        Err(format!("{field} '{v}' must be lowercase letters, digits or '-' (one new4:// URI segment)"))
    }
}

fn path_ok(field: &str, p: &Path) -> Result<(), String> {
    let s = p.to_string_lossy();
    if !p.is_absolute() {
        return Err(format!("{field} must be an absolute path"));
    }
    // ssh splits some option values on whitespace, so refuse it outright.
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{field} must not contain whitespace"));
    }
    Ok(())
}

pub fn load(path: &Path) -> Result<Nodes, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let spec: FileSpec = if path.extension().is_some_and(|e| e == "json") {
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?
    } else {
        toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?
    };
    if spec.node.is_empty() {
        return Err(format!("{}: no [[node]] entries", path.display()));
    }
    let mut nodes: Vec<Node> = Vec::new();
    for n in spec.node {
        let ctx = |e: String| format!("node '{}': {e}", n.name);
        plain("name", &n.name).map_err(ctx)?;
        if nodes.iter().any(|m| m.name == n.name) {
            return Err(ctx("duplicate name".into()));
        }
        path_ok("prefix", &n.prefix).map_err(ctx)?;
        let transport = match n.transport.as_str() {
            "local" => {
                if n.host.is_some() || n.user.is_some() || n.port.is_some() || n.identity_file.is_some() {
                    return Err(ctx("local transport takes only name and prefix".into()));
                }
                Transport::Local
            }
            "ssh" => {
                let need = |f: &str| ctx(format!("ssh transport needs '{f}'"));
                let host = n.host.clone().ok_or_else(|| need("host"))?;
                let user = n.user.clone().ok_or_else(|| need("user"))?;
                let identity_file = n.identity_file.clone().ok_or_else(|| need("identity_file"))?;
                let known_hosts = n
                    .known_hosts
                    .clone()
                    .or_else(|| spec.known_hosts.clone())
                    .ok_or_else(|| need("known_hosts (per node or top level)"))?;
                plain("host", &host).map_err(ctx)?;
                plain("user", &user).map_err(ctx)?;
                path_ok("identity_file", &identity_file).map_err(ctx)?;
                path_ok("known_hosts", &known_hosts).map_err(ctx)?;
                Transport::Ssh(Ssh { host, user, port: n.port.unwrap_or(22), identity_file, known_hosts })
            }
            other => return Err(ctx(format!("unknown transport '{other}' (use local or ssh)"))),
        };
        nodes.push(Node { name: n.name, prefix: n.prefix, transport });
    }
    if let Some(r) = &spec.realm {
        segment("realm", r).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if let Some(d) = &spec.default_node {
        if !nodes.iter().any(|n| &n.name == d) {
            return Err(format!("{}: default_node '{d}' is not a node in this file", path.display()));
        }
    }
    Ok(Nodes { realm: spec.realm, list: nodes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_str(name: &str, text: &str) -> Result<Nodes, String> {
        let dir = std::env::temp_dir().join(format!("new4ctl-nodes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        load(&p)
    }

    #[test]
    fn parses_toml_and_json() {
        let t = r#"
known_hosts = "/k"
[[node]]
name = "a"
transport = "ssh"
host = "room1"
user = "new4"
identity_file = "/id"
prefix = "/p"
[[node]]
name = "b"
transport = "local"
prefix = "/q"
"#;
        let n = load_str("n.toml", t).unwrap().list;
        assert_eq!(n.len(), 2);
        match &n[0].transport {
            Transport::Ssh(s) => assert_eq!((s.port, s.known_hosts.to_str()), (22, Some("/k"))),
            _ => panic!(),
        }
        let j = r#"{"node":[{"name":"b","transport":"local","prefix":"/q"}]}"#;
        assert_eq!(load_str("n.json", j).unwrap().list.len(), 1);
    }

    #[test]
    fn realm_and_default_node() {
        let t = "realm = \"alpha\"\ndefault_node = \"b\"\n[[node]]\nname = \"a\"\ntransport = \"local\"\nprefix = \"/p\"\n[[node]]\nname = \"b\"\ntransport = \"local\"\nprefix = \"/q\"\n";
        let n = load_str("r.toml", t).unwrap();
        assert_eq!(n.realm.as_deref(), Some("alpha"));
        assert_eq!(n.list.len(), 2);
        assert!(load_str("r0.toml", "[[node]]\nname = \"a\"\ntransport = \"local\"\nprefix = \"/p\"\n").unwrap().realm.is_none());
        assert!(load_str("r1.toml", &t.replace("alpha", "Alpha")).is_err());
        assert!(load_str("r2.toml", &t.replace("alpha", "al/pha")).is_err());
        assert!(load_str("r3.toml", &t.replace("default_node = \"b\"", "default_node = \"zz\"")).is_err());
    }

    #[test]
    fn rejects_unsafe_values() {
        let base = |host: &str| {
            format!("[[node]]\nname=\"a\"\ntransport=\"ssh\"\nhost=\"{host}\"\nuser=\"u\"\nidentity_file=\"/id\"\nknown_hosts=\"/k\"\nprefix=\"/p\"\n")
        };
        assert!(load_str("x.toml", &base("-oProxyCommand=x")).is_err());
        assert!(load_str("y.toml", &base("a b")).is_err());
        assert!(load_str("z.toml", "[[node]]\nname=\"a\"\ntransport=\"ssh\"\nhost=\"h\"\nuser=\"u\"\nidentity_file=\"/id\"\nprefix=\"/p\"\n").is_err());
        assert!(load_str("w.toml", "[[node]]\nname=\"a\"\ntransport=\"local\"\nprefix=\"rel\"\n").is_err());
    }
}
