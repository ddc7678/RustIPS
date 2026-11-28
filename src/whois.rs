//! WHOIS registration enrichment for strike sources.
//!
//! Any source IP that earns a strike gets a registration lookup: a background
//! worker queries the regional internet registry over TCP port 43, starting at
//! the IANA referral service, and caches the answer in SQLite. The result is
//! shown in the IP history dialog next to the strike record.
//!
//! Like webhook alerting, this is best-effort and never blocks detection, the
//! Rules Engine or enforcement: lookups run in their own thread with hard
//! timeouts, failures are stored and retried later, and cached records are
//! refreshed on a configurable interval.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::Whois as WhoisCfg;
use crate::db::Db;
use crate::error::{Error, Result};

/// Raw WHOIS answers are capped so a hostile or broken registry cannot fill
/// the database.
const MAX_RAW_BYTES: usize = 64 * 1024;

/// Parsed registration summary, stored as JSON next to the raw answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Network name (`netname:` / `NetName:`).
    pub netname: Option<String>,
    /// Owning organisation (`org:`, `OrgName:`, `owner:` …).
    pub org: Option<String>,
    /// Registry country code.
    pub country: Option<String>,
    /// Address range (`inetnum:`, `NetRange:`, `CIDR:` …).
    pub range: Option<String>,
    /// Abuse contact mailbox, when the registry publishes one.
    pub abuse_email: Option<String>,
}

/// One completed WHOIS lookup.
#[derive(Debug, Clone)]
pub struct Answer {
    /// The registry that actually answered (after any referral).
    pub server: String,
    pub raw: String,
    pub summary: Summary,
}

/// Query the registry for `ip`, following the IANA referral to the
/// authoritative RIR when one is returned.
pub fn lookup(ip: IpAddr, cfg: &WhoisCfg) -> Result<Answer> {
    let timeout = Duration::from_secs(cfg.timeout_secs.clamp(1, 60));
    let first = query(&cfg.server, ip, timeout)?;
    if let Some(refer) = referral(&first)
        && !refer.eq_ignore_ascii_case(&cfg.server)
    {
        let second = query(&refer, ip, timeout)?;
        return Ok(answer(refer, second));
    }
    Ok(answer(cfg.server.clone(), first))
}

/// One port-43 query: send the address, read the answer to EOF.
fn query(server: &str, ip: IpAddr, timeout: Duration) -> Result<String> {
    let mut addrs = (server, 43u16)
        .to_socket_addrs()
        .map_err(|e| Error::Other(format!("cannot resolve whois server {server}: {e}")))?;
    let addr = addrs
        .next()
        .ok_or_else(|| Error::Other(format!("whois server {server} resolved to no address")))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| Error::Other(format!("cannot connect to {server}:43: {e}")))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(format!("{ip}\r\n").as_bytes())?;
    let mut raw = Vec::new();
    Read::by_ref(&mut stream)
        .take(MAX_RAW_BYTES as u64)
        .read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if text.trim().is_empty() {
        return Err(Error::Other(format!("empty whois answer from {server}")));
    }
    Ok(text)
}

/// Extract a referral host from an IANA (`whois:`) or ARIN
/// (`ReferralServer: whois://…`) answer.
fn referral(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        let value = if let Some(rest) = lower.strip_prefix("whois:") {
            rest.trim()
        } else if let Some(rest) = lower.strip_prefix("referralserver:") {
            rest.trim()
                .trim_start_matches("whois://")
                .trim_start_matches("rwhois://")
        } else {
            continue;
        };
        let host = value
            .split([':', '/'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !host.is_empty() && host.contains('.') {
            return Some(host);
        }
    }
    None
}

fn answer(server: String, raw: String) -> Answer {
    let summary = parse_summary(&raw);
    Answer {
        server,
        raw,
        summary,
    }
}

/// Pull the common registration fields out of a registry answer. Keys differ
/// between RIRs; the first value found for each field wins.
fn parse_summary(raw: &str) -> Summary {
    let mut summary = Summary::default();
    for line in raw.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        let key = key.trim().to_ascii_lowercase();
        let slot = match key.as_str() {
            "netname" => &mut summary.netname,
            "orgname" | "org" | "organisation" | "organization" | "owner" => &mut summary.org,
            "country" => &mut summary.country,
            "inetnum" | "netrange" | "cidr" | "inetrev" => &mut summary.range,
            "abuse-mailbox" | "orgabuseemail" => &mut summary.abuse_email,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value.chars().take(200).collect());
        }
    }
    summary
}

/// Background collector. Scans for strike sources without a fresh WHOIS
/// record, looks them up one at a time and stores the result.
pub fn spawn(db_path: PathBuf, cfg: WhoisCfg, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        if !cfg.enabled {
            return;
        }
        let db = match Db::open(&db_path) {
            Ok(db) => db,
            Err(e) => {
                tracing::error!("whois worker cannot open database: {e}");
                return;
            }
        };
        tracing::info!(server = %cfg.server, "whois collector started");
        let poll = Duration::from_secs(cfg.poll_secs.max(5));
        while !stop.load(Ordering::Relaxed) {
            // Sleep in small steps so shutdown stays responsive.
            let mut waited = Duration::ZERO;
            while waited < poll && !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(250));
                waited += Duration::from_millis(250);
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let now = Utc::now();
            let sources = match db.whois_pending(now, cfg.refresh_days, 5) {
                Ok(sources) => sources,
                Err(e) => {
                    tracing::warn!("whois pending query failed: {e}");
                    continue;
                }
            };
            for src in sources {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if crate::net::is_implicitly_allowed(src) {
                    let _ = db.store_whois_error(src, "implicit allowlist address; skipped", now);
                    continue;
                }
                match lookup(src, &cfg) {
                    Ok(answer) => {
                        if let Err(e) = db.store_whois(src, &answer, now) {
                            tracing::warn!(ip = %src, error = %e, "cannot store whois answer");
                        } else {
                            tracing::info!(ip = %src, server = %answer.server, "whois record collected");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(ip = %src, error = %e, "whois lookup failed; will retry");
                        let _ = db.store_whois_error(src, &e.to_string(), now);
                    }
                }
                // Be polite to the registry: one query per second at most.
                thread::sleep(Duration::from_secs(1));
            }
        }
        tracing::info!("whois collector stopped");
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iana_referral_is_followed() {
        let raw = "% IANA resource for 203.0.113.7\nwhois:        whois.arin.net\n";
        assert_eq!(referral(raw).as_deref(), Some("whois.arin.net"));
    }

    #[test]
    fn arin_referral_server_is_parsed() {
        let raw = "ReferralServer:  whois://whois.ripe.net:43\n";
        assert_eq!(referral(raw).as_deref(), Some("whois.ripe.net"));
    }

    #[test]
    fn no_referral_in_a_final_answer() {
        let raw = "netname: EXAMPLE-NET\ncountry: US\n";
        assert_eq!(referral(raw), None);
    }

    #[test]
    fn summary_fields_are_parsed_across_rirs() {
        let ripe = "inetnum:        203.0.113.0 - 203.0.113.255\nnetname:        EXAMPLE-NET\norg:            ORG-EX1-RIPE\ncountry:        US\nabuse-mailbox:  abuse@example.net\n";
        let summary = parse_summary(ripe);
        assert_eq!(summary.netname.as_deref(), Some("EXAMPLE-NET"));
        assert_eq!(summary.org.as_deref(), Some("ORG-EX1-RIPE"));
        assert_eq!(summary.country.as_deref(), Some("US"));
        assert_eq!(
            summary.range.as_deref(),
            Some("203.0.113.0 - 203.0.113.255")
        );
        assert_eq!(summary.abuse_email.as_deref(), Some("abuse@example.net"));

        let arin = "NetRange:       203.0.113.0 - 203.0.113.255\nNetName:        EXAMPLE\nOrgName:        Example Inc\nOrgAbuseEmail:  abuse@example.com\nCountry:        US\n";
        let summary = parse_summary(arin);
        assert_eq!(summary.netname.as_deref(), Some("EXAMPLE"));
        assert_eq!(summary.org.as_deref(), Some("Example Inc"));
        assert_eq!(summary.abuse_email.as_deref(), Some("abuse@example.com"));
    }

    /// Live registry query; run manually with `cargo test --lib live_lookup -- --ignored`.
    #[test]
    #[ignore = "requires outbound TCP port 43"]
    fn live_lookup_follows_the_iana_referral() {
        let cfg = WhoisCfg::default();
        let answer = lookup("8.8.8.8".parse().unwrap(), &cfg).expect("live lookup");
        assert!(!answer.raw.is_empty());
        assert!(answer.summary.netname.is_some() || answer.summary.org.is_some());
        println!("server: {}", answer.server);
        println!("summary: {:?}", answer.summary);
    }
}
