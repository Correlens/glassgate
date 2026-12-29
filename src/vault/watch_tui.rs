//! Headless interactive terminal approval TUI (`ggate vault watch`).
//!
//! Works over SSH, bare Linux/macOS servers, Windows PowerShell, and headless containers
//! with ZERO browser or desktop environment required. Connects over the privileged admin
//! channel (`admin.sock` `uid == 0` or Windows `\\.\pipe\glassgate-vault-admin`).

use crate::vault::VaultPaths;
use crate::vault::auth::{AdminRequest, AdminResponse, send_admin_request};
use crate::vault::store::{DecisionKind, PendingVaultRequest, now_unix_secs};
use anyhow::Result;
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::time::Duration;

pub async fn run_vault_watch(paths: &VaultPaths) -> Result<()> {
    println!("Glassgate File Vault — Headless Approval Watch (Ctrl+C or 'q' to exit)");
    println!("Keys per prompt: [a] Allow once | [l] Allow 5m lease | [d] Deny | [r] Always allow (SHA-256) | [b] Always deny | [s] Skip | [q] Quit");
    println!("Waiting for pending file access requests...\n");

    let mut skipped: HashSet<String> = HashSet::new();
    let stdin = io::stdin();

    loop {
        let resp = send_admin_request(&paths.admin_sock(), &AdminRequest::ListPending).await;
        let pending: Vec<PendingVaultRequest> = match resp {
            Ok(AdminResponse::Ok { data }) => serde_json::from_value(data).unwrap_or_default(),
            Ok(AdminResponse::Err { code, message }) => {
                anyhow::bail!("vault admin error ({code}): {message}");
            }
            Err(e) => {
                eprintln!("[watch] waiting for _vault-daemon ({e})...");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        // Prune skipped IDs that are no longer pending.
        let active_ids: HashSet<&str> = pending.iter().map(|p| p.id.as_str()).collect();
        skipped.retain(|id| active_ids.contains(id.as_str()));

        let next_req = pending.into_iter().find(|r| !skipped.contains(&r.id));
        let Some(req) = next_req else {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        };

        let now = now_unix_secs();
        let rem = req.expires_at_epoch.saturating_sub(now);
        let dlp = if req.dlp_tags.is_empty() {
            "none".to_string()
        } else {
            req.dlp_tags.join(", ")
        };
        let sha_short = req
            .caller
            .exe_sha256
            .as_deref()
            .map(|s| &s[..s.len().min(12)])
            .unwrap_or("unverified");

        println!("────────────────────────────────────────────────────────────────");
        println!(
            "  REQUEST {}  [{}]  expires in {}s",
            req.id, req.op, rem
        );
        println!("  Vault   : {} ({})", req.vault_name, req.vault_id);
        println!("  Target  : {}", req.rel_path);
        println!(
            "  Caller  : {} (pid={}, uid={}, sha256={})",
            req.caller_chain, req.caller.pid, req.caller.uid, sha_short
        );
        if let Some(ref exe) = req.caller.exe_path {
            println!("  Binary  : {exe}");
        }
        println!("  DLP     : {dlp}");
        if req.is_interpreter {
            println!("  WARNING : general-purpose interpreter — persistent allow is guarded");
        }
        print!("  Decision [a/l/d/r/b/s/q]: ");
        let _ = io::stdout().flush();

        let mut line = String::new();
        let n = stdin.lock().read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let cmd = line.trim().to_ascii_lowercase();
        let (decision, lease_secs, force_interp) = match cmd.as_str() {
            "a" | "allow" => (DecisionKind::AllowOnce, None, false),
            "l" | "lease" => (DecisionKind::AllowLease, Some(300), false),
            "d" | "deny" => (DecisionKind::DenyOnce, None, false),
            "r" | "always" | "always-allow" => (DecisionKind::AllowAlways, None, false),
            "r!" | "force-allow" => (DecisionKind::AllowAlways, None, true),
            "b" | "block" | "always-deny" => (DecisionKind::DenyAlways, None, false),
            "s" | "skip" | "" => {
                skipped.insert(req.id);
                continue;
            }
            "q" | "quit" => break,
            other => {
                println!("  Unknown key '{other}' — use a/l/d/r/b/s/q (use 'r!' to force interpreter rule).");
                continue;
            }
        };

        let dec_resp = send_admin_request(
            &paths.admin_sock(),
            &AdminRequest::Decide {
                request_id: req.id.clone(),
                decision,
                lease_secs,
                force_interpreter: force_interp,
            },
        )
        .await?;
        match dec_resp {
            AdminResponse::Ok { data } => {
                println!("  -> Recorded: {data}\n");
            }
            AdminResponse::Err { code, message } => {
                println!("  -> Rejected ({code}): {message}");
                if code == "interpreter_guard" {
                    println!("     Tip: enter 'r!' only if you intentionally want a persistent allow rule for this interpreter.\n");
                }
            }
        }
    }
    Ok(())
}
