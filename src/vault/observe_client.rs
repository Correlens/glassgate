use crate::collector::{FlowCollector, VaultFlowTaint};
#[cfg(unix)]
use crate::vault::auth::AdminResponse;
use crate::vault::auth::{
    ObserveRequest, ObserveRulesPayload, ObserveStreamEvent, VaultStatusPayload,
};
use crate::vault::store::{VaultAuditEntry, VaultTaintEvent};
#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

pub async fn query_observe(sock_path: &Path, req: &ObserveRequest) -> Result<serde_json::Value> {
    #[cfg(unix)]
    {
        let mut stream = tokio::time::timeout(Duration::from_secs(2), UnixStream::connect(sock_path))
            .await
            .context("timeout connecting to observe.sock")?
            .with_context(|| format!("connect to observe socket {}", sock_path.display()))?;
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        stream.write_all(line.as_bytes()).await?;
        stream.shutdown().await?;
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut resp_line))
            .await
            .context("timeout reading observe.sock response")??;
        let parsed: AdminResponse = serde_json::from_str(resp_line.trim())?;
        match parsed {
            AdminResponse::Ok { data } => Ok(data),
            AdminResponse::Err { code, message } => {
                anyhow::bail!("observe.sock error ({code}): {message}")
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = sock_path;
        crate::vault::win_ipc::send_observe_pipe_request(req).await
    }
}

pub async fn fetch_observe_status(sock_path: &Path) -> Result<VaultStatusPayload> {
    let val = query_observe(sock_path, &ObserveRequest::Status).await?;
    Ok(serde_json::from_value(val)?)
}

pub async fn fetch_observe_audit(sock_path: &Path, limit: usize) -> Result<Vec<VaultAuditEntry>> {
    let val = query_observe(sock_path, &ObserveRequest::Audit { limit }).await?;
    Ok(serde_json::from_value(val)?)
}

pub async fn fetch_observe_rules(sock_path: &Path) -> Result<ObserveRulesPayload> {
    let val = query_observe(sock_path, &ObserveRequest::Rules).await?;
    Ok(serde_json::from_value(val)?)
}

pub async fn fetch_observe_taints(sock_path: &Path, limit: usize) -> Result<Vec<VaultTaintEvent>> {
    let val = query_observe(sock_path, &ObserveRequest::Taints { limit }).await?;
    Ok(serde_json::from_value(val)?)
}

/// Spawns a resilient background subscriber on Plane 1 (`:8090`) that connects to
/// `_vault-daemon`'s read-only `observe.sock` and feeds `VaultTaintEvent` records into
/// `FlowCollector` so subsequent outbound flows from vaulted readers are tagged `vault-tainted`.
pub fn spawn_taint_subscriber(
    observe_sock: PathBuf,
    collector: Arc<FlowCollector>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let can_connect = {
                #[cfg(unix)]
                {
                    observe_sock.exists()
                }
                #[cfg(windows)]
                {
                    true
                }
            };
            if can_connect {
                if let Ok(recent) = fetch_observe_taints(&observe_sock, 100).await {
                    for taint in recent {
                        register_taint(&collector, taint);
                    }
                }
                if let Err(e) = stream_observe_events(&observe_sock, &collector).await {
                    tracing::debug!("observe event stream disconnected: {e}");
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    })
}

#[cfg(unix)]
async fn stream_observe_events(sock_path: &Path, collector: &Arc<FlowCollector>) -> Result<()> {
    let mut stream = UnixStream::connect(sock_path).await?;
    let mut line = serde_json::to_string(&ObserveRequest::SubscribeEvents)?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    let mut lines = BufReader::new(stream).lines();
    while let Some(raw) = lines.next_line().await? {
        if let Ok(ObserveStreamEvent::Taint { taint }) =
            serde_json::from_str::<ObserveStreamEvent>(raw.trim())
        {
            register_taint(collector, taint);
        }
    }
    Ok(())
}

#[cfg(windows)]
async fn stream_observe_events(_sock_path: &Path, collector: &Arc<FlowCollector>) -> Result<()> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let client = ClientOptions::new().open(crate::vault::win_ipc::OBSERVE_PIPE_NAME)?;
    let (reader, mut writer) = tokio::io::split(client);
    let mut line = serde_json::to_string(&ObserveRequest::SubscribeEvents)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    let mut lines = BufReader::new(reader).lines();
    while let Some(raw) = lines.next_line().await? {
        if let Ok(ObserveStreamEvent::Taint { taint }) =
            serde_json::from_str::<ObserveStreamEvent>(raw.trim())
        {
            register_taint(collector, taint);
        }
    }
    Ok(())
}

fn register_taint(collector: &FlowCollector, taint: VaultTaintEvent) {
    let mut pids = Vec::with_capacity(taint.ancestor_pids.len() + 1);
    if taint.pid > 0 {
        pids.push(taint.pid);
    }
    for p in taint.ancestor_pids {
        if p > 1 && !pids.contains(&p) {
            pids.push(p);
        }
    }
    if pids.is_empty() {
        return;
    }
    let flow_taint = VaultFlowTaint {
        audit_id: taint.audit_id,
        vault_id: taint.vault_id,
        vault_name: taint.vault_name,
        path_hint: taint.path_hint,
        process_chain: taint.process_chain,
        dlp_tags: taint.dlp_tags,
        granted_at_epoch: taint.granted_at_epoch,
    };
    collector.record_vault_taint(&pids, flow_taint);
}
