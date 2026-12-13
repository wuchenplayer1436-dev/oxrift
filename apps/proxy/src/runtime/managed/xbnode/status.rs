use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use panel_adapters::{Xboard, XboardWsOutgoing};
use tokio::{
    sync::{mpsc, watch},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use super::super::system_status::Sampler;

pub(super) async fn report_machine(
    panel: Arc<Xboard>,
    config: PathBuf,
    name: String,
    mut schedule: watch::Receiver<Option<Duration>>,
    ws_out: Arc<Mutex<Option<mpsc::Sender<XboardWsOutgoing>>>>,
    stop: CancellationToken,
) {
    let mut sampler = Sampler::new(&config);
    let mut delay = Duration::ZERO;
    loop {
        let interval = *schedule.borrow_and_update();
        tokio::select! {
            _ = stop.cancelled() => break,
            changed = schedule.changed() => {
                if changed.is_err() { break; }
                delay = Duration::ZERO;
                continue;
            },
            _ = sleep(delay), if interval.is_some() => {}
        }
        delay = interval.expect("machine has an active report schedule");
        let sampled = tokio::select! {
            _ = stop.cancelled() => break,
            result = sampler.sample() => result,
        };
        let status = match sampled {
            Ok(status) => status,
            Err(error) => {
                log::warn!("{name}: Xboard machine status sample: {error:#}");
                continue;
            }
        };
        if let Some(tx) = ws_out.lock().expect("ws sender lock poisoned").clone() {
            let _ = tx.try_send(XboardWsOutgoing::NodeStatus {
                node_id: None,
                status,
            });
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            result = panel.machine_status(status) => {
                if let Err(error) = result { log::warn!("{name}: Xboard machine status: {error:#}"); }
            }
        }
    }
}

pub(super) async fn report_node(
    panel: Arc<Xboard>,
    node_id: u64,
    config: PathBuf,
    name: String,
    ws_out: Arc<Mutex<Option<mpsc::Sender<XboardWsOutgoing>>>>,
    stop: CancellationToken,
) {
    let mut sampler = Sampler::new(&config);
    let interval = Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = sleep(interval) => {}
        }
        let sampled = tokio::select! {
            _ = stop.cancelled() => break,
            result = sampler.sample() => result,
        };
        let status = match sampled {
            Ok(status) => status,
            Err(error) => {
                log::warn!("{name}: Xboard node status sample: {error:#}");
                continue;
            }
        };
        if let Some(tx) = ws_out.lock().expect("ws sender lock poisoned").clone() {
            let _ = tx.try_send(XboardWsOutgoing::NodeStatus {
                node_id: Some(node_id),
                status,
            });
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            result = panel.node_status(node_id, status) => {
                if let Err(error) = result { log::warn!("{name}: Xboard node status: {error:#}"); }
            }
        }
    }
}
