//! Unix-socket transport for the management protocol in `edr_core::control`.

use anyhow::Context as _;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use edr_core::control::{Request, Response};

pub type ControlMsg = (Request, Sender<Response>);

/// Listen on `path` (mode 0600, root only) and forward each request to the
/// engine thread, which replies on the provided channel.
pub fn serve(path: &Path, tx: Sender<ControlMsg>) -> anyhow::Result<()> {
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            anyhow::bail!("another agent is already listening on {}", path.display());
        }
        std::fs::remove_file(path).ok();
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).ok();
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

    std::thread::Builder::new()
        .name("edr-control".into())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                if let Err(e) = handle(stream, &tx) {
                    log::debug!("control connection: {e:#}");
                }
            }
        })?;
    Ok(())
}

fn handle(stream: UnixStream, tx: &Sender<ControlMsg>) -> anyhow::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let resp = match serde_json::from_str::<Request>(line.trim()) {
        Ok(req) => {
            let (rtx, rrx) = mpsc::channel();
            tx.send((req, rtx)).context("engine stopped")?;
            rrx.recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| Response::err("engine did not answer in time"))
        }
        Err(e) => Response::err(format!("bad request: {e}")),
    };
    let mut w = stream;
    serde_json::to_writer(&mut w, &resp)?;
    w.write_all(b"\n")?;
    Ok(())
}

pub fn call(socket: &Path, req: &Request) -> anyhow::Result<Response> {
    let mut stream = UnixStream::connect(socket).with_context(|| {
        format!(
            "cannot reach the agent at {} — is `edr run` active, and are you root?",
            socket.display()
        )
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    serde_json::to_writer(&mut stream, req)?;
    stream.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    serde_json::from_str(line.trim()).context("parsing agent response")
}
