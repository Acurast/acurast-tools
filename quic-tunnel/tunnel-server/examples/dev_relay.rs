//! A relay for local testing only: its auth handler admits every agent,
//! named domains included, and each line read on stdin terminates the agents
//! announcing that domain (`*` terminates all of them).
//!
//! Never expose it: anyone could take any name.
//!
//! Usage: `cargo run -p tunnel-server --example dev_relay -- [api_port] [pub_port]`
//! (defaults 4433 and 8443, bound to 127.0.0.1, with a self-signed cert).

use std::{io::BufRead, sync::Arc};

use tunnel_server::{AgentControl, AuthRequest, ServerConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let mut args = std::env::args().skip(1);
    let api_port = args.next().map_or(Ok(4433), |p| p.parse())?;
    let pub_port = args.next().map_or(Ok(8443), |p| p.parse())?;

    let control = AgentControl::new();
    let stdin_control = control.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            let domain = line.trim().to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            let n = stdin_control.terminate(|req| domain == "*" || req.domain == domain);
            log::info!("DEV: terminated {n} agent(s) for {domain}");
        }
    });

    let config = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        api_port,
        pub_port,
        domain_suffixes: Vec::new(),
        cert_path: None,
        key_path: None,
        acme_domain: None,
        acme_email: None,
        acme_creds_path: "dev_relay_unused_creds.json".into(),
        acme_staging: true,
        acme_directory_url: None,
        acme_root_ca_path: None,
        acme_renew_days_before_expiry: 30,
        auth_handler: Some(Arc::new(|req: Arc<AuthRequest>| {
            log::info!("DEV: admitting {} (named: {})", req.domain, req.named);
            Box::pin(async { Ok(None) })
        })),
        agent_control: Some(control),
        h2_keepalive: Default::default(),
        sni_passthrough: Vec::new(),
    };
    tunnel_server::run(config).await
}
