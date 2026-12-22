pub mod access;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod config;
pub mod error;
pub mod events;
pub mod fetch;
pub mod gateway;
pub mod identity;
pub mod publish;
pub mod pull;
pub mod push;
pub mod ratelimit;
pub mod refs;
pub mod repo;
pub mod schedule;
pub mod service;
pub mod session;
pub mod token;
pub mod webhook;

use std::sync::Arc;

use atlas_api::atlas_server::AtlasServer;
use tokio::net::TcpListener;

use crate::config::ServerConfig;
use crate::error::Error;
use crate::identity::ServerIdentity;
use crate::schedule::spawn;
use crate::service::AtlasService;

pub async fn serve(config: ServerConfig) -> Result<(), Error> {
    let identity = ServerIdentity::load_or_create(&config.data_dir.join("server.key"))?;
    let service = Arc::new(AtlasService::new(config.clone(), identity)?);
    spawn(
        config.data_dir.clone(),
        service.identity.clone(),
        service.events.clone(),
    );

    let grpc = {
        let service = service.clone();
        let addr = config.listen_addr()?;
        let tls_cert = config.tls_cert.clone();
        let tls_key = config.tls_key.clone();
        async move {
            let mut builder = tonic::transport::Server::builder();
            if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
                let identity =
                    tonic::transport::Identity::from_pem(std::fs::read(cert)?, std::fs::read(key)?);
                builder = builder
                    .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
                    .map_err(|err| Error::Message(err.to_string()))?;
            }
            builder
                .add_service(AtlasServer::new_from_arc(service))
                .serve(addr)
                .await
                .map_err(|err| Error::Message(err.to_string()))
        }
    };
    let http = {
        let service = service.clone();
        let addr = config.http_addr()?;
        async move {
            let listener = TcpListener::bind(addr).await?;
            axum::serve(listener, gateway::router(service))
                .await
                .map_err(Error::from)
        }
    };
    tokio::select! {
        result = grpc => result,
        result = http => result,
    }
}

pub fn backup(config: &ServerConfig, destination: &std::path::Path) -> Result<(), Error> {
    backup::backup_dir(&config.data_dir, destination)
}

trait AtlasServerExt {
    fn new_from_arc(service: Arc<AtlasService>) -> AtlasServer<AtlasService>;
}

impl AtlasServerExt for AtlasServer<AtlasService> {
    fn new_from_arc(service: Arc<AtlasService>) -> AtlasServer<AtlasService> {
        AtlasServer::from_arc(service)
    }
}
