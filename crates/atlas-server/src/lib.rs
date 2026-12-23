pub mod access;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod catalog;
pub mod config;
pub mod defaults;
pub mod delegation;
pub mod error;
pub mod etag;
pub mod events;
pub mod ext;
pub mod extensions;
pub mod fetch;
pub mod gateway;
pub mod idempotency;
pub mod identity;
pub mod keys;
pub mod linking;
pub mod publish;
pub mod pull;
pub mod push;
pub mod ratelimit;
pub mod refs;
pub mod repo;
pub mod repos;
pub mod schedule;
pub mod secrets;
pub mod service;
pub mod session;
pub mod status;
pub mod token;
pub mod views;
pub mod webhook;
pub mod writes;

use std::sync::Arc;

use atlas_api::atlas_server::AtlasServer;
use tokio::net::TcpListener;

use crate::config::ServerConfig;
use crate::error::Error;
use crate::ext::{
    AuthProvider, EventSink, MetadataStore, ObjectStore, PolicyHook, QuotaProvider, Scheduler,
};
use crate::identity::ServerIdentity;
use crate::service::AtlasService;

pub struct ServerBuilder {
    config: ServerConfig,
    identity: Option<ServerIdentity>,
    objects: Option<Arc<dyn ObjectStore>>,
    auth: Option<Arc<dyn AuthProvider>>,
    hooks: Option<Arc<dyn PolicyHook>>,
    quota: Option<Arc<dyn QuotaProvider>>,
    events: Option<Arc<dyn EventSink>>,
    scheduler: Option<Arc<dyn Scheduler>>,
    metadata: Option<Arc<dyn MetadataStore>>,
}

impl ServerBuilder {
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            identity: None,
            objects: None,
            auth: None,
            hooks: None,
            quota: None,
            events: None,
            scheduler: None,
            metadata: None,
        }
    }

    pub fn identity(mut self, identity: ServerIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn objects(mut self, objects: Arc<dyn ObjectStore>) -> Self {
        self.objects = Some(objects);
        self
    }

    pub fn auth(mut self, auth: Arc<dyn AuthProvider>) -> Self {
        self.auth = Some(auth);
        self
    }

    pub fn hooks(mut self, hooks: Arc<dyn PolicyHook>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    pub fn quota(mut self, quota: Arc<dyn QuotaProvider>) -> Self {
        self.quota = Some(quota);
        self
    }

    pub fn events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = Some(events);
        self
    }

    pub fn scheduler(mut self, scheduler: Arc<dyn Scheduler>) -> Self {
        self.scheduler = Some(scheduler);
        self
    }

    pub fn metadata(mut self, metadata: Arc<dyn MetadataStore>) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn build(self) -> Result<Arc<AtlasService>, Error> {
        let identity = match self.identity {
            Some(identity) => identity,
            None => ServerIdentity::load_or_create(&self.config.data_dir.join("server.key"))?,
        };
        let mut service = AtlasService::new(self.config, identity)?;
        if let Some(objects) = self.objects {
            service.objects = objects;
        }
        if let Some(auth) = self.auth {
            service.auth = auth;
        }
        if let Some(hooks) = self.hooks {
            service.hooks = hooks;
        }
        if let Some(quota) = self.quota {
            service.quota = quota;
        }
        if let Some(events) = self.events {
            service.events.set_sink(events);
        }
        if let Some(scheduler) = self.scheduler {
            service.scheduler = scheduler;
        }
        if let Some(metadata) = self.metadata {
            service.sessions.set_metadata(metadata);
        }
        Ok(Arc::new(service))
    }
}

pub async fn serve(config: ServerConfig) -> Result<(), Error> {
    let service = ServerBuilder::new(config.clone()).build()?;
    service.scheduler.start();
    webhook::spawn_delivery(service.clone());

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
                .add_service(AtlasServer::from_arc(service))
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

pub fn migrate(data_dir: &std::path::Path) -> Result<u16, Error> {
    std::fs::create_dir_all(data_dir)?;
    atlas_store::ensure_disk_format(data_dir).map_err(|err| Error::Message(err.to_string()))
}
