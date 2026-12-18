// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
//          Andres Schumann, aschumann at virtualcable dot es

//! Broker endpoint used by a `pq` deployment.

use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use server_config::ServerConfig;
use tracing::warn;

use crate::actor_token::{ActorLink, ActorTokenSource, NoActorTokens};

const TICKET_CONNECTION_PATH: &str = "actor/v3/ticket/connection";

/// The broker a `pq` session validates its tickets against.
pub struct PqEndpoint {
    pub ticket_url: String,
    pub verify_ssl: bool,
    pub tokens: Arc<dyn ActorTokenSource>,
}

/// An installed actor is the source of truth for its broker and token. On a
/// machine without one, `[broker]` supplies the endpoint and the ticket goes alone.
pub fn pq_endpoint(config: &ServerConfig, actor: Option<ActorLink>) -> Result<PqEndpoint> {
    let configured_url = config
        .broker
        .as_ref()
        .map_or("", |broker| broker.url.as_str());
    if let Some(actor) = actor {
        let ticket_url = format!("{}{TICKET_CONNECTION_PATH}", actor.broker_url);
        if !configured_url.is_empty() && configured_url.trim_end_matches('/') != ticket_url {
            warn!("[broker].url is ignored: the UDS actor's broker is used");
        }
        return Ok(PqEndpoint {
            ticket_url,
            verify_ssl: actor.verify_ssl,
            tokens: actor.tokens,
        });
    }
    let broker = config
        .broker
        .as_ref()
        .context("pq without a UDS actor needs a [broker] section")?;
    ensure!(
        !broker.url.is_empty(),
        "pq without a UDS actor needs [broker] url"
    );
    Ok(PqEndpoint {
        ticket_url: broker.url.clone(),
        verify_ssl: broker.verify_ssl,
        tokens: Arc::new(NoActorTokens),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> ActorLink {
        ActorLink {
            broker_url: "https://actor.example.com/uds/rest/".to_string(),
            verify_ssl: true,
            tokens: Arc::new(NoActorTokens),
        }
    }

    #[test]
    fn with_an_actor_its_broker_wins_over_the_config() {
        let config = ServerConfig {
            broker: Some(server_config::BrokerConfig {
                url: "https://other.example.com/uds/rest/actor/v3/ticket/connection".to_string(),
                ..server_config::BrokerConfig::default()
            }),
            ..ServerConfig::default()
        };
        let endpoint = pq_endpoint(&config, Some(link())).expect("endpoint");
        assert_eq!(
            endpoint.ticket_url,
            "https://actor.example.com/uds/rest/actor/v3/ticket/connection"
        );
    }

    #[test]
    fn without_an_actor_the_broker_section_gives_the_url_and_no_token() {
        let config = ServerConfig {
            broker: Some(server_config::BrokerConfig {
                url: "https://broker.example.com/uds/rest/actor/v3/ticket/connection".to_string(),
                ..server_config::BrokerConfig::default()
            }),
            ..ServerConfig::default()
        };
        let endpoint = pq_endpoint(&config, None).expect("endpoint");
        assert_eq!(
            endpoint.ticket_url,
            "https://broker.example.com/uds/rest/actor/v3/ticket/connection"
        );
        assert_eq!(endpoint.tokens.own_token().expect("no actor"), None);
    }

    #[test]
    fn without_an_actor_pq_needs_a_broker_url() {
        assert!(pq_endpoint(&ServerConfig::default(), None).is_err());
    }
}
