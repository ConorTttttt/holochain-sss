//! Calls the zome through a conductor's app interface.
//!
//! This is how a sidecar process reaches its conductor. Creating the
//! `AppWebsocket` is the application's job, as that is where its token and signing
//! credentials come from. Keep the interface on loopback: an app token
//! authenticates the client to the conductor, not the reverse.

use std::fmt;

use holochain_client::{AppWebsocket, CellId, ExternIO, ZomeCallTarget};
use serde::{de::DeserializeOwned, Serialize};

use crate::{CallError, ZomeCaller};

const ZOME_NAME: &str = "sss";

/// A [`ZomeCaller`] over an authenticated app WebSocket.
pub struct AppWsCaller {
    socket: AppWebsocket,
    cell_id: CellId,
}

impl AppWsCaller {
    /// Calls the `sss` zome of `cell_id` through `socket`.
    pub fn new(socket: AppWebsocket, cell_id: CellId) -> Self {
        Self { socket, cell_id }
    }
}

impl ZomeCaller for AppWsCaller {
    async fn call<I, O>(&self, function: &'static str, input: I) -> Result<O, CallError>
    where
        I: Serialize + fmt::Debug + Send + Sync + 'static,
        O: DeserializeOwned + fmt::Debug + 'static,
    {
        let payload = ExternIO::encode(input).map_err(|error| CallError(error.to_string()))?;
        let output = self
            .socket
            .call_zome(
                ZomeCallTarget::CellId(self.cell_id.clone()),
                ZOME_NAME.into(),
                function.into(),
                payload,
            )
            .await
            .map_err(|error| CallError(error.to_string()))?;
        output
            .decode()
            .map_err(|error| CallError(error.to_string()))
    }
}
