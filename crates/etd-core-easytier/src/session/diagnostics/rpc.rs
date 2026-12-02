//! Ask only a statically selected method and decode its allowlisted response.
use super::super::{BaseController, State, TunnelDialer, Uuid};
use bytes::Bytes;
use easytier_proto::{
    api::instance::{InstanceIdentifier, instance_identifier::Selector},
    rpc_types::{
        __rt::RpcClientFactory,
        descriptor::{MethodDescriptor, ServiceDescriptor},
        handler::{Handler, HandlerExt},
    },
};
use etd_core_api::CoreError;
use prost::Message;
use std::{marker::PhantomData, sync::Arc};

#[derive(Clone)]
struct Factory<S>(PhantomData<S>);

impl<S: ServiceDescriptor + Default + 'static> RpcClientFactory for Factory<S> {
    type Descriptor = S;
    type Controller = BaseController;
    type ClientImpl = Arc<dyn HandlerExt<Controller = BaseController>>;
    fn new(handler: impl Handler<Descriptor = S, Controller = BaseController>) -> Self::ClientImpl {
        Arc::new(handler)
    }
}

#[derive(Clone, PartialEq, Message)]
struct ScopedRequest {
    #[prost(message, optional, tag = "1")]
    instance: Option<InstanceIdentifier>,
}

pub(super) fn unavailable() -> CoreError {
    CoreError::Rpc("diagnostic source unavailable".into())
}

pub(in crate::session) async fn read<S, R, D>(
    state: &tokio::sync::Mutex<State<D>>,
    instance: Uuid,
    domain: &'static str,
    method: S::Method,
) -> Result<R, CoreError>
where
    S: ServiceDescriptor + Default + 'static,
    R: Message + Default,
    D: TunnelDialer,
{
    // The handler owns the transport it needs. Readiness and polling can
    // use the session as soon as this handler has been acquired.
    let rpc = state
        .lock()
        .await
        .client
        .scoped_client::<Factory<S>>(domain.into())
        .await
        .map_err(|_| unavailable())?;
    let input = ScopedRequest {
        instance: Some(InstanceIdentifier {
            selector: Some(Selector::Id(instance.into())),
        }),
    };
    let bytes = rpc
        .call_method(
            BaseController::default(),
            method.index(),
            Bytes::from(input.encode_to_vec()),
        )
        .await
        .map_err(|_| unavailable())?;
    decode(bytes)
}

fn decode<R: Message + Default>(bytes: Bytes) -> Result<R, CoreError> {
    use zeroize::Zeroize;
    let result = if bytes.len() <= 4 * 1024 * 1024 {
        R::decode(bytes.as_ref()).map_err(|_| unavailable())
    } else {
        Err(unavailable())
    };
    // The transport owns other packet buffers. Erase this buffer when the
    // transport has transferred its last reference to the adapter.
    if let Ok(mut owned) = bytes.try_into_mut() {
        owned.as_mut().zeroize();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_diagnostic_payload_fails_before_decode() {
        assert!(decode::<ScopedRequest>(Bytes::from(vec![0; 4 * 1024 * 1024 + 1])).is_err());
    }
}
