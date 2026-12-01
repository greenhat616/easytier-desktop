//! Explicit directory loads on the application runtime, independent of the host.
use super::{Actor, Msg, spawn_cancellable};
use crate::simple::public_nodes::{PublicNode, PublicNodesError, PublicNodesState};
use std::future::Future;

impl Actor {
    pub(super) fn load_public_nodes(
        &mut self,
        fetch: impl Future<Output = Result<Vec<PublicNode>, PublicNodesError>> + Send + 'static,
    ) {
        self.cancel_public_nodes();
        let load = self.fresh_id();
        let cancel = self.subscriptions.child_token();
        let inbox = self.inbox.clone();
        self.public_nodes_load = Some((load, cancel.clone()));
        self.store.public_nodes = PublicNodesState::Loading;
        self.dirty = true;
        self.subscription_tasks.retain(|task| !task.is_finished());
        self.subscription_tasks
            .push(spawn_cancellable(cancel, async move {
                let result = fetch.await;
                let _ = inbox.send(Msg::PublicNodes { load, result }).await;
            }));
    }

    pub(super) fn cancel_public_nodes(&mut self) {
        if let Some((_, cancel)) = self.public_nodes_load.take() {
            cancel.cancel();
        }
        self.store.public_nodes = PublicNodesState::Idle;
        self.dirty = true;
    }

    pub(super) fn public_nodes_loaded(
        &mut self,
        load: u64,
        result: Result<Vec<PublicNode>, PublicNodesError>,
    ) {
        if self
            .public_nodes_load
            .as_ref()
            .is_some_and(|(id, _)| *id == load)
        {
            self.public_nodes_load = None;
            self.store.public_nodes = match result {
                Ok(nodes) => PublicNodesState::Ready(nodes),
                Err(error) => PublicNodesState::Failed(error),
            };
            self.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppServices, BridgeConfig, HostClientFactory, HostLauncher, HostTarget, LaunchError,
        Profile, ProfileError, ProfileStore,
    };
    use etd_client::HostClient;
    use etd_contract::HostMode;
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    struct NoHost;

    impl HostClientFactory for NoHost {
        fn connect(&self, _: &HostTarget) -> Arc<dyn HostClient> {
            panic!("directory loads must not connect to a local host")
        }
    }

    // In-crate fakes avoid referring to a second etd-app instance through
    // the dev-dependency on etd-testkit.
    #[async_trait::async_trait]
    impl HostLauncher for NoHost {
        async fn probe(&self) -> Result<Option<HostTarget>, LaunchError> {
            panic!("directory loads must not probe the host")
        }
        async fn ensure(&self, _: HostMode) -> Result<HostTarget, LaunchError> {
            panic!("directory loads must not launch the host")
        }
    }

    struct NoProfiles;

    impl ProfileStore for NoProfiles {
        fn load(&self) -> Result<Vec<Profile>, ProfileError> {
            Ok(vec![])
        }
        fn save(&self, _: &[Profile]) -> Result<(), ProfileError> {
            panic!("directory loads must not write profiles")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn directory_load_is_independent_and_replaced_or_closed_loads_are_ignored() {
        let root = CancellationToken::new();
        let services = AppServices {
            clients: Arc::new(NoHost),
            launcher: Arc::new(NoHost),
            profiles: Arc::new(NoProfiles),
        };
        let (states, _) = async_channel::bounded(1);
        let (mut actor, mut inbox) =
            Actor::new(services, BridgeConfig::default(), states, root.clone());

        assert_eq!(actor.store.public_nodes, PublicNodesState::Idle);
        if !crate::simple::public_nodes::public_nodes_available() {
            actor.on_command(crate::UserCommand::LoadPublicNodes);
            assert_eq!(actor.store.public_nodes, PublicNodesState::Idle);
            assert!(actor.public_nodes_load.is_none());
        }
        actor.load_public_nodes(std::future::pending());
        let (old, cancel) = actor.public_nodes_load.clone().unwrap();
        assert_eq!(actor.store.public_nodes, PublicNodesState::Loading);

        actor.load_public_nodes(async { Err(PublicNodesError::Timeout) });
        assert!(cancel.is_cancelled());
        actor.public_nodes_loaded(old, Ok(vec![]));
        assert_eq!(actor.store.public_nodes, PublicNodesState::Loading);
        actor.on_message(inbox.recv().await.unwrap());
        assert_eq!(
            actor.store.public_nodes,
            PublicNodesState::Failed(PublicNodesError::Timeout)
        );

        actor.load_public_nodes(async { Ok(vec![]) });
        actor.on_message(inbox.recv().await.unwrap());
        assert_eq!(actor.store.public_nodes, PublicNodesState::Ready(vec![]));

        actor.load_public_nodes(std::future::pending());
        let (closed, cancel) = actor.public_nodes_load.clone().unwrap();
        actor.cancel_public_nodes();
        assert!(cancel.is_cancelled());
        actor.public_nodes_loaded(closed, Ok(vec![]));
        assert_eq!(actor.store.public_nodes, PublicNodesState::Idle);
        root.cancel();
    }
}
