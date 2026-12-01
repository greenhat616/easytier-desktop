#![allow(dead_code)]
use etd_contract::{v1::*, *};
use etd_host_core::{
    api::{Command, HostView, OrchestratorPort, Planned, orchestrator_channel},
    auth::allow_list::AllowListAuthorizer,
    service::{AllowListSink, ContractService},
};
use etd_ipc::{OsUserId, PeerIdentity};
use etd_sysfx::{Change, ChangeSet, Ledger, RequestDigest, RequestRecord};
use etd_testkit::fakes::{ledger::MemoryLedger, store::FakeCoreStore};
use prost::Message;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tonic::{Request, Status};

pub const INSTANCE: &str = "0f661e50-b9a6-4525-9583-9538fe01e928";
fn user(id: u32) -> OsUserId {
    #[cfg(windows)]
    {
        OsUserId::WindowsSid(if id == 0 {
            "S-1-5-18".into()
        } else {
            format!("S-1-5-21-1-2-3-{}", 1000 + id)
        })
    }
    #[cfg(unix)]
    {
        OsUserId::UnixUid(id)
    }
}
pub fn entry(id: u32, role: Role) -> AllowEntry {
    let id = match user(id) {
        OsUserId::UnixUid(uid) => os_principal::Id::UnixUid(uid),
        OsUserId::WindowsSid(sid) => os_principal::Id::WindowsUserSid(sid),
        _ => unreachable!("fixture principal"),
    };
    AllowEntry {
        principal: Some(OsPrincipal { id: Some(id) }),
        role: role as i32,
        display_name: String::new(),
    }
}
pub fn admin_entries() -> Vec<AllowEntry> {
    #[cfg(windows)]
    {
        vec![
            entry(0, Role::Admin),
            AllowEntry {
                principal: Some(OsPrincipal {
                    id: Some(os_principal::Id::WindowsGroupSid("S-1-5-32-544".into())),
                }),
                role: Role::Admin as i32,
                ..Default::default()
            },
        ]
    }
    #[cfg(unix)]
    {
        vec![entry(0, Role::Admin)]
    }
}
pub fn peer(role: Role) -> PeerIdentity {
    PeerIdentity {
        user: user(match role {
            Role::Viewer => 10,
            Role::Control => 20,
            Role::Admin => 0,
            _ => 99,
        }),
        groups: vec![],
        pid: 1,
        session: None,
        elevated: role == Role::Admin,
    }
}
pub fn request<T>(body: T, role: Role) -> Request<T> {
    let mut req = Request::new(body);
    req.metadata_mut().insert(
        VERSION_METADATA_KEY,
        version_metadata_value().parse().unwrap(),
    );
    req.extensions_mut().insert(peer(role));
    req
}
pub fn code(status: Status) -> ErrorCode {
    ErrorDetail::decode(status.details()).unwrap().code()
}
pub struct Fixture {
    pub service: ContractService,
    pub ledger: Arc<MemoryLedger>,
    pub port: OrchestratorPort,
    pub auth: Arc<AllowListAuthorizer>,
}
impl Fixture {
    pub async fn new() -> Self {
        Self::with_allow_list_sink(None).await
    }
    pub async fn with_allow_list_sink(sink: Option<Arc<dyn AllowListSink>>) -> Self {
        Self::with_core_store(sink, Arc::new(FakeCoreStore::default())).await
    }
    pub async fn with_core_store(
        sink: Option<Arc<dyn AllowListSink>>,
        store: Arc<FakeCoreStore>,
    ) -> Self {
        let ledger = Arc::new(MemoryLedger::default());
        let mut entries = vec![entry(10, Role::Viewer), entry(20, Role::Control)];
        entries.extend(admin_entries());
        ledger
            .commit(
                0,
                ChangeSet {
                    request: RequestRecord {
                        request_id: "seed".into(),
                        caller: "installer".into(),
                        digest: RequestDigest([8; 32]),
                    },
                    changes: vec![Change::SetAllowList(entries)],
                    generations: vec![],
                },
            )
            .await
            .unwrap();
        let auth = Arc::new(AllowListAuthorizer::new(HostMode::Service, None));
        auth.load(ledger.as_ref()).await.unwrap();
        let (handle, port) = orchestrator_channel(
            64,
            HostView {
                seq: 0,
                snapshot: HostSnapshot {
                    phase: HostPhase::Serving as i32,
                    revision: 1,
                    ..Default::default()
                },
            },
        );
        let capabilities = vec![capability::INSTANCES.into(), capability::RECLAIM.into()];
        let service = if let Some(sink) = sink {
            ContractService::with_allow_list_sink(
                HostMode::Service,
                ledger.clone(),
                etd_sysfx::InstallKey([7; 32]),
                auth.clone(),
                store,
                handle,
                capabilities,
                16,
                sink,
            )
        } else {
            ContractService::new(
                HostMode::Service,
                ledger.clone(),
                etd_sysfx::InstallKey([7; 32]),
                auth.clone(),
                store,
                handle,
                capabilities,
                16,
            )
        };
        Self {
            service,
            ledger,
            port,
            auth,
        }
    }
    pub fn start_commands(&mut self) -> Arc<AtomicUsize> {
        let (_, replacement) = orchestrator_channel(1, HostView::default());
        let mut port = std::mem::replace(&mut self.port, replacement);
        let ledger = self.ledger.clone();
        let count = Arc::new(AtomicUsize::new(0));
        let plans = count.clone();
        tokio::spawn(async move {
            while let Some(cmd) = port.commands.recv().await {
                match cmd {
                    Command::Plan {
                        instance,
                        spec,
                        start,
                        reply,
                    } => {
                        plans.fetch_add(1, Ordering::SeqCst);
                        let (revision, desired) = ledger.desired().await.unwrap();
                        // Real H1 requires output-only hints cleared before
                        // planning, and clears them again for replay inputs.
                        assert!(spec.as_ref().is_none_or(|spec| !spec.network_secret_set));
                        let generation = if start {
                            let (mut spec, spec_revision) = if let Some(spec) = spec {
                                (*spec, revision + 1)
                            } else {
                                (
                                    desired
                                        .iter()
                                        .find(|v| v.instance_id == instance.0)
                                        .unwrap()
                                        .spec
                                        .clone()
                                        .unwrap(),
                                    ledger.spec_revision(&instance).await.unwrap(),
                                )
                            };
                            let epoch = ledger.next_epoch(&instance).await.unwrap();
                            let mut plan = etd_testkit::conformance::ledger::plan_at(
                                &instance.0,
                                epoch.0,
                                &[],
                                spec_revision,
                            );
                            spec.network_secret_set = false;
                            plan.inputs.spec = spec;
                            Some(plan)
                        } else {
                            None
                        };
                        let _ = reply.send(Ok(Planned {
                            claims: vec![],
                            generation,
                            revision,
                        }));
                    }
                    Command::Query { reply, .. } => {
                        let _ = reply.send(Err(ErrorDetail {
                            code: ErrorCode::ManagementUnavailable as i32,
                            ..Default::default()
                        }));
                    }
                    Command::Logs { reply, .. } => {
                        let _ = reply.send(Ok(Box::pin(futures_util::stream::empty())));
                    }
                    _ => {}
                }
            }
        });
        count
    }
}
