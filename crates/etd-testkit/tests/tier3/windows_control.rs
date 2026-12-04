//! One standard account against the installed test service's portal claim.
//! Compiled into the dedicated Windows proof client with the CI account fixture.
#![cfg(windows)]

use anyhow::{Context, Result, ensure};
use etd_client::stub::host_service_client::HostServiceClient;
use etd_contract::{
    VERSION_MAJOR, VERSION_METADATA_KEY, VERSION_MINOR,
    v1::{
        AllowEntry, ClaimPortalClientRequest, ErrorCode, ErrorDetail, GetAllowListRequest, Hello,
        HostMode, MutationHeader, OsPrincipal, Role, SetAllowListRequest, os_principal::Id,
    },
    version_metadata_value,
};
use etd_ipc::{
    Endpoint, ServerExpectation, ServerRequirement, platform::LocalConnector, tonic_io::ClientIo,
};
use etd_sysfx_os::service::{HostFilesystem, NativeHostFilesystem, ci_fixture::StandardAccount};
use prost::Message;
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tonic::transport::Channel;
use uuid::Uuid;

type Client = HostServiceClient<Channel>;

fn request<T>(body: T) -> tonic::Request<T> {
    let mut req = tonic::Request::new(body);
    req.metadata_mut().insert(
        VERSION_METADATA_KEY,
        version_metadata_value().parse().expect("version metadata"),
    );
    req
}

async fn client(role: Role) -> Result<Client> {
    let layout = NativeHostFilesystem.service_layout()?;
    let connector = Arc::new(LocalConnector {
        expectation: ServerExpectation {
            exe_dir: layout
                .executable
                .parent()
                .context("service directory")?
                .to_owned(),
            requirement: ServerRequirement::Service,
        },
    });
    let endpoint = Endpoint::NamedPipe(etd_ipc::SERVICE_PIPE_NAME.into());
    let channel = tonic::transport::Endpoint::from_static("http://localhost")
        .connect_with_connector(ClientIo::new(connector, endpoint))
        .await?;
    let mut client = Client::new(channel);
    let welcome = client
        .handshake(request(Hello {
            major: VERSION_MAJOR,
            minor: VERSION_MINOR,
            ..Default::default()
        }))
        .await?
        .into_inner();
    ensure!(
        welcome.host_mode() == HostMode::Service && welcome.role() == role,
        "unexpected authenticated caller role"
    );
    Ok(client)
}

async fn enrollment(admin: &mut Client, sid: &str, add: bool) -> Result<u64> {
    let current = admin
        .get_allow_list(request(GetAllowListRequest {}))
        .await?
        .into_inner();
    let principal = Some(OsPrincipal {
        id: Some(Id::WindowsUserSid(sid.to_owned())),
    });
    let mut entries = current.entries;
    let found = entries.iter().filter(|e| e.principal == principal).count();
    ensure!(
        found == usize::from(!add),
        "unexpected test SID in enrollment"
    );
    if add {
        entries.push(AllowEntry {
            principal,
            role: Role::Control as i32,
            display_name: "Windows portal proof".into(),
        });
    } else {
        entries.retain(|e| e.principal != principal);
    }
    let set = admin
        .set_allow_list(request(SetAllowListRequest {
            header: Some(MutationHeader {
                request_id: Uuid::new_v4().to_string(),
                expected_revision: current.revision,
            }),
            entries,
        }))
        .await?
        .into_inner();
    Ok(set.receipt.context("missing enrollment receipt")?.revision)
}

async fn check() -> Result<()> {
    let instance = Uuid::parse_str(&std::env::var("ETD_G2_INSTANCE")?)?.to_string();
    let epoch: u64 = std::env::var("ETD_G2_EPOCH")?.parse()?;
    let account = StandardAccount::create()?;
    let mut admin = client(Role::Admin).await?;
    let revision = enrollment(&mut admin, account.sid(), true).await?;
    // The authenticated client and all connection I/O stay on the standard
    // account's thread. The elevated caller restores enrollment afterwards.
    let refused = account.run(move || -> Result<_> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut control = client(Role::Control).await?;
                let claim = ClaimPortalClientRequest {
                    header: Some(MutationHeader {
                        request_id: Uuid::new_v4().to_string(),
                        expected_revision: revision,
                    }),
                    instance_id: instance,
                    expected_epoch: epoch,
                    device_name: "proof-device".into(),
                };
                let status = match control.claim_portal_client(request(claim)).await {
                    Err(status) => status,
                    Ok(_) => anyhow::bail!("CONTROL claim unexpectedly succeeded"),
                };
                let detail = ErrorDetail::decode(status.details())?;
                ensure!(
                    matches!(
                        detail.code(),
                        ErrorCode::ElevationRequired | ErrorCode::PermissionDenied
                    ),
                    "unexpected claim refusal code"
                );
                Ok((
                    detail.code(),
                    status.message().as_bytes().to_vec(),
                    status.details().to_vec(),
                ))
            })
    });
    let withdrawn = enrollment(&mut admin, account.sid(), false).await?;
    let (code, message, detail) = refused??;
    // Only the private parent reads this output and rescans both byte vectors.
    println!(
        "ETD_CONTROL_RESULT={}",
        json!({"code":code.as_str_name(),"revision":withdrawn,
                                               "message_bytes":message,"detail_bytes":detail})
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires installed Windows System service on the isolated batch B proof runner"]
async fn portal_claim_refused() {
    super::require_runner();
    assert_eq!(
        std::env::var("GITHUB_REF_NAME").as_deref(),
        Ok("wbs/CB-windows-network-proof")
    );
    // Do not reflect errors or a response carrying a device configuration.
    assert!(
        matches!(
            tokio::time::timeout(Duration::from_secs(90), check()).await,
            Ok(Ok(()))
        ),
        "Windows CONTROL authorization fixture failed"
    );
}
