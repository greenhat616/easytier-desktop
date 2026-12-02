//! The service constrains the response variant independently of the driver.
use super::*;
use etd_contract::v1::query_response::Result as Data;

pub(super) fn hide_unproved_capabilities(rows: &mut Vec<String>) {
    rows.retain(|row| {
        !matches!(
            row.as_str(),
            capability::QUERY_LOCAL_NODE
                | capability::QUERY_CONNECTIONS
                | capability::QUERY_PROXY_SESSIONS
                | capability::QUERY_ACL_HITS
                | capability::QUERY_PORTAL_DEVICES
        )
    });
}

pub(crate) fn check_viewer_result(kind: QueryKind, response: &QueryResponse) -> Result<(), Status> {
    if matches!(
        (kind, &response.result),
        (QueryKind::Nodes, Some(Data::Nodes(_)))
            | (QueryKind::Routes, Some(Data::Routes(_)))
            | (QueryKind::Traffic, Some(Data::Traffic(_)))
            | (QueryKind::AclHits, Some(Data::AclHits(_)))
            | (QueryKind::PortalDevices, Some(Data::PortalDevices(_)))
    ) {
        Ok(())
    } else {
        Err(rejection(
            ErrorCode::ManagementUnavailable,
            "Unexpected diagnostic response",
        ))
    }
}

pub(super) fn validate_endpoints(body: &EndpointQueryRequest) -> Result<EndpointQueryKind, Status> {
    let kind = body.kind();
    let selector_ok = match kind {
        EndpointQueryKind::LocalNode | EndpointQueryKind::ProxySessions => body.peer_id.is_none(),
        EndpointQueryKind::Connections => body.peer_id.is_some(),
        EndpointQueryKind::Unspecified => false,
    };
    if body.expected_epoch == 0 || !selector_ok {
        return Err(invalid("Invalid endpoint query selector or epoch"));
    }
    Ok(kind)
}

pub(crate) fn viewer_capability(kind: QueryKind) -> Option<&'static str> {
    Some(match kind {
        QueryKind::AclHits => capability::QUERY_ACL_HITS,
        QueryKind::PortalDevices => capability::QUERY_PORTAL_DEVICES,
        QueryKind::Nodes => capability::QUERY_NODES,
        QueryKind::Routes => capability::QUERY_ROUTES,
        QueryKind::Traffic => capability::QUERY_TRAFFIC,
        QueryKind::Unspecified => return None,
    })
}

pub(crate) fn endpoint_capability(kind: EndpointQueryKind) -> Option<&'static str> {
    Some(match kind {
        EndpointQueryKind::LocalNode => capability::QUERY_LOCAL_NODE,
        EndpointQueryKind::Connections => capability::QUERY_CONNECTIONS,
        EndpointQueryKind::ProxySessions => capability::QUERY_PROXY_SESSIONS,
        EndpointQueryKind::Unspecified => return None,
    })
}

pub(super) fn check_endpoint_result(
    kind: EndpointQueryKind,
    response: &QueryResponse,
) -> Result<(), Status> {
    if matches!(
        (kind, &response.result),
        (EndpointQueryKind::LocalNode, Some(Data::LocalNode(_)))
            | (EndpointQueryKind::Connections, Some(Data::Connections(_)))
            | (
                EndpointQueryKind::ProxySessions,
                Some(Data::ProxySessions(_))
            )
    ) {
        Ok(())
    } else {
        Err(rejection(
            ErrorCode::ManagementUnavailable,
            "Unexpected diagnostic response",
        ))
    }
}

impl ContractService {
    pub(super) fn diagnostic_capability(&self, row: &str) -> Result<(), Status> {
        if self.inner.capabilities.iter().any(|c| c == row) {
            Ok(())
        } else {
            Err(rejection(
                ErrorCode::FeatureRejected,
                "Capability unavailable",
            ))
        }
    }

    pub(super) fn diagnostic_epoch(
        &self,
        instance: &InstanceId,
        expected: Option<u64>,
    ) -> Result<u64, Status> {
        let view = self.inner.handle.view();
        if view.snapshot.phase() != HostPhase::Serving {
            return Err(host_closed());
        }
        let status = view
            .snapshot
            .instances
            .iter()
            .filter_map(|v| v.status.as_ref())
            .find(|s| s.instance_id == instance.as_str())
            .ok_or_else(|| rejection(ErrorCode::UnknownInstance, "Unknown diagnostic instance"))?;
        if expected.is_some_and(|e| e != status.epoch) {
            return Err(rejection(
                ErrorCode::InstanceBusy,
                "Diagnostic epoch changed",
            ));
        }
        if status.epoch == 0
            || !matches!(
                status.state(),
                InstanceState::ReadyBasic | InstanceState::ReadyFull
            )
            || status.management() != ManagementAccess::Available
        {
            return Err(rejection(
                ErrorCode::ManagementUnavailable,
                "Management session unavailable",
            ));
        }
        Ok(status.epoch)
    }
}

#[cfg(test)]
mod authorization;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewer_queries_reject_all_endpoint_variants() {
        for payload in [
            Data::LocalNode(LocalNode::default()),
            Data::Connections(ConnectionList::default()),
            Data::ProxySessions(ProxySessionList::default()),
        ] {
            let response = QueryResponse {
                result: Some(payload),
                ..Default::default()
            };
            for kind in [
                QueryKind::Nodes,
                QueryKind::Routes,
                QueryKind::Traffic,
                QueryKind::PortalDevices,
                QueryKind::AclHits,
            ] {
                assert!(check_viewer_result(kind, &response).is_err());
            }
        }
    }
}
