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

pub(super) fn check_viewer_result(kind: QueryKind, response: &QueryResponse) -> Result<(), Status> {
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
