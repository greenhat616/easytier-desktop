//! Read-only launch prerequisites supplied by the host composition root.
use super::plan::PlanFailure;
use async_trait::async_trait;
use etd_contract::v1::DnsSpec;

/// Whether Windows permits the pinned kernel to claim its DNS election port
/// and publish the requested namespaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsPolicy {
    Clear,
    Conflict,
    PortReserved,
}

#[async_trait]
pub trait DnsPolicyProbe: Send + Sync {
    /// With no explicit DNS spec, the kernel still claims its default domain.
    async fn effective_nrpt(&self, dns: Option<&DnsSpec>) -> std::io::Result<DnsPolicy>;
}

pub(super) async fn check_nrpt(
    probe: Option<&dyn DnsPolicyProbe>,
    dns: Option<&DnsSpec>,
) -> Result<(), PlanFailure> {
    let refused = |reason: &str| PlanFailure::Prerequisite {
        feature: "magic_dns".into(),
        reason: reason.into(),
    };
    let unavailable = || refused("could not verify the effective Windows DNS policy");
    match probe.ok_or_else(unavailable)?.effective_nrpt(dns).await {
        Ok(DnsPolicy::Clear) => Ok(()),
        Ok(DnsPolicy::PortReserved) => Err(refused("Windows reserved the Magic DNS port")),
        Ok(DnsPolicy::Conflict) => Err(refused(
            "an effective Windows DNS policy routes this domain or a descendant to other DNS servers",
        )),
        Err(_) => Err(unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe(Option<DnsPolicy>);
    #[async_trait]
    impl DnsPolicyProbe for Probe {
        async fn effective_nrpt(&self, _: Option<&DnsSpec>) -> std::io::Result<DnsPolicy> {
            self.0
                .ok_or_else(|| std::io::Error::other("private policy details"))
        }
    }

    #[tokio::test]
    async fn only_a_clear_effective_policy_admits_the_plan() {
        assert!(
            check_nrpt(Some(&Probe(Some(DnsPolicy::Clear))), None)
                .await
                .is_ok()
        );
        let cases: [Option<&dyn DnsPolicyProbe>; 3] = [
            None,
            Some(&Probe(None)),
            Some(&Probe(Some(DnsPolicy::Conflict))),
        ];
        assert!(matches!(
            check_nrpt(Some(&Probe(Some(DnsPolicy::PortReserved))), None).await,
            Err(PlanFailure::Prerequisite { feature, reason })
                if feature == "magic_dns" && reason == "Windows reserved the Magic DNS port"
        ));
        for probe in cases {
            let Err(PlanFailure::Prerequisite { feature, reason }) = check_nrpt(probe, None).await
            else {
                panic!("expected a typed DNS prerequisite");
            };
            assert_eq!(feature, "magic_dns");
            assert!(!reason.contains("private policy details"));
        }
    }
}
