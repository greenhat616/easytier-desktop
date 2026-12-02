use super::*;
use crate::events::timeline::gap;
use etd_sysfx::Epoch;

impl ContractService {
    pub(in crate::service) async fn kernel_stream(
        &self,
        request: Request<StreamKernelEventsRequest>,
    ) -> Result<BoxStream<'static, Result<KernelTimelineItem, Status>>, Status> {
        let (peer, _) = self.guard(&request, "StreamKernelEvents")?;
        self.portable_cap(capability::EVENTS_KERNEL)?;
        let b = request.get_ref();
        let id = instance_id(&b.instance_id)?;
        let epoch = self.diagnostic_epoch(&id, Some(b.expected_epoch))?;
        let base = KernelCursor {
            instance_id: id.to_string(),
            stream_id: self.inner.journal.stream_id().to_owned(),
            epoch,
            seq: 0,
        };
        if let Some(c) = &b.after
            && (c.instance_id != base.instance_id
                || c.epoch == 0
                || uuid::Uuid::parse_str(&c.stream_id)
                    .ok()
                    .is_none_or(|u| u.is_nil() || u.to_string() != c.stream_id))
        {
            return Err(invalid("Invalid kernel cursor"));
        }
        let (core, entry) = self
            .ask(|reply| Command::RunningRuntimeProfile {
                instance: id.clone(),
                epoch: Epoch(epoch),
                reply,
            })
            .await?;
        let view = self.inner.handle.view();
        let matches_launch = view
            .snapshot
            .instances
            .iter()
            .filter_map(|i| i.status.as_ref())
            .any(|s| {
                s.instance_id == id.as_str()
                    && s.epoch == epoch
                    && !s.core_version.is_empty()
                    && s.core_version == core.descriptor.version
            });
        if !matches_launch
            || entry.support() != CoreSupport::Profiled
            || !matches!(core.usage, crate::core_store::CoreUsage::Profiled(_))
            || entry.version != core.descriptor.version
            || entry.proto_revision != core.descriptor.proto_revision
            || !entry
                .operation_capabilities
                .iter()
                .any(|c| c == capability::EVENTS_KERNEL)
        {
            return Err(rejection(
                ErrorCode::FeatureRejected,
                "Running core does not support kernel events",
            ));
        }
        let ring = self
            .inner
            .handle
            .timeline
            .ring(&id, Epoch(epoch))
            .ok_or_else(host_closed)?;
        let changes = ring.subscribe();
        let view = self.inner.handle.watch_view();
        let (oldest, last) = ring.bounds();
        if let Some(c) = &b.after
            && c.stream_id == base.stream_id
            && c.epoch == epoch
            && c.seq > last
        {
            return Err(invalid("Invalid kernel cursor"));
        }
        let reason = self
            .inner
            .ledger
            .issue_kernel_cursor(&id, &base.stream_id, Epoch(epoch), b.after.as_ref())
            .await
            .map_err(portable_error)?;
        self.guard(&request, "StreamKernelEvents")?;
        self.diagnostic_epoch(&id, Some(epoch))?;
        let seq = if reason.is_some() {
            oldest
        } else {
            b.after.as_ref().map_or(oldest, |c| c.seq)
        };
        let initial = reason.map(|r| gap(&base, seq, r));
        let state = (ring, changes, view, base, seq, initial);
        let source = stream::unfold(
            state,
            |(ring, mut changes, mut view, base, seq, mut initial)| async move {
                loop {
                    let live = {
                        let v = view.borrow_and_update();
                        v.snapshot.phase() == HostPhase::Serving
                            && v.snapshot
                                .instances
                                .iter()
                                .filter_map(|i| i.status.as_ref())
                                .any(|s| {
                                    s.instance_id == base.instance_id
                                        && s.epoch == base.epoch
                                        && matches!(
                                            s.state(),
                                            InstanceState::ReadyBasic | InstanceState::ReadyFull
                                        )
                                        && s.management() == ManagementAccess::Available
                                })
                    };
                    if !live {
                        return None;
                    }
                    if let Some(item) = initial.take().or_else(|| ring.next(&base, seq)) {
                        let next = item.cursor.as_ref()?.seq;
                        return Some((item, (ring, changes, view, base, next, None)));
                    }
                    tokio::select! {r=changes.changed()=>if r.is_err(){return None;},r=view.changed()=>if r.is_err(){return None;}}
                }
            },
        );
        let service = self.clone();
        Ok(authorized_stream(
            source.boxed(),
            self.inner.authorizer.clone(),
            peer,
            Some(SubscriptionPresence::new(self.inner.presence.clone())),
            Some(self.inner.closing.subscribe()),
        )
        .take_while(move |_| std::future::ready(service.diagnostic_epoch(&id, Some(epoch)).is_ok()))
        .boxed())
    }
}
