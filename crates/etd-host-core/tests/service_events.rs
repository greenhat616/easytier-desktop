mod common;
use common::*;
use etd_contract::v1::*;
use etd_host_core::{api::HostEvent, stub::host_service_server::HostService};
use futures_util::StreamExt;
#[tokio::test]
async fn resume_contiguous_events_and_wrong_stream_resync() {
    let f = Fixture::new().await;
    let cursor = f
        .service
        .snapshot(request(SnapshotRequest {}, Role::Viewer))
        .await
        .unwrap()
        .into_inner()
        .cursor
        .unwrap();
    let mut stream = f
        .service
        .subscribe(request(
            SubscribeRequest {
                after: Some(cursor.clone()),
            },
            Role::Viewer,
        ))
        .await
        .unwrap()
        .into_inner();
    for seq in 1..=3 {
        f.port
            .events
            .send(HostEvent {
                seq,
                at_unix_ms: 0,
                payload: event::Payload::Notice(Notice::default()),
            })
            .unwrap();
    }
    let first = stream.next().await.unwrap().unwrap().cursor.unwrap();
    assert_eq!(first.seq, 1);
    drop(stream);
    let mut resumed = f
        .service
        .subscribe(request(
            SubscribeRequest { after: Some(first) },
            Role::Viewer,
        ))
        .await
        .unwrap()
        .into_inner();
    for seq in 2..=3 {
        assert_eq!(
            resumed.next().await.unwrap().unwrap().cursor.unwrap().seq,
            seq
        );
    }
    let wrong = EventCursor {
        stream_id: "old-run".into(),
        seq: 0,
    };
    let mut stream = f
        .service
        .subscribe(request(
            SubscribeRequest { after: Some(wrong) },
            Role::Viewer,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(event::Payload::ResyncRequired(_))
    ));
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn retained_cursor_gap_resyncs_and_secret_is_redacted() {
    let f = Fixture::new().await;
    let cursor = f
        .service
        .snapshot(request(SnapshotRequest {}, Role::Viewer))
        .await
        .unwrap()
        .into_inner()
        .cursor
        .unwrap();
    let mut stream = f
        .service
        .subscribe(request(
            SubscribeRequest {
                after: Some(cursor.clone()),
            },
            Role::Viewer,
        ))
        .await
        .unwrap()
        .into_inner();
    let desired = DesiredInstance {
        instance_id: INSTANCE.into(),
        desired: Desired::Stopped as i32,
        spec: Some(NetworkSpec {
            network_secret: Some("test-only".into()),
            ..Default::default()
        }),
    };
    f.port
        .events
        .send(HostEvent {
            seq: 1,
            at_unix_ms: 0,
            payload: event::Payload::DesiredChanged(DesiredChanged {
                revision: 2,
                instance: Some(desired),
                ..Default::default()
            }),
        })
        .unwrap();
    let event = stream.next().await.unwrap().unwrap();
    let Some(event::Payload::DesiredChanged(change)) = event.payload else {
        panic!("expected desired event")
    };
    let spec = change.instance.unwrap().spec.unwrap();
    assert!(spec.network_secret.is_none());
    assert!(spec.network_secret_set);
    f.port
        .events
        .send(HostEvent {
            seq: 3,
            at_unix_ms: 0,
            payload: event::Payload::Notice(Notice::default()),
        })
        .unwrap();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().payload,
        Some(event::Payload::ResyncRequired(_))
    ));
}

#[tokio::test]
async fn idle_event_and_log_streams_end_immediately_after_revocation() {
    use etd_host_core::api::Command;
    use std::time::Duration;
    let mut f = Fixture::new().await;
    let mut events = f
        .service
        .subscribe(request(SubscribeRequest::default(), Role::Viewer))
        .await
        .unwrap()
        .into_inner();
    let logs_call = tokio::spawn({
        let service = f.service.clone();
        async move {
            service
                .stream_logs(request(StreamLogsRequest::default(), Role::Viewer))
                .await
        }
    });
    // The unpolled log stream has a buffered item; it must discard the
    // item and release presence even before the consumer polls it.
    loop {
        if let Command::Logs { reply, .. } = f.port.commands.recv().await.unwrap() {
            assert!(
                reply
                    .send(Ok(Box::pin(
                        futures_util::stream::once(async { LogLine::default() })
                            .chain(futures_util::stream::pending())
                    )))
                    .is_ok()
            );
            break;
        }
    }
    let mut logs = logs_call.await.unwrap().unwrap().into_inner();
    loop {
        if let Command::Clients(presence) = f.port.commands.recv().await.unwrap()
            && presence.subscribers == 2
        {
            break;
        }
    }
    let event_reader = tokio::spawn(async move {
        assert_eq!(
            code(events.next().await.unwrap().unwrap_err()),
            ErrorCode::PermissionDenied
        );
        assert!(events.next().await.is_none());
    });
    tokio::task::yield_now().await;
    f.service
        .set_allow_list(request(
            SetAllowListRequest {
                header: Some(MutationHeader {
                    request_id: "revoke-idle-streams".into(),
                    expected_revision: 1,
                }),
                entries: vec![entry(0, Role::Admin)],
            },
            Role::Admin,
        ))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        event_reader.await.unwrap();
        loop {
            if let Command::Clients(presence) = f.port.commands.recv().await.unwrap()
                && presence.subscribers == 0
            {
                break;
            }
        }
        // The log consumer was never polled while authorized.
        assert_eq!(
            code(logs.next().await.unwrap().unwrap_err()),
            ErrorCode::PermissionDenied
        );
        assert!(logs.next().await.is_none());
    })
    .await
    .unwrap();
}

/// The host stops: open event and log streams end without an error, their
/// presence is released, and a stream asked for afterwards ends at once.
#[tokio::test]
async fn streams_end_when_the_host_stops() {
    use etd_host_core::api::Command;
    use std::time::Duration;
    let mut f = Fixture::new().await;
    let mut events = f
        .service
        .subscribe(request(SubscribeRequest::default(), Role::Viewer))
        .await
        .unwrap()
        .into_inner();
    let logs_call = tokio::spawn({
        let service = f.service.clone();
        async move {
            service
                .stream_logs(request(StreamLogsRequest::default(), Role::Viewer))
                .await
        }
    });
    loop {
        if let Command::Logs { reply, .. } = f.port.commands.recv().await.unwrap() {
            assert!(
                reply
                    .send(Ok(Box::pin(futures_util::stream::pending())))
                    .is_ok()
            );
            break;
        }
    }
    let mut logs = logs_call.await.unwrap().unwrap().into_inner();
    // Nothing ends them while the host serves.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), events.next())
            .await
            .is_err()
    );
    f.service.end_streams();
    tokio::time::timeout(Duration::from_secs(3), async {
        assert!(events.next().await.is_none());
        assert!(logs.next().await.is_none());
        loop {
            if let Command::Clients(presence) = f.port.commands.recv().await.unwrap()
                && presence.subscribers == 0
            {
                break;
            }
        }
        let mut late = f
            .service
            .subscribe(request(SubscribeRequest::default(), Role::Viewer))
            .await
            .unwrap()
            .into_inner();
        assert!(late.next().await.is_none());
    })
    .await
    .expect("the streams end once the host stops");
}

/// The orchestrator's last events are published just before the host ends
/// its streams. A reader that is slow, and has read none of them yet, still
/// gets every one, in order, before its stream ends.
#[tokio::test]
async fn a_slow_reader_gets_every_event_published_before_the_stop() {
    use std::time::Duration;
    let f = Fixture::new().await;
    let cursor = f
        .service
        .snapshot(request(SnapshotRequest {}, Role::Viewer))
        .await
        .unwrap()
        .into_inner()
        .cursor
        .unwrap();
    let mut events = f
        .service
        .subscribe(request(
            SubscribeRequest {
                after: Some(cursor),
            },
            Role::Viewer,
        ))
        .await
        .unwrap()
        .into_inner();
    for seq in 1..=5 {
        f.port
            .events
            .send(HostEvent {
                seq,
                at_unix_ms: 0,
                payload: event::Payload::Notice(Notice::default()),
            })
            .unwrap();
    }
    // At once: nothing has had a turn to take the events in.
    f.service.end_streams();
    tokio::time::timeout(Duration::from_secs(5), async {
        for seq in 1..=5 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let event = events.next().await.expect("an event is owed").unwrap();
            assert_eq!(event.cursor.unwrap().seq, seq);
        }
        assert!(events.next().await.is_none());
    })
    .await
    .expect("the stream ends after its last event");
}
