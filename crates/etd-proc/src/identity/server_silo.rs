//! An independent exclusion for a Windows marker candidate with missing fields.
use super::Pin;
use crate::ProcessError;
use windows::{
    Wdk::System::{
        SystemServices::PROCESS_MEMBERSHIP_INFORMATION,
        Threading::{NtQueryInformationProcess, PROCESSINFOCLASS},
    },
    Win32::{
        Foundation::{HANDLE, NTSTATUS, STATUS_SUCCESS, WAIT_TIMEOUT},
        System::Threading::{GetCurrentProcess, WaitForSingleObject},
    },
};

// The native ProcessMembershipInformation class is absent from windows 0.62.2.
const PROCESS_MEMBERSHIP: PROCESSINFOCLASS = PROCESSINFOCLASS(109);
const MEMBERSHIP_SIZE: u32 = size_of::<PROCESS_MEMBERSHIP_INFORMATION>() as u32;

fn server_silo_id(process: HANDLE) -> Option<u32> {
    let mut info = PROCESS_MEMBERSHIP_INFORMATION::default();
    let mut returned = 0;
    // SAFETY: the borrowed handle is either the current process or our live
    // Pin. Both outputs are writable and the buffer has the stated size.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_MEMBERSHIP,
            (&raw mut info).cast(),
            MEMBERSHIP_SIZE,
            &mut returned,
        )
    };
    membership_reply(status, returned, info)
}

fn membership_reply(
    status: NTSTATUS,
    returned: u32,
    info: PROCESS_MEMBERSHIP_INFORMATION,
) -> Option<u32> {
    (status == STATUS_SUCCESS && returned == MEMBERSHIP_SIZE).then_some(info.ServerSiloId)
}

trait MembershipQuery {
    fn host_id(&self) -> Option<u32>;
    fn candidate_id(&self) -> Option<u32>;
    fn candidate_still_running(&self) -> bool;
}

impl MembershipQuery for Pin {
    fn host_id(&self) -> Option<u32> {
        // SAFETY: the current-process pseudo-handle is always valid and borrowed.
        server_silo_id(unsafe { GetCurrentProcess() })
    }
    fn candidate_id(&self) -> Option<u32> {
        server_silo_id(self.0)
    }
    fn candidate_still_running(&self) -> bool {
        // SAFETY: the same pinned process has SYNCHRONIZE access. Only a
        // timeout proves it stayed alive throughout the observation.
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }
}

impl Pin {
    pub(crate) fn check_marker_silo(
        &self,
        verdict: Result<bool, ProcessError>,
    ) -> Result<bool, ProcessError> {
        check_marker_silo(verdict, self)
    }
}

fn check_marker_silo(
    verdict: Result<bool, ProcessError>,
    query: &impl MembershipQuery,
) -> Result<bool, ProcessError> {
    if verdict.is_err()
        && let Some(host) = query.host_id()
        && let Some(candidate) = query.candidate_id()
        && host != candidate
        && query.candidate_still_running()
    {
        return Ok(false);
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{STATUS_ACCESS_DENIED, STATUS_INVALID_INFO_CLASS};

    struct Answers {
        host: Option<u32>,
        candidate: Option<u32>,
        still_running: bool,
    }
    impl MembershipQuery for Answers {
        fn host_id(&self) -> Option<u32> {
            self.host
        }
        fn candidate_id(&self) -> Option<u32> {
            self.candidate
        }
        fn candidate_still_running(&self) -> bool {
            self.still_running
        }
    }

    #[test]
    fn only_different_confirmed_memberships_exclude_an_undecided_candidate() {
        for (host, candidate, still_running, exclude) in [
            (Some(0), Some(17), true, true),
            (Some(12), Some(17), true, true),
            (Some(17), Some(17), true, false),
            (Some(0), Some(0), true, false),
            (None, Some(17), true, false),
            (Some(0), None, true, false),
            (Some(0), Some(17), false, false),
        ] {
            let query = Answers {
                host,
                candidate,
                still_running,
            };
            let original = "candidate marker fields are unobservable: owner, image, argv";
            let result = check_marker_silo(Err(ProcessError::Enumeration(original.into())), &query);
            if exclude {
                assert!(matches!(result, Ok(false)));
            } else {
                assert!(
                    matches!(result, Err(ProcessError::Enumeration(message)) if message == original)
                );
            }
        }
    }

    #[test]
    fn a_decided_marker_never_queries_membership() {
        struct Never;
        impl MembershipQuery for Never {
            fn host_id(&self) -> Option<u32> {
                unreachable!()
            }
            fn candidate_id(&self) -> Option<u32> {
                unreachable!()
            }
            fn candidate_still_running(&self) -> bool {
                unreachable!()
            }
        }
        for matched in [true, false] {
            assert_eq!(check_marker_silo(Ok(matched), &Never).unwrap(), matched);
        }
    }

    #[test]
    fn only_an_exact_successful_reply_supplies_an_id() {
        let info = PROCESS_MEMBERSHIP_INFORMATION { ServerSiloId: 0 };
        for status in [STATUS_ACCESS_DENIED, STATUS_INVALID_INFO_CLASS] {
            assert_eq!(membership_reply(status, MEMBERSHIP_SIZE, info), None);
        }
        for length in [0, MEMBERSHIP_SIZE - 1, MEMBERSHIP_SIZE + 1] {
            assert_eq!(membership_reply(STATUS_SUCCESS, length, info), None);
        }
        assert_eq!(
            membership_reply(STATUS_SUCCESS, MEMBERSHIP_SIZE, info),
            Some(0)
        );
    }
}
