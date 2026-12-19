pub(super) fn enabled_by_default() -> bool {
    true
}

pub(super) fn default_environment() -> String {
    "development".into()
}

pub(super) fn default_max_connections() -> u32 {
    10
}

pub(super) fn default_acquire_timeout_seconds() -> u64 {
    30
}

pub(super) fn default_service_timeout_seconds() -> u64 {
    10
}

pub(super) fn default_service_request_bytes() -> usize {
    1024 * 1024
}

pub(super) fn default_service_response_bytes() -> usize {
    1024 * 1024
}

pub(super) fn default_service_max_in_flight() -> usize {
    64
}
