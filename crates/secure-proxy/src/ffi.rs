//! C ABI, so the proxy can run inside a process written in another language. See
//! `include/secure_proxy.h`. Only pointers, integers and C strings cross the boundary, and
//! panics are caught, because unwinding into foreign code aborts the host.
use std::{
    ffi::{CStr, c_char, c_int},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

use tokio::runtime::{Builder, Runtime};

use crate::{Config, Error, Proxy};

/// Opaque to callers.
pub struct SecureProxy {
    runtime: Runtime,
    port: u16,
}

fn start(json: &CStr) -> Result<SecureProxy, Error> {
    let config: Config = serde_json::from_slice(json.to_bytes())?;
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let proxy = runtime.block_on(Proxy::bind(config))?;
    let port = proxy.local_addr()?.port();
    runtime.spawn(proxy.run());
    Ok(SecureProxy { runtime, port })
}

/// Starts a proxy from a JSON configuration. Returns null on failure and writes the reason to
/// `error` (truncated to `error_len`, always NUL-terminated).
///
/// # Safety
/// `config_json` must be null or a NUL-terminated string. `error` must be null or point to
/// `error_len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn secure_proxy_start(
    config_json: *const c_char,
    error: *mut c_char,
    error_len: usize,
) -> *mut SecureProxy {
    let result = catch_unwind(|| {
        if config_json.is_null() {
            return Err("config_json is null".into());
        }
        // SAFETY: not null, and the caller promises it is NUL-terminated.
        start(unsafe { CStr::from_ptr(config_json) })
    });
    let message = match result {
        Ok(Ok(proxy)) => return Box::into_raw(Box::new(proxy)),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "internal panic".to_owned(),
    };
    if !error.is_null() && error_len > 0 {
        let length = message.len().min(error_len - 1);
        // SAFETY: the caller promises `error_len` writable bytes; `length + 1 <= error_len`.
        unsafe {
            ptr::copy_nonoverlapping(message.as_ptr().cast(), error, length);
            *error.add(length) = 0;
        }
    }
    ptr::null_mut()
}

/// The port the proxy listens on (useful with port 0), or -1 for null.
///
/// # Safety
/// `proxy` must be null or a live pointer from [`secure_proxy_start`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn secure_proxy_port(proxy: *const SecureProxy) -> c_int {
    // SAFETY: guaranteed by the caller.
    unsafe { proxy.as_ref() }.map_or(-1, |proxy| proxy.port.into())
}

/// Closes every connection and frees the proxy. Null is ignored.
///
/// # Safety
/// `proxy` must be null or a pointer from [`secure_proxy_start`] that has not been stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn secure_proxy_stop(proxy: *mut SecureProxy) {
    if !proxy.is_null() {
        // SAFETY: created by `Box::into_raw` and, per the contract, not freed yet.
        let proxy = unsafe { Box::from_raw(proxy) };
        let _ = catch_unwind(AssertUnwindSafe(|| proxy.runtime.shutdown_background()));
    }
}
