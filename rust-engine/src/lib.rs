//! MTSeaX Virus Analysis Engine
//!
//! Core Rust engine for VirusTotal integration, risk analysis, and variant detection.

use std::os::raw::c_char;
use std::ffi::{CStr, CString};
use std::sync::{Arc, Mutex};
use once_cell::sync::Lazy;

pub mod models;
pub mod virustotal;
pub mod risk;
pub mod variant;
pub mod scanner;
pub mod crypto;
pub mod jni_bridge;

use models::*;
use virustotal::VirusTotalClient;
use risk::RiskAnalyzer;
use variant::VariantDetector;
use scanner::Scanner;
use jni_bridge::{EngineState, initialize_engine, compute_engine, get_engine_info, shutdown_engine};

/// Global engine state
static ENGINE: Lazy<Arc<Mutex<EngineState>>> = Lazy::new(|| Arc::new(Mutex::new(EngineState::new())));

/// Initialize the engine with configuration
#[no_mangle]
pub extern "C" fn mtseax_initialize(config_json: *const c_char) -> bool {
    let config_str = match cstr_to_string(config_json) {
        Some(s) => s,
        None => return false,
    };

    let config: EngineConfig = match serde_json::from_str(&config_str) {
        Ok(c) => c,
        Err(_) => return false,
    };

    let mut state = ENGINE.lock().unwrap();
    *state = EngineState::with_config(config);
    true
}

/// Execute a compute request
#[no_mangle]
pub extern "C" fn mtseax_compute(request_json: *const c_char) -> *mut c_char {
    let request_str = match cstr_to_string(request_json) {
        Some(s) => s,
        None => return string_to_cstr(r#"{"success":false,"message":"Invalid input"}"#.to_string()),
    };

    let request: ComputeRequest = match serde_json::from_str(&request_str) {
        Ok(r) => r,
        Err(_) => return string_to_cstr(r#"{"success":false,"message":"Invalid JSON"}"#.to_string()),
    };

    let state = ENGINE.lock().unwrap();
    let result = state.process_request(request);
    let result_json = serde_json::to_string(&result).unwrap_or_else(|_| r#"{"success":false,"message":"Serialization error"}"#.to_string());

    string_to_cstr(result_json)
}

/// Get engine information
#[no_mangle]
pub extern "C" fn mtseax_get_info() -> *mut c_char {
    let state = ENGINE.lock().unwrap();
    let info = state.get_info();
    let info_json = serde_json::to_string(&info).unwrap_or_else(|_| r#"{"status":"error"}"#.to_string());
    string_to_cstr(info_json)
}

/// Shutdown the engine
#[no_mangle]
pub extern "C" fn mtseax_shutdown() -> bool {
    let mut state = ENGINE.lock().unwrap();
    *state = EngineState::new();
    true
}

/// Free a string returned by the engine
#[no_mangle]
pub extern "C" fn mtseax_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)); }
    }
}

// Helper functions
fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr).to_str().ok().map(|s| s.to_string()) }
}

fn string_to_cstr(s: String) -> *mut c_char {
    CString::new(s).unwrap().into_raw()
}

// Re-export for JNI bridge
pub use jni_bridge::*;
