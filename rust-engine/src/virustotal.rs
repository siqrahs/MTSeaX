//! VirusTotal API client

use reqwest::{Client, ClientBuilder, multipart, header::{HeaderMap, HeaderValue, CONTENT_TYPE}};
use std::time::Duration;
use std::collections::HashMap;
use tokio::time::{sleep, timeout};
use chrono::Utc;
use uuid::Uuid;
use hex;

use crate::models::*;
use crate::crypto::ApiKeyManager;

#[derive(Debug, thiserror::Error)]
pub enum VirusTotalError {
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("API error: {code} - {message}")]
    Api { code: String, message: String },
    #[error("Rate limited: retry after {seconds} seconds")]
    RateLimited { seconds: u64 },
    #[error("Timeout")]
    Timeout,
    #[error("Invalid response: {0}")]
    InvalidResponse(String),
    #[error("File too large: {size} bytes (max {max})")]
    FileTooLarge { size: u64, max: u64 },
    #[error("No API key configured")]
    NoApiKey,
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub struct VirusTotalClient {
    client: Client,
    api_key: Option<String>,
    base_url: String,
    timeout: Duration,
    max_file_size: u64,
    key_manager: ApiKeyManager,
}

impl VirusTotalClient {
    pub fn new(config: &EngineConfig) -> Self {
        let client = ClientBuilder::new()
            .timeout(Duration::from_secs(config.timeout_seconds))
            .gzip(true)
            .build()
            .expect("Failed to create HTTP client");

        Self {
            client,
            api_key: config.virus_total_api_key.clone(),
            base_url: config.api_base_url.clone().unwrap_or_else(|| "https://www.virustotal.com/api/v3".to_string()),
            timeout: Duration::from_secs(config.timeout_seconds),
            max_file_size: config.max_file_size_mb * 1024 * 1024,
            key_manager: ApiKeyManager::new(),
        }
    }

    pub fn set_api_key(&mut self, api_key: String) {
        self.api_key = Some(api_key.clone());
        let _ = self.key_manager.store_key(&api_key);
    }

    pub fn clear_api_key(&mut self) {
        self.api_key = None;
        let _ = self.key_manager.clear_key();
    }

    pub fn has_api_key(&self) -> bool {
        self.api_key.is_some()
    }

    fn get_headers(&self) -> Result<HeaderMap, VirusTotalError> {
        let api_key = self.api_key.as_ref().ok_or(VirusTotalError::NoApiKey)?;
        let mut headers = HeaderMap::new();
        headers.insert("x-apikey", HeaderValue::from_str(api_key).map_err(|e| VirusTotalError::InvalidResponse(e.to_string()))?);
        headers.insert("User-Agent", HeaderValue::from_static("MTSeaX/1.0"));
        Ok(headers)
    }

    fn check_rate_limit(&self, response: &reqwest::Response) -> Result<(), VirusTotalError> {
        if response.status() == 429 {
            let retry_after = response.headers()
                .get("Retry-After")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(60);
            return Err(VirusTotalError::RateLimited { seconds: retry_after.min(120) });
        }
        Ok(())
    }

    // ========================================================================
    // File Operations
    // ========================================================================

    pub async fn get_file_report(&self, file_hash: &str) -> Result<FileReportResponse, VirusTotalError> {
        let url = format!("{}/files/{}", self.base_url, file_hash);
        let headers = self.get_headers()?;

        let response = self.client.get(&url).headers(headers).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let report: FileReportResponse = response.json().await?;
        Ok(report)
    }

    pub async fn upload_file(&self, file_path: &str) -> Result<FileUploadResponse, VirusTotalError> {
        let file_size = std::fs::metadata(file_path)?.len();
        if file_size > self.max_file_size {
            return Err(VirusTotalError::FileTooLarge { size: file_size, max: self.max_file_size });
        }

        let file_bytes = tokio::fs::read(file_path).await?;
        let file_name = std::path::Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");

        let part = multipart::Part::bytes(file_bytes)
            .file_name(file_name.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| VirusTotalError::InvalidResponse(e.to_string()))?;

        let form = multipart::Form::new().part("file", part);
        let headers = self.get_headers()?;

        let url = format!("{}/files", self.base_url);
        let response = self.client.post(&url).headers(headers).multipart(form).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let upload_response: FileUploadResponse = response.json().await?;
        Ok(upload_response)
    }

    pub async fn get_upload_url(&self) -> Result<UploadUrlResponse, VirusTotalError> {
        let url = format!("{}/files/upload_url", self.base_url);
        let headers = self.get_headers()?;

        let response = self.client.get(&url).headers(headers).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let upload_url: UploadUrlResponse = response.json().await?;
        Ok(upload_url)
    }

    pub async fn upload_file_to_url(&self, upload_url: &str, file_path: &str) -> Result<FileUploadResponse, VirusTotalError> {
        let file_size = std::fs::metadata(file_path)?.len();
        if file_size > self.max_file_size {
            return Err(VirusTotalError::FileTooLarge { size: file_size, max: self.max_file_size });
        }

        let file_bytes = tokio::fs::read(file_path).await?;
        let file_name = std::path::Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");

        let part = multipart::Part::bytes(file_bytes)
            .file_name(file_name.to_string())
            .mime_str("application/octet-stream")
            .map_err(|e| VirusTotalError::InvalidResponse(e.to_string()))?;

        let form = multipart::Form::new().part("file", part);
        let headers = self.get_headers()?;

        let response = self.client.post(upload_url).headers(headers).multipart(form).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let upload_response: FileUploadResponse = response.json().await?;
        Ok(upload_response)
    }

    // ========================================================================
    // URL Operations
    // ========================================================================

    pub async fn submit_url(&self, url: &str) -> Result<UrlSubmitResponse, VirusTotalError> {
        let api_url = format!("{}/urls", self.base_url);
        let headers = self.get_headers()?;

        let mut form = HashMap::new();
        form.insert("url", url);

        let response = self.client.post(&api_url).headers(headers).form(&form).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let submit_response: UrlSubmitResponse = response.json().await?;
        Ok(submit_response)
    }

    pub async fn get_url_report(&self, url_id: &str) -> Result<FileReportResponse, VirusTotalError> {
        let url = format!("{}/urls/{}", self.base_url, url_id);
        let headers = self.get_headers()?;

        let response = self.client.get(&url).headers(headers).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let report: FileReportResponse = response.json().await?;
        Ok(report)
    }

    // ========================================================================
    // Analysis Polling
    // ========================================================================

    pub async fn get_analysis_report(&self, analysis_id: &str) -> Result<AnalysisResponse, VirusTotalError> {
        let url = format!("{}/analyses/{}", self.base_url, analysis_id);
        let headers = self.get_headers()?;

        let response = self.client.get(&url).headers(headers).send().await?;
        self.check_rate_limit(&response)?;

        if !response.status().is_success() {
            let error: VirusTotalError = response.json().await?;
            return Err(error);
        }

        let analysis: AnalysisResponse = response.json().await?;
        Ok(analysis)
    }

    pub async fn poll_analysis(
        &self,
        analysis_id: &str,
        mut on_progress: impl FnMut(ScanPhase, Option<String>, Option<u8>),
        timeout_secs: u64,
    ) -> Result<AnalysisResponse, VirusTotalError> {
        let start = std::time::Instant::now();
        let mut delay = 15_000; // 15 seconds initial
        const MAX_DELAY: u64 = 75_000; // 75 seconds max
        const FACTOR: f64 = 1.5;

        on_progress(ScanPhase::Analyzing, Some("Analysis queued".to_string()), Some(10));

        loop {
            if start.elapsed().as_secs() > timeout_secs {
                return Err(VirusTotalError::Timeout);
            }

            let analysis = self.get_analysis_report(analysis_id).await?;

            match analysis.data.attributes.status.as_str() {
                "completed" => {
                    on_progress(ScanPhase::Analyzing, Some("Analysis completed".to_string()), Some(90));
                    return Ok(analysis);
                }
                "in-progress" | "queued" => {
                    let elapsed = start.elapsed().as_secs();
                    let percent = 10 + ((elapsed as f32 / timeout_secs as f32) * 80.0) as u8;
                    on_progress(ScanPhase::Polling, Some(format!("Analyzing... ({}s)", elapsed)), Some(percent.min(89)));
                    sleep(Duration::from_millis(delay)).await;
                    delay = ((delay as f64) * FACTOR).min(MAX_DELAY as f64) as u64;
                }
                _ => {
                    return Err(VirusTotalError::Api {
                        code: "UNKNOWN_STATUS".to_string(),
                        message: format!("Unknown analysis status: {}", analysis.data.attributes.status),
                    });
                }
            }
        }
    }

    // ========================================================================
    // Report Population (wait for engines to populate results)
    // ========================================================================

    pub async fn fetch_populated_report(
        &self,
        id: &str,
        is_url: bool,
        mut on_progress: impl FnMut(ScanPhase, Option<String>, Option<u8>),
    ) -> Result<FileReportResponse, VirusTotalError> {
        let mut last_report = if is_url {
            self.get_url_report(id).await?
        } else {
            self.get_file_report(id).await?
        };

        const POPULATE_RETRIES: u32 = 5;
        let mut delay = 5_000; // 5 seconds
        const MAX_POPULATE_DELAY: u64 = 30_000;
        const POPULATE_FACTOR: f64 = 1.8;

        on_progress(ScanPhase::FetchingReport, Some("Waiting for engine results...".to_string()), Some(90));

        for attempt in 0..POPULATE_RETRIES {
            if last_report.is_populated() {
                return Ok(last_report);
            }

            on_progress(
                ScanPhase::FetchingReport,
                Some(format!("Engines still analyzing... (attempt {}/{})", attempt + 1, POPULATE_RETRIES)),
                Some(90 + (attempt as u8 * 2).min(8)),
            );

            sleep(Duration::from_millis(delay)).await;
            delay = ((delay as f64) * POPULATE_FACTOR).min(MAX_POPULATE_DELAY as f64) as u64;

            last_report = if is_url {
                self.get_url_report(id).await?
            } else {
                self.get_file_report(id).await?
            };
        }

        if last_report.is_populated() {
            Ok(last_report)
        } else {
            Err(VirusTotalError::Api {
                code: "UNPOPULATED".to_string(),
                message: "VirusTotal is still analyzing this item. Please try again later.".to_string(),
            })
        }
    }

    // ========================================================================
    // High-level scan operations
    // ========================================================================

    pub async fn scan_file(
        &self,
        file_path: &str,
        mut on_progress: impl FnMut(ScanPhase, Option<String>, Option<u8>),
    ) -> Result<FileReportResponse, VirusTotalError> {
        let file_size = std::fs::metadata(file_path)?.len();

        on_progress(ScanPhase::Hashing, Some("Computing SHA-256...".to_string()), Some(5));

        // Check if we already have a report for this hash
        let hash = self.compute_sha256(file_path).await?;
        on_progress(ScanPhase::Hashing, Some(format!("Hash: {}", hash)), Some(10));

        // Try to get existing report first
        if let Ok(report) = self.get_file_report(&hash).await {
            if report.is_populated() {
                on_progress(ScanPhase::Completed, Some("Found existing report".to_string()), Some(100));
                return Ok(report);
            }
        }

        on_progress(ScanPhase::Uploading, Some("Uploading file...".to_string()), Some(20));

        // Upload file
        let upload_response = if file_size <= 32 * 1024 * 1024 {
            // Direct upload for files <= 32MB
            self.upload_file(file_path).await?
        } else {
            // Large file: get upload URL first
            let upload_url = self.get_upload_url().await?;
            self.upload_file_to_url(&upload_url.data, file_path).await?
        };

        let analysis_id = upload_response.data.id;

        on_progress(ScanPhase::Polling, Some("File uploaded, waiting for analysis...".to_string()), Some(30));

        // Poll analysis
        let _analysis = self.poll_analysis(&analysis_id, &mut on_progress, 360).await?;

        // Fetch populated report
        let report = self.fetch_populated_report(&hash, false, &mut on_progress).await?;

        on_progress(ScanPhase::Completed, Some("Scan completed".to_string()), Some(100));

        Ok(report)
    }

    pub async fn scan_url(
        &self,
        url: &str,
        mut on_progress: impl FnMut(ScanPhase, Option<String>, Option<u8>),
    ) -> Result<FileReportResponse, VirusTotalError> {
        on_progress(ScanPhase::Preparing, Some("Submitting URL...".to_string()), Some(10));

        let submit_response = self.submit_url(url).await?;
        let analysis_id = submit_response.data.id;

        // Get URL ID for later report fetching
        let url_id = submit_response.data.id.clone();

        on_progress(ScanPhase::Polling, Some("URL submitted, waiting for analysis...".to_string()), Some(30));

        // Poll analysis
        let _analysis = self.poll_analysis(&analysis_id, &mut on_progress, 360).await?;

        // Fetch populated report
        let report = self.fetch_populated_report(&url_id, true, &mut on_progress).await?;

        on_progress(ScanPhase::Completed, Some("URL scan completed".to_string()), Some(100));

        Ok(report)
    }

    async fn compute_sha256(&self, file_path: &str) -> Result<String, VirusTotalError> {
        use sha2::{Sha256, Digest};
        use tokio::fs::File;
        use tokio::io::AsyncReadExt;

        let mut file = File::open(file_path).await?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 8192];

        loop {
            let n = file.read(&mut buffer).await?;
            if n == 0 { break; }
            hasher.update(&buffer[..n]);
        }

        let result = hasher.finalize();
        Ok(hex::encode(result))
    }
}
