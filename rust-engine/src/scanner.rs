//! Scanner orchestration

use crate::models::*;
use crate::virustotal::{VirusTotalClient, VirusTotalError};
use crate::risk::RiskAnalyzer;
use crate::variant::VariantDetector;
use std::path::Path;
use tokio::fs;

pub struct Scanner {
    vt_client: VirusTotalClient,
    risk_analyzer: RiskAnalyzer,
    variant_detector: VariantDetector,
}

impl Scanner {
    pub fn new(config: &EngineConfig) -> Self {
        Self {
            vt_client: VirusTotalClient::new(config),
            risk_analyzer: RiskAnalyzer::new(),
            variant_detector: VariantDetector::new(),
        }
    }

    pub fn set_api_key(&mut self, api_key: String) {
        self.vt_client.set_api_key(api_key);
    }

    pub fn clear_api_key(&mut self) {
        self.vt_client.clear_api_key();
    }

    pub fn has_api_key(&self) -> bool {
        self.vt_client.has_api_key()
    }

    /// Scan a file and return full analysis
    pub async fn scan_file(
        &self,
        file_path: &str,
        progress_callback: impl FnMut(ScanProgress) + Send + 'static,
    ) -> Result<ScanResult, VirusTotalError> {
        let mut progress = progress_callback;

        progress(ScanProgress {
            phase: ScanPhase::Hashing,
            message: "Computing file hash...".to_string(),
            percent: Some(5),
            current_file: Some(file_path.to_string()),
            files_scanned: 0,
            total_files: 1,
        });

        // Get VirusTotal report
        let report = self.vt_client.scan_file(file_path, |phase, msg, pct| {
            progress(ScanProgress {
                phase: phase.clone(),
                message: msg.unwrap_or_default(),
                percent: pct,
                current_file: Some(file_path.to_string()),
                files_scanned: 0,
                total_files: 1,
            });
        }).await?;

        progress(ScanProgress {
            phase: ScanPhase::ComputingRisk,
            message: "Computing risk score...".to_string(),
            percent: Some(95),
            current_file: Some(file_path.to_string()),
            files_scanned: 1,
            total_files: 1,
        });

        // Compute risk
        let risk_score = self.risk_analyzer.analyze(&report);

        progress(ScanProgress {
            phase: ScanPhase::DetectingVariants,
            message: "Detecting variants...".to_string(),
            percent: Some(97),
            current_file: Some(file_path.to_string()),
            files_scanned: 1,
            total_files: 1,
        });

        // Detect variants
        let variant_analysis = self.variant_detector.detect(&report);

        progress(ScanProgress {
            phase: ScanPhase::Completed,
            message: "Scan completed".to_string(),
            percent: Some(100),
            current_file: Some(file_path.to_string()),
            files_scanned: 1,
            total_files: 1,
        });

        Ok(ScanResult {
            file_path: file_path.to_string(),
            file_hash: report.data.id.clone(),
            file_name: report.data.attributes.meaningful_name.clone(),
            file_size: report.data.attributes.size,
            file_type: report.data.attributes.type_description.clone(),
            verdict: risk_score.verdict.clone(),
            risk_score,
            variant_analysis,
            report: Some(report),
            timestamp: chrono::Utc::now(),
        })
    }

    /// Scan a URL and return full analysis
    pub async fn scan_url(
        &self,
        url: &str,
        progress_callback: impl FnMut(ScanProgress) + Send + 'static,
    ) -> Result<ScanResult, VirusTotalError> {
        let mut progress = progress_callback;

        progress(ScanProgress {
            phase: ScanPhase::Preparing,
            message: "Submitting URL...".to_string(),
            percent: Some(10),
            current_file: Some(url.to_string()),
            files_scanned: 0,
            total_files: 1,
        });

        let report = self.vt_client.scan_url(url, |phase, msg, pct| {
            progress(ScanProgress {
                phase: phase.clone(),
                message: msg.unwrap_or_default(),
                percent: pct,
                current_file: Some(url.to_string()),
                files_scanned: 0,
                total_files: 1,
            });
        }).await?;

        progress(ScanProgress {
            phase: ScanPhase::ComputingRisk,
            message: "Computing risk score...".to_string(),
            percent: Some(95),
            current_file: Some(url.to_string()),
            files_scanned: 1,
            total_files: 1,
        });

        let risk_score = self.risk_analyzer.analyze(&report);

        progress(ScanProgress {
            phase: ScanPhase::DetectingVariants,
            message: "Detecting variants...".to_string(),
            percent: Some(97),
            current_file: Some(url.to_string()),
            files_scanned: 1,
            total_files: 1,
        });

        let variant_analysis = self.variant_detector.detect(&report);

        progress(ScanProgress {
            phase: ScanPhase::Completed,
            message: "URL scan completed".to_string(),
            percent: Some(100),
            current_file: Some(url.to_string()),
            files_scanned: 1,
            total_files: 1,
        });

        Ok(ScanResult {
            file_path: url.to_string(),
            file_hash: report.data.id.clone(),
            file_name: report.data.attributes.url.clone(),
            file_size: 0,
            file_type: "URL".to_string(),
            verdict: risk_score.verdict.clone(),
            risk_score,
            variant_analysis,
            report: Some(report),
            timestamp: chrono::Utc::now(),
        })
    }

    /// Get report by hash
    pub async fn get_report(&self, hash: &str) -> Result<FileReportResponse, VirusTotalError> {
        self.vt_client.get_file_report(hash).await
    }

    /// Get URL report by URL ID
    pub async fn get_url_report(&self, url_id: &str) -> Result<FileReportResponse, VirusTotalError> {
        self.vt_client.get_url_report(url_id).await
    }

    /// Analyze risk from existing report
    pub fn analyze_risk(&self, report: &FileReportResponse) -> RiskScore {
        self.risk_analyzer.analyze(report)
    }

    /// Detect variants from existing report
    pub fn detect_variants(&self, report: &FileReportResponse) -> VariantAnalysis {
        self.variant_detector.detect(report)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub file_path: String,
    pub file_hash: String,
    pub file_name: String,
    pub file_size: u64,
    pub file_type: String,
    pub verdict: Verdict,
    pub risk_score: RiskScore,
    pub variant_analysis: VariantAnalysis,
    pub report: Option<FileReportResponse>,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

// Batch scanning for installed apps
impl Scanner {
    pub async fn scan_installed_apps(
        &self,
        apps: Vec<InstalledApp>,
        progress_callback: impl FnMut(ScanProgress) + Send + 'static,
    ) -> Vec<Result<ScanResult, VirusTotalError>> {
        let mut progress = progress_callback;
        let mut results = Vec::new();
        let total = apps.len() as u32;

        for (idx, app) in apps.into_iter().enumerate() {
            progress(ScanProgress {
                phase: ScanPhase::Preparing,
                message: format!("Scanning {} ({}/{})", app.app_name, idx + 1, total),
                percent: Some(((idx as f32 / total as f32) * 100.0) as u8),
                current_file: Some(app.app_name.clone()),
                files_scanned: idx as u32,
                total_files: total,
            });

            let result = self.scan_file(&app.apk_path, |p| {
                progress(ScanProgress {
                    phase: p.phase,
                    message: format!("{} - {}", app.app_name, p.message),
                    percent: Some((((idx as f32 + p.percent.unwrap_or(0) as f32 / 100.0) / total as f32) * 100.0) as u8),
                    current_file: p.current_file,
                    files_scanned: p.files_scanned,
                    total_files: p.total_files,
                });
            }).await;

            results.push(result);
        }

        progress(ScanProgress {
            phase: ScanPhase::Completed,
            message: format!("Batch scan completed: {}/{}", total, total),
            percent: Some(100),
            current_file: None,
            files_scanned: total,
            total_files: total,
        });

        results
    }
}

// Helper to get installed apps (would be called from Android side)
pub async fn get_installed_apps() -> Vec<InstalledApp> {
    // This is a placeholder - actual implementation would be on Android side via JNI
    // The Android app would query PackageManager and pass the list to Rust
    vec![]
}
