//! Risk Analysis Engine

use crate::models::*;

pub struct RiskAnalyzer;

impl RiskAnalyzer {
    pub fn new() -> Self {
        Self
    }

    /// Analyze a VirusTotal file report and compute risk score
    pub fn analyze(&self, report: &FileReportResponse) -> RiskScore {
        let mut factors = Vec::new();
        let mut breakdown = RiskBreakdown::default();

        // 1. Engine Detection (weight: 30%)
        let detection_factor = self.analyze_engine_detection(report);
        breakdown.engine_detection = detection_factor.contribution as u8;
        factors.push(detection_factor);

        // 2. Threat Classification (weight: 15%)
        let threat_factor = self.analyze_threat_classification(report);
        breakdown.threat_classification = threat_factor.contribution as u8;
        factors.push(threat_factor);

        // 3. Sandbox Behavior (weight: 15%)
        let sandbox_factor = self.analyze_sandbox_behavior(report);
        breakdown.sandbox_behavior = sandbox_factor.contribution as u8;
        factors.push(sandbox_factor);

        // 4. YARA Matches (weight: 10%)
        let yara_factor = self.analyze_yara_matches(report);
        breakdown.yara_matches = yara_factor.contribution as u8;
        factors.push(yara_factor);

        // 5. Sigma Matches (weight: 5%)
        let sigma_factor = self.analyze_sigma_matches(report);
        breakdown.sigma_matches = sigma_factor.contribution as u8;
        factors.push(sigma_factor);

        // 6. Community Votes (weight: 5%)
        let votes_factor = self.analyze_community_votes(report);
        breakdown.community_votes = votes_factor.contribution as u8;
        factors.push(votes_factor);

        // 7. Reputation (weight: 5%)
        let rep_factor = self.analyze_reputation(report);
        breakdown.reputation = rep_factor.contribution as u8;
        factors.push(rep_factor);

        // 8. Android Permissions (weight: 8%)
        let perm_factor = self.analyze_android_permissions(report);
        breakdown.android_permissions = perm_factor.contribution as u8;
        factors.push(perm_factor);

        // 9. Certificate Trust (weight: 3%)
        let cert_factor = self.analyze_certificate_trust(report);
        breakdown.certificate_trust = cert_factor.contribution as u8;
        factors.push(cert_factor);

        // 10. Code Obfuscation (weight: 2%)
        let obfus_factor = self.analyze_code_obfuscation(report);
        breakdown.code_obfuscation = obfus_factor.contribution as u8;
        factors.push(obfus_factor);

        // 11. Network Indicators (weight: 1%)
        let net_factor = self.analyze_network_indicators(report);
        breakdown.network_indicators = net_factor.contribution as u8;
        factors.push(net_factor);

        // 12. File Anomalies (weight: 1%)
        let anomaly_factor = self.analyze_file_anomalies(report);
        breakdown.file_anomalies = anomaly_factor.contribution as u8;
        factors.push(anomaly_factor);

        // Calculate overall score
        let overall = factors.iter().map(|f| f.contribution).sum::<f32>().min(100.0) as u8;

        // Determine verdict
        let detection_ratio = report.get_detection_ratio();
        let total = report.data.attributes.last_analysis_stats.total();
        let verdict = Verdict::from_detection_ratio(detection_ratio, total);

        // Confidence based on number of engines and consistency
        let confidence = self.calculate_confidence(report, &factors);

        RiskScore {
            overall,
            detection_ratio,
            confidence,
            verdict,
            factors,
            breakdown,
        }
    }

    fn analyze_engine_detection(&self, report: &FileReportResponse) -> RiskFactor {
        let stats = &report.data.attributes.last_analysis_stats;
        let total = stats.total() as f32;
        let malicious = stats.malicious as f32;
        let suspicious = stats.suspicious as f32;

        if total == 0.0 {
            return RiskFactor {
                category: RiskCategory::EngineDetection,
                weight: 0.30,
                value: 0.0,
                contribution: 0.0,
                description: "No engine results available".to_string(),
            };
        }

        let detection_ratio = (malicious + suspicious) / total;
        let value = detection_ratio * 100.0;
        let contribution = value * 0.30;

        let description = format!(
            "{}/{} engines flagged as malicious/suspicious ({:.1}%)",
            stats.malicious + stats.suspicious,
            stats.total(),
            detection_ratio * 100.0
        );

        RiskFactor {
            category: RiskCategory::EngineDetection,
            weight: 0.30,
            value,
            contribution: contribution.min(30.0),
            description,
        }
    }

    fn analyze_threat_classification(&self, report: &FileReportResponse) -> RiskFactor {
        let mut value: f32 = 0.0;
        let mut details = Vec::new();

        if let Some(classification) = &report.data.attributes.popular_threat_classification {
            if !classification.suggested_threat_label.is_empty() {
                value += 30.0;
                details.push(format!("Label: {}", classification.suggested_threat_label));
            }
            if !classification.popular_threat_name.is_empty() {
                value += 25.0;
                details.push(format!("Names: {}", classification.popular_threat_name.join(", ")));
            }
            if !classification.popular_threat_category.is_empty() {
                value += 20.0;
                details.push(format!("Categories: {}", classification.popular_threat_category.join(", ")));
            }
        }

        let contribution = (value * 0.15).min(15.0);
        let description = if details.is_empty() {
            "No threat classification available".to_string()
        } else {
            details.join("; ")
        };

        RiskFactor {
            category: RiskCategory::ThreatClassification,
            weight: 0.15,
            value: value.min(100.0),
            contribution,
            description,
        }
    }

    fn analyze_sandbox_behavior(&self, report: &FileReportResponse) -> RiskFactor {
        let verdicts = &report.data.attributes.sandbox_verdicts;
        if verdicts.is_empty() {
            return RiskFactor {
                category: RiskCategory::SandboxBehavior,
                weight: 0.15,
                value: 0.0,
                contribution: 0.0,
                description: "No sandbox verdicts available".to_string(),
            };
        }

        let malicious_count = verdicts.iter().filter(|v| v.category == "malicious").count();
        let suspicious_count = verdicts.iter().filter(|v| v.category == "suspicious").count();
        let total = verdicts.len();

        let value = if total > 0 {
            ((malicious_count as f32 * 1.0 + suspicious_count as f32 * 0.5) / total as f32) * 100.0
        } else { 0.0 };

        let contribution = (value * 0.15).min(15.0);

        let description = format!(
            "{}/{} sandboxes malicious, {}/{} suspicious",
            malicious_count, total, suspicious_count, total
        );

        RiskFactor {
            category: RiskCategory::SandboxBehavior,
            weight: 0.15,
            value: value.min(100.0),
            contribution,
            description,
        }
    }

    fn analyze_yara_matches(&self, report: &FileReportResponse) -> RiskFactor {
        let yara_results = &report.data.attributes.crowdsourced_yara_results;
        if yara_results.is_empty() {
            return RiskFactor {
                category: RiskCategory::YaraMatches,
                weight: 0.10,
                value: 0.0,
                contribution: 0.0,
                description: "No YARA matches".to_string(),
            };
        }

        let unique_rules: std::collections::HashSet<_> = yara_results.iter().map(|r| &r.rule_name).collect();
        let count = unique_rules.len();

        // Cap at 20 rules for max score
        let value = (count as f32 / 20.0 * 100.0).min(100.0);
        let contribution = (value * 0.10).min(10.0);

        let rule_names: Vec<_> = unique_rules.into_iter().take(5).cloned().collect();
        let description = format!(
            "{} unique YARA rule(s) matched: {}",
            count,
            rule_names.join(", ")
        );

        RiskFactor {
            category: RiskCategory::YaraMatches,
            weight: 0.10,
            value,
            contribution,
            description,
        }
    }

    fn analyze_sigma_matches(&self, report: &FileReportResponse) -> RiskFactor {
        let sigma_stats = &report.data.attributes.sigma_analysis_stats;
        if sigma_stats.is_empty() {
            return RiskFactor {
                category: RiskCategory::SigmaMatches,
                weight: 0.05,
                value: 0.0,
                contribution: 0.0,
                description: "No Sigma rule matches".to_string(),
            };
        }

        let total_matches: u32 = sigma_stats.values().sum();
        let value = ((total_matches as f32 / 50.0) * 100.0).min(100.0);
        let contribution = (value * 0.05).min(5.0);

        let description = format!("{} Sigma rule match(es) across {} rule(s)", total_matches, sigma_stats.len());

        RiskFactor {
            category: RiskCategory::SigmaMatches,
            weight: 0.05,
            value,
            contribution,
            description,
        }
    }

    fn analyze_community_votes(&self, report: &FileReportResponse) -> RiskFactor {
        let votes = &report.data.attributes.total_votes;
        let total = votes.harmless + votes.malicious;

        if total == 0 {
            return RiskFactor {
                category: RiskCategory::CommunityVotes,
                weight: 0.05,
                value: 0.0,
                contribution: 0.0,
                description: "No community votes".to_string(),
            };
        }

        let malicious_ratio = votes.malicious as f32 / total as f32;
        let value = malicious_ratio * 100.0;
        let contribution = (value * 0.05).min(5.0);

        let description = format!(
            "Community: {} malicious / {} harmless votes",
            votes.malicious, votes.harmless
        );

        RiskFactor {
            category: RiskCategory::CommunityVotes,
            weight: 0.05,
            value,
            contribution,
            description,
        }
    }

    fn analyze_reputation(&self, report: &FileReportResponse) -> RiskFactor {
        let reputation = report.data.attributes.reputation;

        // Reputation ranges from negative (bad) to positive (good)
        // Normalize to 0-100 where 0 = very bad, 100 = very good
        // We invert for risk (high risk = low reputation)
        let value = if reputation <= -100 {
            100.0
        } else if reputation >= 100 {
            0.0
        } else {
            50.0 - (reputation as f32 * 0.5)
        }.clamp(0.0, 100.0);

        let contribution = (value * 0.05).min(5.0);

        let description = format!("Reputation score: {}", reputation);

        RiskFactor {
            category: RiskCategory::Reputation,
            weight: 0.05,
            value,
            contribution,
            description,
        }
    }

    fn analyze_android_permissions(&self, report: &FileReportResponse) -> RiskFactor {
        let androguard = match &report.data.attributes.androguard {
            Some(a) => a,
            None => return RiskFactor {
                category: RiskCategory::AndroidPermissions,
                weight: 0.08,
                value: 0.0,
                contribution: 0.0,
                description: "Not an Android file or Androguard data unavailable".to_string(),
            },
        };

        let permissions = &androguard.permissions;
        if permissions.is_empty() {
            return RiskFactor {
                category: RiskCategory::AndroidPermissions,
                weight: 0.08,
                value: 0.0,
                contribution: 0.0,
                description: "No permissions found".to_string(),
            };
        }

        // Dangerous permissions list
        let dangerous_perms = [
            "android.permission.READ_SMS", "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
            "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
            "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_DEVICE_ADMIN",
            "android.permission.BIND_VPN_SERVICE",
        ];

        let dangerous_count = permissions.keys()
            .filter(|p| dangerous_perms.contains(&p.as_str()))
            .count();

        let total_perms = permissions.len();
        let ratio = dangerous_count as f32 / total_perms as f32;

        let value = (ratio * 100.0).min(100.0);
        let contribution = (value * 0.08).min(8.0);

        let description = format!(
            "{}/{} dangerous permissions ({:.0}%)",
            dangerous_count, total_perms, ratio * 100.0
        );

        RiskFactor {
            category: RiskCategory::AndroidPermissions,
            weight: 0.08,
            value,
            contribution,
            description,
        }
    }

    fn analyze_certificate_trust(&self, report: &FileReportResponse) -> RiskFactor {
        let androguard = match &report.data.attributes.androguard {
            Some(a) => a,
            None => return RiskFactor {
                category: RiskCategory::CertificateTrust,
                weight: 0.03,
                value: 0.0,
                contribution: 0.0,
                description: "No certificate data".to_string(),
            },
        };

        let cert = match &androguard.certificate {
            Some(c) => c,
            None => return RiskFactor {
                category: RiskCategory::CertificateTrust,
                weight: 0.03,
                value: 50.0,
                contribution: 1.5,
                description: "No certificate info".to_string(),
            },
        };

        let mut risk_score: f32 = 0.0;
        let mut reasons = Vec::new();

        // Check for debug certificate
        if cert.subject.to_lowercase().contains("debug") || cert.issuer.to_lowercase().contains("debug") {
            risk_score += 40.0;
            reasons.push("Debug certificate");
        }

        // Check for self-signed
        if cert.subject == cert.issuer {
            risk_score += 30.0;
            reasons.push("Self-signed");
        }

        // Check validity period (very long = suspicious)
        // This is a simplified check
        if cert.valid_to.is_empty() || cert.valid_from.is_empty() {
            risk_score += 10.0;
            reasons.push("Invalid validity dates");
        }

        let value = risk_score.min(100.0);
        let contribution = (value * 0.03).min(3.0);

        let description = if reasons.is_empty() {
            "Certificate appears valid".to_string()
        } else {
            format!("Certificate issues: {}", reasons.join(", "))
        };

        RiskFactor {
            category: RiskCategory::CertificateTrust,
            weight: 0.03,
            value,
            contribution,
            description,
        }
    }

    fn analyze_code_obfuscation(&self, report: &FileReportResponse) -> RiskFactor {
        let androguard = match &report.data.attributes.androguard {
            Some(a) => a,
            None => return RiskFactor {
                category: RiskCategory::CodeObfuscation,
                weight: 0.02,
                value: 0.0,
                contribution: 0.0,
                description: "No code analysis data".to_string(),
            },
        };

        let mut risk_score: f32 = 0.0;
        let mut reasons = Vec::new();

        // Check for very few activities/services (could indicate obfuscation)
        let total_components = androguard.activities.len() + androguard.services.len() + androguard.receivers.len() + androguard.providers.len();
        if total_components == 0 {
            risk_score += 20.0;
            reasons.push("No app components found");
        }

        // Check risk indicators
        let risk_indicators = &androguard.risk_indicator;
        if let Some(val) = risk_indicators.get("obfuscated") {
            if val.as_bool().unwrap_or(false) {
                risk_score += 50.0;
                reasons.push("Code obfuscation detected");
            }
        }

        if let Some(val) = risk_indicators.get("packed") {
            if val.as_bool().unwrap_or(false) {
                risk_score += 30.0;
                reasons.push("Packed binary");
            }
        }

        let value = risk_score.min(100.0);
        let contribution = (value * 0.02).min(2.0);

        let description = if reasons.is_empty() {
            "No obvious obfuscation indicators".to_string()
        } else {
            reasons.join(", ")
        };

        RiskFactor {
            category: RiskCategory::CodeObfuscation,
            weight: 0.02,
            value,
            contribution,
            description,
        }
    }

    fn analyze_network_indicators(&self, report: &FileReportResponse) -> RiskFactor {
        let mut risk_score: f32 = 0.0;
        let mut reasons = Vec::new();

        // Check for network-related YARA rules
        let yara_results = &report.data.attributes.crowdsourced_yara_results;
        let network_yara = yara_results.iter()
            .filter(|r| r.rule_name.to_lowercase().contains("network") || r.rule_name.to_lowercase().contains("c2") || r.rule_name.to_lowercase().contains("c&c"))
            .count();

        if network_yara > 0 {
            risk_score += 40.0;
            reasons.push(format!("{} network/C2 YARA rules", network_yara));
        }

        // Check sandbox verdicts for network behavior
        for verdict in &report.data.attributes.sandbox_verdicts {
            for classification in &verdict.malware_classification {
                if classification.to_lowercase().contains("trojan") || classification.to_lowercase().contains("backdoor") || classification.to_lowercase().contains("bot") {
                    risk_score += 20.0;
                    reasons.push(format!("Sandbox: {}", classification));
                }
            }
        }

        let value = risk_score.min(100.0);
        let contribution = (value * 0.01).min(1.0);

        let description = if reasons.is_empty() {
            "No suspicious network indicators".to_string()
        } else {
            reasons.join("; ")
        };

        RiskFactor {
            category: RiskCategory::NetworkIndicators,
            weight: 0.01,
            value,
            contribution,
            description,
        }
    }

    fn analyze_file_anomalies(&self, report: &FileReportResponse) -> RiskFactor {
        let mut risk_score: f32 = 0.0;
        let mut reasons = Vec::new();

        // Check file type mismatch
        let magic = &report.data.attributes.magic;
        let type_desc = &report.data.attributes.type_description;
        if !magic.is_empty() && !type_desc.is_empty() && !magic.contains(&type_desc.split('/').next().unwrap_or("")) {
            risk_score += 20.0;
            reasons.push("File type mismatch");
        }

        // Check for embedded files (multiple hashes in names)
        if report.data.attributes.names.len() > 5 {
            risk_score += 15.0;
            reasons.push("Many embedded filenames");
        }

        // Check size anomaly (very small or very large for type)
        let size = report.data.attributes.size;
        if size > 0 && size < 1000 && type_desc.contains("executable") {
            risk_score += 25.0;
            reasons.push("Suspiciously small executable");
        }

        let value = risk_score.min(100.0);
        let contribution = (value * 0.01).min(1.0);

        let description = if reasons.is_empty() {
            "No file anomalies detected".to_string()
        } else {
            reasons.join(", ")
        };

        RiskFactor {
            category: RiskCategory::FileAnomalies,
            weight: 0.01,
            value,
            contribution,
            description,
        }
    }

    fn calculate_confidence(&self, report: &FileReportResponse, factors: &[RiskFactor]) -> f32 {
        let stats = &report.data.attributes.last_analysis_stats;
        let total_engines = stats.total();

        // Base confidence on number of engines
        let engine_confidence = if total_engines >= 50 { 1.0 } else { total_engines as f32 / 50.0 };

        // Consistency: how many factors agree
        let high_factors = factors.iter().filter(|f| f.value > 50.0).count();
        let consistency = (high_factors as f32 / factors.len() as f32).min(1.0);

        // Data completeness
        let has_androguard = report.data.attributes.androguard.is_some();
        let has_sandbox = !report.data.attributes.sandbox_verdicts.is_empty();
        let has_yara = !report.data.attributes.crowdsourced_yara_results.is_empty();
        let completeness = [has_androguard, has_sandbox, has_yara].iter().filter(|&&x| x).count() as f32 / 3.0;

        (engine_confidence * 0.5 + consistency * 0.3 + completeness * 0.2).min(1.0)
    }
}

impl Default for RiskBreakdown {
    fn default() -> Self {
        Self {
            engine_detection: 0,
            threat_classification: 0,
            sandbox_behavior: 0,
            yara_matches: 0,
            sigma_matches: 0,
            community_votes: 0,
            reputation: 0,
            android_permissions: 0,
            certificate_trust: 0,
            code_obfuscation: 0,
            network_indicators: 0,
            file_anomalies: 0,
        }
    }
}
