use pyo3::prelude::*;
use serde::Deserialize;
use sha1::{Sha1, Digest};

#[pyclass]
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[pyclass]
#[derive(Debug, Clone)]
pub struct Issue {
    #[pyo3(get)]
    pub rule_id: String,
    #[pyo3(get)]
    pub description: String,
    #[pyo3(get)]
    pub file_path: String,
    #[pyo3(get)]
    pub line_number: usize,
    #[pyo3(get)]
    pub code: String,
    #[pyo3(get)]
    pub severity: Severity,
    #[pyo3(get)]
    pub confidence: String,
    #[pyo3(get)]
    pub remediation: String,
    /// CWE identifier inherited from the rule (e.g. "CWE-502"). Used for
    /// cross-rule dedup and downstream SARIF/JSON output.
    #[pyo3(get)]
    pub cwe: Option<String>,

    // ── Dynamic-verification routing metadata ────────────────────────────────
    // These fields are empty for findings that are not reachable from a web
    // entry point. When populated, they let the dynamic verifier build a
    // concrete HTTP request that drives attacker input to this sink.
    /// HTTP methods the enclosing handler accepts, e.g. ["GET", "POST"].
    /// Empty when the sink is not inside a recognized route handler.
    #[pyo3(get)]
    pub route_methods: Vec<String>,
    /// Route path template of the enclosing handler, e.g. "/user/<name>" or
    /// "/items/{item_id}". None when no route decorator was found.
    #[pyo3(get)]
    pub route_path: Option<String>,
    /// Which framework the route was recognized as ("flask", "fastapi", ...).
    #[pyo3(get)]
    pub route_framework: Option<String>,
    /// Names of the handler parameters that carry attacker-controlled input
    /// (path/query parameters bound by the framework). Candidate injection points.
    #[pyo3(get)]
    pub entry_params: Vec<String>,
    /// Line of the enclosing handler's `def`, so the verifier can re-read it.
    #[pyo3(get)]
    pub handler_line: Option<usize>,
}

// This new block exposes methods to Python
#[pymethods]
impl Issue {
    #[new] // This is the constructor exposed to Python
    #[pyo3(signature = (rule_id, description, file_path, line_number, code, severity, confidence, remediation, cwe=None))]
    pub fn new(
        rule_id: String,
        description: String,
        file_path: String,
        line_number: usize,
        code: String,
        severity: Severity,
        confidence: String,
        remediation: String,
        cwe: Option<String>,
    ) -> Self {
        Self {
            rule_id,
            description,
            file_path,
            line_number,
            code: code.trim().to_string(),
            severity,
            confidence,
            remediation,
            cwe,
            route_methods: Vec::new(),
            route_path: None,
            route_framework: None,
            entry_params: Vec::new(),
            handler_line: None,
        }
    }

    /// Creates a unique, stable fingerprint for an issue.
    pub fn get_fingerprint(&self) -> String {
        let unique_string = format!(
            "{}|{}|{}|{}",
            self.rule_id, self.file_path, self.line_number, self.code.trim()
        );

        let mut hasher = Sha1::new();
        hasher.update(unique_string.as_bytes());
        let result = hasher.finalize();
        
        format!("{:x}", result)
    }
}