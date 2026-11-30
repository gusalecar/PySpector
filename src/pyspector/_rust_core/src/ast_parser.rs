use serde::Deserialize;
use std::collections::HashMap;

fn neg_one() -> isize {
    -1
}

#[derive(Debug, Deserialize, Clone)]
pub struct AstNode {
    pub node_type: String,
    pub lineno: isize,
    pub col_offset: isize,
    /// Last line of this node (py3.8+ `end_lineno`); -1 when unknown. Used to map
    /// a finding to its enclosing route handler's line span.
    #[serde(default = "neg_one")]
    pub end_lineno: isize,
    #[serde(default)]
    pub children: HashMap<String, Vec<AstNode>>,
    #[serde(default)]
    pub fields: HashMap<String, Option<serde_json::Value>>,
}

#[derive(Debug)]
pub struct PythonFile {
    pub file_path: String,
    pub content: String,
    pub ast: Option<AstNode>,
}

impl PythonFile {
    pub fn new(file_path: String, content: String, ast_json: String) -> Self {
        let ast: Option<AstNode> = serde_json::from_str(&ast_json).ok();
        Self {
            file_path,
            content,
            ast,
        }
    }
}