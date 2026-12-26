use std::path::{Path, PathBuf};

pub fn audit_path(manifest_dir: &str, service: &str, label: &str) -> PathBuf {
    let audit_dir = Path::new(manifest_dir).join("../../target/test-audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    let path = audit_dir.join(format!("{service}-{label}-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}
