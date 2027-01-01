use crate::hashing::hash_file;
use crate::models::{HashAlgorithm, MatchResult, ScanStats};
use crate::signatures::signature_key;
use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;
use walkdir::{DirEntry, WalkDir};

fn should_skip(entry: &DirEntry) -> bool {
    let file_name = entry.file_name().to_string_lossy();

    file_name == "target" || file_name == ".git"
}

fn scan_file(
    path: &Path,
    signatures: &HashMap<String, String>,
    stats: &mut ScanStats,
    quiet: bool,
    json: bool,
    algorithm: HashAlgorithm,
) -> Result<()> {
    let hash = hash_file(path, algorithm)?;
    stats.files_scanned += 1;

    let key = signature_key(algorithm.as_str(), &hash);

    if let Some(signature_name) = signatures.get(&key) {
        stats.matches_found += 1;

        stats.matches.push(MatchResult {
            path: path.display().to_string(),
            algorithm: algorithm.as_str().to_string(),
            hash,
            signature: signature_name.to_string(),
        });

        if !json {
            println!(
                "[MATCH] {} -> {} ({})",
                path.display(),
                signature_name,
                algorithm.display_name()
            );
        }
    } else if !quiet && !json {
        println!("[OK] {}", path.display());
    }

    Ok(())
}

pub fn scan_path(
    path: &Path,
    signatures: &HashMap<String, String>,
    stats: &mut ScanStats,
    quiet: bool,
    json: bool,
    algorithm: HashAlgorithm,
) -> Result<()> {
    if path.is_file() {
        if let Err(error) = scan_file(path, signatures, stats, quiet, json, algorithm) {
            stats.errors += 1;

            if !json {
                eprintln!("[ERROR] {} -> {}", path.display(), error);
            }
        }
    } else if path.is_dir() {
        for entry in WalkDir::new(path)
            .into_iter()
            .filter_entry(|e| !should_skip(e))
        {
            match entry {
                Ok(entry) => {
                    if entry.path().is_file() {
                        if let Err(error) =
                            scan_file(entry.path(), signatures, stats, quiet, json, algorithm)
                        {
                            stats.errors += 1;

                            if !json {
                                eprintln!("[ERROR] {} -> {}", entry.path().display(), error);
                            }
                        }
                    }
                }
                Err(error) => {
                    stats.errors += 1;

                    if !json {
                        eprintln!("[ERROR] {}", error);
                    }
                }
            }
        }
    } else {
        stats.errors += 1;

        if !json {
            eprintln!("Path does not exist: {}", path.display());
        }
    }

    Ok(())
}

pub fn print_text_summary(stats: &ScanStats) {
    println!();
    println!("Scan complete.");
    println!("Algorithm: {}", stats.algorithm);
    println!("Files scanned: {}", stats.files_scanned);
    println!("Matches found: {}", stats.matches_found);
    println!("Errors: {}", stats.errors);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::process;

    const SHA256_OF_TEST: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn scan(path: &Path, signatures: &HashMap<String, String>) -> Result<ScanStats> {
        let mut stats = ScanStats {
            algorithm: "sha256".to_string(),
            files_scanned: 0,
            matches_found: 0,
            errors: 0,
            matches: Vec::new(),
        };
        scan_path(
            path,
            signatures,
            &mut stats,
            true,
            true,
            HashAlgorithm::Sha256,
        )?;
        Ok(stats)
    }

    #[test]
    fn test_scan_missing_path_is_an_error() {
        let path = env::temp_dir().join("file_hash_scanner_no_such_path");

        assert!(scan(&path, &HashMap::new()).is_err());
    }

    #[test]
    fn test_scan_folder_finds_matches_and_skips_target() {
        let root = env::temp_dir().join(format!("file_hash_scanner_{}", process::id()));
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(root.join("nested").join("bad.txt"), "test").unwrap();
        fs::write(root.join("good.txt"), "something else").unwrap();
        fs::write(root.join("target").join("skipped.txt"), "test").unwrap();

        let signatures = HashMap::from([(
            signature_key("sha256", SHA256_OF_TEST),
            "test-signature".to_string(),
        )]);
        let stats = scan(&root, &signatures).unwrap();

        assert_eq!(stats.files_scanned, 2);
        assert_eq!(stats.matches_found, 1);
        assert_eq!(stats.matches[0].signature, "test-signature");

        fs::remove_dir_all(root).unwrap();
    }
}
