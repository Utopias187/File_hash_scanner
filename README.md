# File Hash Scanner

[![tests](https://github.com/Utopias187/File_hash_scanner/actions/workflows/test.yml/badge.svg)](https://github.com/Utopias187/File_hash_scanner/actions/workflows/test.yml)

A command-line file scanner written in Rust. It hashes files with SHA-256, SHA-1 or MD5 and checks them against a local list of known signatures, which is the simplest form of malware detection.

## Install

You need [Rust](https://rustup.rs). Then:

```bash
git clone https://github.com/Utopias187/File_hash_scanner.git
cd File_hash_scanner
cargo build --release
```

The program is now at `target/release/file_hash_scanner`. The examples below use `cargo run`, which builds and runs it in one step.

## Use

Scan a file or a whole folder:

```bash
cargo run -q -- scan test.txt
```

```text
[MATCH] test.txt -> test-file-sha256-match (SHA256)

Scan complete.
Algorithm: sha256
Files scanned: 1
Matches found: 1
Errors: 0
```

`test.txt` is a harmless file that is listed in `signatures.txt`, so you can see a match without real malware.

Hash a file without scanning it:

```bash
cargo run -q -- hash test.txt
```

```text
File: test.txt
Algorithm: SHA256
SHA256: 99f86e1be6de5ae82b3f23977b65ebe43cb8359b37b6cf0ab8e6c2eaa0c99193
```

| Option | What it does |
|---|---|
| `--algorithm sha256`, `sha1` or `md5` | Chooses the hash. The default is SHA-256 |
| `--signatures <file>` | Uses another signature list. The default is `signatures.txt` |
| `--quiet` | Shows only matches, errors and the summary |
| `--json` | Prints the result as JSON, for other programs to read |

`hash` accepts only `--algorithm`. Folder scans include subfolders and skip any named `target` or `.git`.

## Signature list

One signature per line: the algorithm, the hash, then a name. Lines starting with `#` are ignored.

```text
sha256 99f86e1be6de5ae82b3f23977b65ebe43cb8359b37b6cf0ab8e6c2eaa0c99193 test-file-sha256-match
```

Only signatures for the chosen algorithm are checked.

## Test

```bash
cargo test
```

## Limits

- A hash matches only an exact copy. Changing one byte of a file changes its hash, so real antivirus tools also look at content and behavior.
- SHA-1 and MD5 are supported because older signature lists use them. Two different files can be made to share the same SHA-1 or MD5 hash, so prefer SHA-256.
- The exit code is an error when the path doesn't exist, but not when a match is found. Use `--json` to check for matches in a script.

[UtoAegis](https://github.com/Utopias187/UtoAegis-Behavioral-Detection) takes the same idea much further, with signatures, quarantine and behavior monitoring for Windows.
