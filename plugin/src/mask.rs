//! What a report never reads, and what it masks in what it reads.
//!
//! - **Never read**: the shadow files, private keys, the host keys of SSH, `/etc/ssl/private`, Yoke's own
//!   secrets. A file there is listed in the index as not taken, with why.
//! - **Masked**: in a line, the value after a key that names a secret — `password`, `psk`, `token`, … — whatever
//!   the form, `k=v`, `k: v`, `"k": "v"`, `--k=v`, `--k v`; a URL's password; a PEM private key's body. The index
//!   counts what was masked under each key.
//!
//! It is a promise to keep, not one to make: a secret written where nobody expects one leaves with the report.

use std::collections::BTreeMap;

/// What replaces a secret.
pub const MASK: &str = "********";

/// Why a path is never read, or `None` where it may be.
pub fn never_read(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    if matches!(name, "shadow" | "shadow-" | "gshadow" | "gshadow-" | "shadow.bak" | "gshadow.bak" | "opasswd" | "master.passwd") {
        return Some("the accounts' passwords");
    }
    if path.starts_with("/etc/ssl/private") || path.contains("/private/") && path.starts_with("/etc/pki") {
        return Some("private keys");
    }
    if (name.starts_with("ssh_host_") && name.ends_with("_key")) || matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519") {
        return Some("a private key");
    }
    if lower.ends_with(".key") || lower.ends_with(".pem") && lower.contains("key") || lower.ends_with(".p12") || lower.ends_with(".pfx") {
        return Some("a private key");
    }
    if path.contains("/secrets/") || lower == "secrets" || lower.ends_with(".secret") {
        return Some("secrets");
    }
    if path.starts_with("/etc/NetworkManager/system-connections") || path.starts_with("/var/lib/iwd") {
        // Read, and masked: what a profile is matters, and its secret does not.
        return None;
    }
    None
}

/// Whether a key names a secret: compared without case, `-` and `_`.
pub fn secret_key(key: &str) -> bool {
    let k: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    if k.is_empty() {
        return false;
    }
    const PARTS: [&str; 13] = [
        "password", "passwd", "passphrase", "psk", "secret", "token", "credential", "apikey", "privatekey", "privkey",
        "wepkey", "authkey", "accesskey",
    ];
    if PARTS.iter().any(|p| k.contains(p)) {
        return true;
    }
    matches!(k.as_str(), "pin" | "pass" | "key" | "cookie" | "authorization" | "bearer")
}

/// Keys that name a secret's place and not a secret: sudo's `NOPASSWD:`, nsswitch's `passwd:` database.
fn not_a_secret(key: &str, sep: char) -> bool {
    let k: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    k == "nopasswd" || (sep == ':' && matches!(k.as_str(), "passwd" | "shadow" | "gshadow"))
}

/// Whether a key may take its value after a space, as `password value` or `--password value`: its last word
/// names a secret, and it is no file's name.
fn spaced_key(key: &str) -> bool {
    if key.contains('.') || key.contains('/') {
        return false;
    }
    let k: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    ["password", "passwd", "passphrase", "psk", "secret", "token", "apikey", "privatekey", "credential", "credentials"].iter().any(|p| k.ends_with(p))
}

/// Masks a text: its bytes, and how many values were masked under each key. A text that is not UTF-8 is masked
/// line by line where its lines are.
pub fn mask(text: &[u8]) -> (Vec<u8>, BTreeMap<String, u32>) {
    let mut counts = BTreeMap::new();
    let mut out = Vec::with_capacity(text.len());
    let mut in_pem = false;
    for raw in text.split_inclusive(|b| *b == b'\n') {
        let (line, end) = match raw.last() {
            Some(b'\n') => (&raw[..raw.len() - 1], "\n"),
            _ => (raw, ""),
        };
        let s = String::from_utf8_lossy(line);
        if s.contains("-----BEGIN") && s.contains("PRIVATE KEY") {
            in_pem = true;
            out.extend_from_slice(line);
            out.extend_from_slice(end.as_bytes());
            continue;
        }
        if in_pem {
            if s.contains("-----END") {
                in_pem = false;
                *counts.entry("PRIVATE KEY".to_string()).or_insert(0) += 1;
                out.extend_from_slice(MASK.as_bytes());
                out.push(b'\n');
                out.extend_from_slice(line);
            }
            if !in_pem {
                out.extend_from_slice(end.as_bytes());
            }
            continue;
        }
        if std::str::from_utf8(line).is_err() {
            out.extend_from_slice(raw);
            continue;
        }
        let masked = mask_line(&s, &mut counts);
        out.extend_from_slice(masked.as_bytes());
        out.extend_from_slice(end.as_bytes());
    }
    if in_pem {
        *counts.entry("PRIVATE KEY".to_string()).or_insert(0) += 1;
        out.extend_from_slice(MASK.as_bytes());
        out.push(b'\n');
    }
    (out, counts)
}

fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

/// The end of a value starting at `i`: a quoted one ends at its quote, another at a space, a comma, `;`, `&` or a
/// closing bracket.
fn value_end(chars: &[char], i: usize) -> (usize, usize) {
    if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
        let q = chars[i];
        let mut j = i + 1;
        while j < chars.len() && chars[j] != q {
            if chars[j] == '\\' {
                j += 1;
            }
            j += 1;
        }
        return (i + 1, j.min(chars.len()));
    }
    let mut j = i;
    while j < chars.len() && !matches!(chars[j], ' ' | '\t' | ',' | ';' | '&' | '}' | ']' | ')') {
        j += 1;
    }
    (i, j)
}

fn mask_line(line: &str, counts: &mut BTreeMap<String, u32>) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut spans: Vec<(usize, usize, String)> = vec![];
    let mut i = 0;
    while i < chars.len() {
        if !is_key_char(chars[i]) || (i > 0 && is_key_char(chars[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_key_char(chars[i]) {
            i += 1;
        }
        let key: String = chars[start..i].iter().collect();
        let bare = key.trim_start_matches('-');
        let mut j = i;
        // A key in quotes, as JSON has it.
        if j < chars.len() && (chars[j] == '"' || chars[j] == '\'') && start > 0 && chars[start - 1] == chars[j] {
            j += 1;
        }
        while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
            j += 1;
        }
        let sep = j < chars.len() && (chars[j] == '=' || chars[j] == ':');
        // `--password value`, and `password value` as a configuration's first word.
        let spaced = !sep
            && j > i
            && j < chars.len()
            && (key.starts_with("--") || chars[..start].iter().all(|c| c.is_whitespace()))
            && !chars[j].is_ascii_punctuation()
            && spaced_key(bare);
        if !(sep || spaced) || !secret_key(bare) || (sep && not_a_secret(bare, chars[j])) {
            continue;
        }
        let mut v = if sep { j + 1 } else { j };
        if sep && chars[j] == ':' && v < chars.len() && chars[v] == '/' {
            // `scheme://`: not a key.
            continue;
        }
        while v < chars.len() && (chars[v] == ' ' || chars[v] == '\t') {
            v += 1;
        }
        let (a, b) = value_end(&chars, v);
        let value: String = chars[a..b].iter().collect();
        if value.is_empty() || value == MASK || matches!(value.as_str(), "null" | "none" | "None" | "\"\"" | "''") {
            continue;
        }
        // A value that is only another key's name, a placeholder or a boolean says nothing.
        if matches!(value.to_ascii_lowercase().as_str(), "yes" | "no" | "true" | "false" | "required" | "optional" | "0" | "1") {
            continue;
        }
        spans.push((a, b, bare.to_string()));
        i = b;
    }
    // `scheme://user:password@host`.
    let joined: String = chars.iter().collect();
    let mut from = 0;
    while let Some(p) = joined[from..].find("://") {
        let s = from + p + 3;
        let rest = &joined[s..];
        let end = rest.find(|c: char| c.is_whitespace() || c == '/' || c == '"' || c == '\'').unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            if let Some(colon) = rest[..at].find(':') {
                let a = joined[..s + colon + 1].chars().count();
                let b = joined[..s + at].chars().count();
                if b > a && !spans.iter().any(|(x, y, _)| *x <= a && b <= *y) {
                    spans.push((a, b, "url".to_string()));
                }
            }
        }
        from = s;
    }
    if spans.is_empty() {
        return line.to_string();
    }
    spans.sort();
    let mut out = String::new();
    let mut at = 0;
    for (a, b, key) in spans {
        if a < at {
            continue;
        }
        out.extend(chars[at..a].iter());
        out.push_str(MASK);
        *counts.entry(key).or_insert(0) += 1;
        at = b;
    }
    out.extend(chars[at..].iter());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> (String, BTreeMap<String, u32>) {
        let (b, c) = mask(s.as_bytes());
        (String::from_utf8(b).unwrap(), c)
    }

    #[test]
    fn every_form_of_a_secret_is_masked() {
        assert_eq!(m("psk=hunter22\n").0, "psk=********\n");
        assert_eq!(m("  password = \"a b c\"\n").0, "  password = \"********\"\n");
        assert_eq!(m("{\"token\": \"abc\", \"user\": \"x\"}").0, "{\"token\": \"********\", \"user\": \"x\"}");
        assert_eq!(m("prog --password=abc --verbose").0, "prog --password=******** --verbose");
        assert_eq!(m("prog --api-key abc --verbose").0, "prog --api-key ******** --verbose");
        assert_eq!(m("password hunter2").0, "password ********");
        assert_eq!(m("passwd=x").0, "passwd=********");
        assert_eq!(m("wep-key0=1234567890\n").0, "wep-key0=********\n");
        assert_eq!(m("private-key-password=x").0, "private-key-password=********");
        assert_eq!(m("url=https://me:pw@example.org/path").0, "url=https://me:********@example.org/path");
        assert_eq!(m("Password: abc").1.get("Password"), Some(&1));
    }

    #[test]
    fn what_is_not_a_secret_stays() {
        for s in [
            "PasswordAuthentication no",
            "PubkeyAuthentication yes",
            "key-mgmt=wpa-psk",
            "ssid=home",
            "AuthorizedKeysFile .ssh/authorized_keys",
            "https://example.org/a:b",
            "token_lifetime: 3600",
            "auth-retries=3",
            "systemd-ask-password-console.path loaded active waiting Dispatch Password Requests",
            "virtsecretd.socket enabled",
            "PWD=/home/ann",
            "ann : TTY=pts/1 ; PWD=/home/ann ; USER=root ; COMMAND=/bin/true",
            "(root) NOPASSWD: ALL",
            "passwd: files systemd",
        ] {
            let (out, counts) = m(s);
            if s == "token_lifetime: 3600" {
                // A key that names a secret is masked whatever its value looks like.
                assert_eq!(out, "token_lifetime: ********");
                continue;
            }
            assert_eq!(out, s, "{s}");
            assert!(counts.is_empty(), "{s}");
        }
    }

    #[test]
    fn a_private_key_body_is_masked() {
        let (out, counts) = m("a\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\nb\n");
        assert_eq!(out, "a\n-----BEGIN OPENSSH PRIVATE KEY-----\n********\n-----END OPENSSH PRIVATE KEY-----\nb\n");
        assert_eq!(counts.get("PRIVATE KEY"), Some(&1));
        let (out, _) = m("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        assert!(out.contains("AAAA"));
    }

    #[test]
    fn some_files_are_never_read() {
        assert!(never_read("/etc/shadow").is_some());
        assert!(never_read("/etc/ssh/ssh_host_ed25519_key").is_some());
        assert!(never_read("/etc/ssh/ssh_host_ed25519_key.pub").is_none());
        assert!(never_read("/etc/ssl/private/server.key").is_some());
        assert!(never_read("/etc/fstab").is_none());
    }
}
