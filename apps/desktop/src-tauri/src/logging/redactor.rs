//! Automated redaction of sensitive data from log streams and diagnostics.
//!
//! Enforces Security Standards per `docs/security/SECURITY_STANDARDS.md`:
//! Redacts tokens, Authorization headers, cookies, private keys, secret refs,
//! passwords, credentials in URLs, and sensitive query strings.

use regex::Regex;
use std::io::{self, Write};
use std::sync::LazyLock;

static BEARER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer\s+[a-zA-Z0-9_\-\.~+/]+=*").expect("valid regex for bearer tokens")
});

static BASIC_AUTH_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBasic\s+[a-zA-Z0-9+/]+=*").expect("valid regex for basic auth")
});

static PRIVATE_KEY_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("valid regex for private keys")
});

static KV_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[\s,{(\["'])\b(password|passwd|secret|api[-_]?key|auth[-_]?token|access[-_]?token|private[-_]?token|session[-_]?token|private[-_]?key(?:[-_]?pem)?|client[-_]?secret|credential)\b\s*(=>|[:=])\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;]+)"#)
        .expect("valid regex for key-value secrets")
});

static JSON_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"(password|passwd|secret|api[-_]?key|auth[-_]?token|access[-_]?token|private[-_]?token|session[-_]?token|private[-_]?key(?:[-_]?pem)?|client[-_]?secret|credential)"\s*:\s*"(?:\\.|[^"\\])*""#)
        .expect("valid regex for JSON secrets")
});

static SECRET_URI_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"locops-secret://[^\s\x22'\])}>]+").expect("valid regex for locops-secret URIs")
});

static URL_CREDENTIALS_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]*):([^\s"']+)@([^/\s@]+)"#)
        .expect("valid regex for URL credentials")
});

static SENSITIVE_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(authorization|proxy-authorization|set-cookie|cookie|x-api-key|x-auth-token|x-access-token)\b\s*:\s*[^\r\n]+",
    )
    .expect("valid regex for sensitive headers")
});

static QUERY_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([?&](?:token|access[-_]?token|refresh[-_]?token|id[-_]?token|session[-_]?token|auth[-_]?token|private[-_]?token|api[-_]?key|apikey|key|secret|client[-_]?secret|credential|password|passwd|passphrase|auth|sig|signature|session(?:[-_]?id)?|sid|jwt|code|x[-_]?api[-_]?key)=)[^&\s"'\x29<>]+"#,
    )
    .expect("valid regex for sensitive query string parameters")
});

/// Redacts sensitive information from the given input string.
#[must_use]
pub fn redact_sensitive_text(input: &str) -> String {
    let s = BEARER_REGEX.replace_all(input, "Bearer [REDACTED]");
    let s = BASIC_AUTH_REGEX.replace_all(&s, "Basic [REDACTED]");
    let s = PRIVATE_KEY_REGEX.replace_all(&s, "[REDACTED_PRIVATE_KEY]");
    let s = JSON_SECRET_REGEX.replace_all(&s, "\"$1\": \"[REDACTED]\"");
    let s = KV_SECRET_REGEX.replace_all(&s, "$1$2$3[REDACTED]");
    let s = SECRET_URI_REGEX.replace_all(&s, "locops-secret://[REDACTED]");
    let s = URL_CREDENTIALS_REGEX.replace_all(&s, "$1:[REDACTED]@$3");
    let s = SENSITIVE_HEADER_REGEX.replace_all(&s, "$1: [REDACTED]");
    let s = QUERY_SECRET_REGEX.replace_all(&s, "$1[REDACTED]");
    s.into_owned()
}

const MAX_REDACTOR_BUFFER_BYTES: usize = 65_536;

/// An I/O writer wrapper that buffers lines safely, tracks multi-line PEM private key blocks,
/// and applies text redaction before forwarding to the underlying sink.
pub struct RedactingWriter<W: Write> {
    inner: W,
    buffer: Vec<u8>,
    in_private_key_block: bool,
}

impl<W: Write> RedactingWriter<W> {
    /// Creates a new `RedactingWriter` wrapping the given target.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            in_private_key_block: false,
        }
    }

    fn emit_redacted_segment(&mut self, text: &str, trailing_newline: bool) -> io::Result<()> {
        for line in text.split_inclusive('\n') {
            if self.in_private_key_block {
                if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                    self.in_private_key_block = false;
                }
                continue;
            }

            let sanitized = redact_sensitive_text(line);
            if sanitized.contains("-----BEGIN ")
                && sanitized.contains("PRIVATE KEY-----")
                && !sanitized.contains("-----END ")
            {
                self.in_private_key_block = true;
                self.inner.write_all(b"[REDACTED_PRIVATE_KEY]\n")?;
                continue;
            }

            self.inner.write_all(sanitized.as_bytes())?;
        }

        if trailing_newline && text.is_empty() && !self.in_private_key_block {
            self.inner.write_all(b"\n")?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        if let Some(pos) = self.buffer.iter().rposition(|&b| b == b'\n') {
            let text = String::from_utf8_lossy(&self.buffer[..=pos]).into_owned();
            self.buffer.drain(..=pos);
            self.emit_redacted_segment(&text, true)?;
        } else if self.buffer.len() >= MAX_REDACTOR_BUFFER_BYTES {
            let text = String::from_utf8_lossy(&self.buffer).into_owned();
            self.buffer.clear();
            self.emit_redacted_segment(&text, false)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            let text = String::from_utf8_lossy(&self.buffer).into_owned();
            self.buffer.clear();
            self.emit_redacted_segment(&text, false)?;
        }
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_bearer_token() {
        let input = "Connecting to API with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.xyz and done";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.xyz"));
        assert!(output.contains("[REDACTED]"));
    }

    #[test]
    fn test_redact_private_key() {
        let input = "Loading cert: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAz...fake...key\n-----END RSA PRIVATE KEY----- finished";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("MIIEowIBAAKCAQEAz"));
        assert!(output.contains("[REDACTED_PRIVATE_KEY]"));
    }

    #[test]
    fn test_redact_passwords_and_secrets() {
        let input =
            "Config loaded: password: \"SuperSecret123!\", api_key=abc123xyz, secret => 'my_token'";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("SuperSecret123!"));
        assert!(!output.contains("abc123xyz"));
        assert!(!output.contains("my_token"));
        assert!(output.contains("password:[REDACTED]"));
        assert!(output.contains("api_key=[REDACTED]"));
        assert!(output.contains("secret=>[REDACTED]"));
    }

    #[test]
    fn test_redact_url_credentials() {
        let input = "Connecting to postgres://admin:P@ssw0rd!@127.0.0.1:5432/locops_db";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("P@ssw0rd!"));
        assert!(output.contains("postgres://admin:[REDACTED]@127.0.0.1:5432/locops_db"));
    }

    #[test]
    fn test_redact_sensitive_headers() {
        let input =
            "Request headers:\nCookie: session_id=abcdef123456\nContent-Type: application/json";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("session_id=abcdef123456"));
        assert!(output.contains("Cookie: [REDACTED]"));
        assert!(output.contains("Content-Type: application/json"));
    }

    #[test]
    fn test_benign_logs_unmodified() {
        let input = "2026-11-12T05:00:00Z INFO locops::server: Server initialized on port 8080 successfully\n";
        let output = redact_sensitive_text(input);
        assert_eq!(input, output);
    }

    #[test]
    fn test_redacting_writer_stream() {
        let mut sink = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut sink);
            writeln!(writer, "Starting service with password=SecretKey42").unwrap();
            writeln!(writer, "Normal log line").unwrap();
            writer.flush().unwrap();
        }
        let result = String::from_utf8(sink).unwrap();
        assert!(result.contains("password=[REDACTED]"));
        assert!(!result.contains("SecretKey42"));
        assert!(result.contains("Normal log line"));
    }

    #[test]
    fn test_redact_session_token_basic_auth_and_secret_uri() {
        let input = r#"{"session_token":"top-secret-tok"} Basic dXNlcjpwYXNz locops-secret://tls/cert_99 -----BEGIN EC PRIVATE KEY-----
MHcCAQEEIA==
-----END EC PRIVATE KEY-----"#;
        let output = redact_sensitive_text(input);
        assert!(!output.contains("top-secret-tok"));
        assert!(!output.contains("dXNlcjpwYXNz"));
        assert!(!output.contains("tls/cert_99"));
        assert!(!output.contains("MHcCAQEEIA=="));
        assert!(output.contains("\"session_token\": \"[REDACTED]\""));
        assert!(output.contains("Basic [REDACTED]"));
        assert!(output.contains("locops-secret://[REDACTED]"));
        assert!(output.contains("[REDACTED_PRIVATE_KEY]"));
    }

    #[test]
    fn test_redacting_writer_multiline_pem_json_escaped_and_bounded_buffer() {
        let mut sink = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut sink);
            writeln!(writer, "header line").unwrap();
            writeln!(writer, "-----BEGIN RSA PRIVATE KEY-----").unwrap();
            writeln!(writer, "MIIEowIBAAKCAQEAzSecretLineOne==").unwrap();
            writeln!(writer, "MIIEowIBAAKCAQEAzSecretLineTwo==").unwrap();
            writeln!(writer, "-----END RSA PRIVATE KEY-----").unwrap();
            writeln!(
                writer,
                r#"{{"privateKeyPem":"secret\"quoted\"key","private_key_pem":"another"}}"#
            )
            .unwrap();
            // Oversized no-newline line triggers bounded flush
            writer
                .write_all(&vec![b'x'; MAX_REDACTOR_BUFFER_BYTES + 128])
                .unwrap();
            writer.flush().unwrap();
        }
        let result = String::from_utf8(sink).unwrap();
        assert!(result.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(!result.contains("MIIEowIBAAKCAQEAzSecretLineOne"));
        assert!(!result.contains("MIIEowIBAAKCAQEAzSecretLineTwo"));
        assert!(!result.contains("quoted"));
        assert!(!result.contains("another"));
        assert!(result.contains("\"privateKeyPem\": \"[REDACTED]\""));
        assert!(result.contains("\"private_key_pem\": \"[REDACTED]\""));
    }

    #[test]
    fn test_redact_query_string_secrets() {
        let input = "GET https://app.localhost/callback?token=eyJhbGciOiJ&ok=true&api_key=key_999&password=pw&refresh_token=rt_1&client_secret=cs_2&code=oauth_3";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("eyJhbGciOiJ"));
        assert!(!output.contains("key_999"));
        assert!(!output.contains("=pw"));
        assert!(!output.contains("rt_1"));
        assert!(!output.contains("cs_2"));
        assert!(!output.contains("oauth_3"));
        assert!(output.contains("token=[REDACTED]"));
        assert!(output.contains("ok=true"));
        assert!(output.contains("api_key=[REDACTED]"));
        assert!(output.contains("password=[REDACTED]"));
        assert!(output.contains("refresh_token=[REDACTED]"));
        assert!(output.contains("client_secret=[REDACTED]"));
        assert!(output.contains("code=[REDACTED]"));
    }

    #[test]
    fn test_redact_empty_user_urls_multiple_urls_and_extra_headers() {
        let input = "https://:ghp_secret1@a.local/x https://u:p2@b.local/y\nProxy-Authorization: Basic dXNlcjpw\nX-Auth-Token: tok_999";
        let output = redact_sensitive_text(input);
        assert!(!output.contains("ghp_secret1"));
        assert!(!output.contains("p2"));
        assert!(!output.contains("dXNlcjpw"));
        assert!(!output.contains("tok_999"));
        assert!(output.contains("https://:[REDACTED]@a.local/x"));
        assert!(output.contains("https://u:[REDACTED]@b.local/y"));
    }

    #[test]
    fn test_redacting_writer_split_chunks_and_bounded_buffer_payload() {
        let mut sink = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut sink);
            writer.write_all(b"-----BEGIN PRIVATE ").unwrap();
            writer.write_all(b"KEY-----\n").unwrap();
            writer.write_all(b"CHUNKED_SECRET_BASE64\n").unwrap();
            writer.write_all(b"-----END PRIVATE KEY-----\n").unwrap();
            writer
                .write_all(&vec![b'x'; MAX_REDACTOR_BUFFER_BYTES + 128])
                .unwrap();
            writer.flush().unwrap();
        }
        let result = String::from_utf8(sink).unwrap();
        assert!(result.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(!result.contains("CHUNKED_SECRET_BASE64"));
        let x_count = result.bytes().filter(|&b| b == b'x').count();
        assert_eq!(x_count, MAX_REDACTOR_BUFFER_BYTES + 128);
    }
}
