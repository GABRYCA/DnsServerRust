//! The Technitium private `APP` record type (code 65282).
//!
//! An APP record binds an owner name to a DNS app hook: the app name, the
//! class path of the handler inside that app and an arbitrary app-defined
//! data string. The RDATA layout implemented here is Technitium's version 1:
//!
//! ```text
//! +---------+------------------+--------------------+----------------...
//! | version | app name         | class path         | data
//! | u8 (1)  | 1-byte len + utf8| 1-byte len + utf8  | 7-bit length-prefixed
//! |         |                  |                    | UTF-8 chunks
//! +---------+------------------+--------------------+----------------...
//! ```
//!
//! The data field is a sequence of chunks, each prefixed by a one-byte length
//! whose high bit must be clear (so at most 127 payload bytes per chunk). The
//! chunks are concatenated and decoded as UTF-8 as a whole.
//!
//! Since hickory does not know type 65282, the record is stored as
//! [`RData::Unknown`] wrapping the raw RDATA bytes in a [`NULL`]. Zone text is
//! handled by [`extract_app_records`], which removes Technitium's `APP`
//! presentation lines (and generic `TYPE65282 \# len hex` lines) before
//! hickory parses the rest of the zone.

use std::fmt::Write as _;

use base64::Engine;
use hickory_proto::rr::rdata::NULL;
use tdns_proto::dns::{Name, RData, Record, RecordType};

/// The IANA-unassigned type code Technitium uses for APP records.
pub const APP_RECORD_TYPE_CODE: u16 = 65282;

/// `RecordType::Unknown(65282)`.
pub const APP_RECORD_TYPE: RecordType = RecordType::Unknown(APP_RECORD_TYPE_CODE);

/// RDATA version understood by this implementation.
const APP_RDATA_VERSION: u8 = 1;

/// Maximum length of the app name and class path fields (one-byte length).
const MAX_SHORT_STRING: usize = 255;

/// Maximum payload per data chunk (7-bit length prefix).
const MAX_DATA_CHUNK: usize = 0x7f;

/// Whether `record_type` is the private APP type.
pub fn is_app_type(record_type: RecordType) -> bool {
    record_type == APP_RECORD_TYPE
}

/// Errors from APP RDATA or zone-text handling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppRecordError {
    #[error("APP record data is empty")]
    Empty,
    #[error("unsupported APP record version {0}")]
    UnsupportedVersion(u8),
    #[error("APP record data is truncated")]
    Truncated,
    #[error("APP record data is not valid UTF-8")]
    InvalidUtf8,
    #[error("APP record {field} is too long ({len} bytes, maximum {max})")]
    TooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("APP record {field} must not be empty")]
    EmptyField { field: &'static str },
    #[error("APP data chunk length {0} has the high bit set")]
    InvalidChunkLength(u8),
    #[error("invalid APP record text: {0}")]
    Text(String),
}

impl From<AppRecordError> for crate::Error {
    fn from(error: AppRecordError) -> Self {
        Self::Zone(format!("APP record: {error}"))
    }
}

/// Decoded APP RDATA: which app handles the record, which class path inside
/// it, and the app-defined data string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppRecordData {
    app_name: String,
    class_path: String,
    data: String,
}

impl AppRecordData {
    /// Build a record, validating the one-byte fields.
    pub fn new(
        app_name: impl Into<String>,
        class_path: impl Into<String>,
        data: impl Into<String>,
    ) -> Result<Self, AppRecordError> {
        let app_name = app_name.into();
        let class_path = class_path.into();
        let data = data.into();
        if app_name.is_empty() {
            return Err(AppRecordError::EmptyField { field: "app name" });
        }
        if class_path.is_empty() {
            return Err(AppRecordError::EmptyField {
                field: "class path",
            });
        }
        for (field, value) in [("app name", &app_name), ("class path", &class_path)] {
            if value.len() > MAX_SHORT_STRING {
                return Err(AppRecordError::TooLong {
                    field,
                    len: value.len(),
                    max: MAX_SHORT_STRING,
                });
            }
        }
        Ok(Self {
            app_name,
            class_path,
            data,
        })
    }

    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    pub fn class_path(&self) -> &str {
        &self.class_path
    }

    pub fn data(&self) -> &str {
        &self.data
    }

    /// Encode this record as version-1 RDATA bytes.
    pub fn encode(&self) -> Result<Vec<u8>, AppRecordError> {
        let mut out = Vec::new();
        out.push(APP_RDATA_VERSION);
        write_short_string(&mut out, "app name", &self.app_name)?;
        write_short_string(&mut out, "class path", &self.class_path)?;
        for chunk in self.data.as_bytes().chunks(MAX_DATA_CHUNK) {
            // `chunks` never yields more than MAX_DATA_CHUNK bytes.
            let length = u8::try_from(chunk.len()).unwrap_or(MAX_DATA_CHUNK as u8);
            out.push(length);
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }

    /// Strictly decode version-1 RDATA bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, AppRecordError> {
        if bytes.is_empty() {
            return Err(AppRecordError::Empty);
        }
        let mut cursor = Cursor::new(bytes);
        let version = cursor.take_u8()?;
        if version != APP_RDATA_VERSION {
            return Err(AppRecordError::UnsupportedVersion(version));
        }
        let app_name = cursor.short_string("app name")?;
        let class_path = cursor.short_string("class path")?;
        let mut data = Vec::new();
        while !cursor.is_empty() {
            let length = cursor.take_u8()?;
            if length & 0x80 != 0 {
                return Err(AppRecordError::InvalidChunkLength(length));
            }
            data.extend_from_slice(cursor.take(usize::from(length))?);
        }
        let data = String::from_utf8(data).map_err(|_| AppRecordError::InvalidUtf8)?;
        Self::new(app_name, class_path, data)
    }

    /// Build a DNS record wrapping this APP data.
    pub fn to_record(&self, owner: Name, ttl: u32) -> Result<Record, AppRecordError> {
        let bytes = self.encode()?;
        Ok(Record::from_rdata(
            owner,
            ttl,
            RData::Unknown {
                code: APP_RECORD_TYPE,
                rdata: NULL::with(bytes),
            },
        ))
    }

    /// Decode the APP data carried by `record`, if it is a valid APP record.
    pub fn from_record(record: &Record) -> Option<Self> {
        match &record.data {
            RData::Unknown { code, rdata } if is_app_type(*code) => {
                Self::decode(&rdata.anything).ok()
            }
            _ => None,
        }
    }

    /// Technitium's zone-file presentation of the RDATA:
    /// `APP "app name" "class path" <base64 data | ->`.
    pub fn presentation(&self) -> String {
        let data = if self.data.is_empty() {
            "-".to_owned()
        } else {
            base64::engine::general_purpose::STANDARD.encode(self.data.as_bytes())
        };
        format!(
            "APP {} {} {data}",
            quote(&self.app_name),
            quote(&self.class_path)
        )
    }

    /// Parse Technitium's `APP` presentation fields (the three tokens after
    /// the type).
    pub fn from_presentation(
        app_name: &str,
        class_path: &str,
        data: &str,
    ) -> Result<Self, AppRecordError> {
        let data = if data == "-" {
            String::new()
        } else {
            let decoded = decode_base64(data)?;
            String::from_utf8(decoded).map_err(|_| AppRecordError::InvalidUtf8)?
        };
        Self::new(app_name, class_path, data)
    }

    fn from_raw_rdata(bytes: &[u8]) -> Result<Self, AppRecordError> {
        Self::decode(bytes)
    }
}

fn write_short_string(
    out: &mut Vec<u8>,
    field: &'static str,
    value: &str,
) -> Result<(), AppRecordError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return Err(AppRecordError::EmptyField { field });
    }
    let length = u8::try_from(bytes.len()).map_err(|_| AppRecordError::TooLong {
        field,
        len: bytes.len(),
        max: MAX_SHORT_STRING,
    })?;
    out.push(length);
    out.extend_from_slice(bytes);
    Ok(())
}

fn decode_base64(value: &str) -> Result<Vec<u8>, AppRecordError> {
    let standard = base64::engine::general_purpose::STANDARD;
    standard
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(value))
        .map_err(|error| AppRecordError::Text(format!("invalid base64 data: {error}")))
}

/// Quote a zone-file character string.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Bounds-checked reader over untrusted RDATA bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn is_empty(&self) -> bool {
        self.position >= self.bytes.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], AppRecordError> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(AppRecordError::Truncated)?;
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn take_u8(&mut self) -> Result<u8, AppRecordError> {
        Ok(self.take(1)?[0])
    }

    fn short_string(&mut self, field: &'static str) -> Result<String, AppRecordError> {
        let length = usize::from(self.take_u8()?);
        let bytes = self.take(length)?;
        let value = std::str::from_utf8(bytes).map_err(|_| AppRecordError::InvalidUtf8)?;
        if value.is_empty() {
            return Err(AppRecordError::EmptyField { field });
        }
        Ok(value.to_owned())
    }
}

// ---- Zone text ------------------------------------------------------------

/// A lexed zone-file token. `text` has quoted escapes resolved; outside
/// quotes backslashes are preserved (`\.` in a name stays meaningful).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Token {
    text: String,
    quoted: bool,
}

/// Lex one logical zone-file line (comments and quotes handled).
fn tokenize(line: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_current = false;
    let mut quoted = false;
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => in_quotes = false,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            ';' => break,
            '"' => {
                in_quotes = true;
                quoted = true;
                has_current = true;
            }
            '(' | ')' => {
                if has_current {
                    tokens.push(Token {
                        text: std::mem::take(&mut current),
                        quoted,
                    });
                    has_current = false;
                    quoted = false;
                }
            }
            ch if ch.is_whitespace() => {
                if has_current {
                    tokens.push(Token {
                        text: std::mem::take(&mut current),
                        quoted,
                    });
                    has_current = false;
                    quoted = false;
                }
            }
            '\\' => {
                current.push(ch);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
                has_current = true;
            }
            _ => {
                current.push(ch);
                has_current = true;
            }
        }
    }
    if has_current {
        tokens.push(Token {
            text: current,
            quoted,
        });
    }
    tokens
}

/// Number of unquoted `(` minus `)` on a line.
fn paren_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut in_quotes = false;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ';' if !in_quotes => break,
            '"' => in_quotes = !in_quotes,
            '\\' if !in_quotes => {
                // Skip the escaped character so `\;` does not start a comment.
                chars.next();
            }
            '(' if !in_quotes => delta += 1,
            ')' if !in_quotes => delta -= 1,
            _ => {}
        }
    }
    delta
}

/// Parse a BIND TTL (plain seconds or a `s`/`m`/`h`/`d`/`w` suffixed value).
fn parse_ttl(token: &str) -> Option<u32> {
    if token.is_empty() || !token.starts_with(|ch: char| ch.is_ascii_digit()) {
        return None;
    }
    let (digits, multiplier) = match token.as_bytes().last().copied() {
        Some(b's') | Some(b'S') => (&token[..token.len() - 1], 1u64),
        Some(b'm') | Some(b'M') => (&token[..token.len() - 1], 60),
        Some(b'h') | Some(b'H') => (&token[..token.len() - 1], 3600),
        Some(b'd') | Some(b'D') => (&token[..token.len() - 1], 86_400),
        Some(b'w') | Some(b'W') => (&token[..token.len() - 1], 604_800),
        _ => (token, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value: u64 = digits.parse().ok()?;
    u32::try_from(value.checked_mul(multiplier)?).ok()
}

fn is_class(token: &str) -> bool {
    matches!(
        token.to_ascii_uppercase().as_str(),
        "IN" | "CH" | "HS" | "CS" | "NONE" | "ANY"
    )
}

fn resolve_name(token: &str, origin: &Name) -> Result<Name, AppRecordError> {
    if token == "@" {
        return Ok(origin.clone());
    }
    let text = if token.ends_with('.') {
        token.to_owned()
    } else {
        format!("{token}.{origin}")
    };
    Name::from_ascii(&text)
        .map_err(|error| AppRecordError::Text(format!("invalid DNS name {token:?}: {error}")))
}

/// Remove APP records from zone text before hickory parses it.
///
/// Both presentations are accepted:
///
/// - Technitium's `APP "app name" "class path" <base64 data | ->`
/// - the generic `TYPE65282 \# <length> <hex>`
///
/// The owner, TTL and class fields before the type follow normal zone-file
/// rules (owner omitted = previous owner, `@` = origin, TTL and class in any
/// order, `$TTL`/`$ORIGIN` tracked). Every consumed line is replaced by a
/// comment so line numbers in hickory errors stay meaningful. Returns the
/// rewritten text and the decoded records.
pub fn extract_app_records(
    text: &str,
    origin: &Name,
    default_ttl: u32,
) -> Result<(String, Vec<Record>), AppRecordError> {
    let physical: Vec<&str> = text.lines().collect();
    let mut out = String::with_capacity(text.len());
    let mut records = Vec::new();
    let mut origin = origin.clone();
    let mut default_ttl = default_ttl;
    let mut last_owner: Option<Name> = None;
    let mut index = 0;

    while index < physical.len() {
        let start = index;
        let mut logical = String::new();
        let mut depth = 0i32;
        loop {
            let line = physical[index];
            logical.push_str(line);
            logical.push('\n');
            depth += paren_delta(line);
            index += 1;
            if depth <= 0 || index >= physical.len() {
                break;
            }
        }
        let line_count = index - start;
        let starts_with_ws = logical.starts_with([' ', '\t']);
        let tokens = tokenize(&logical);

        if tokens.is_empty() {
            out.push_str(&logical);
            continue;
        }

        let first = &tokens[0].text;
        if first.starts_with('$') {
            match first.to_ascii_uppercase().as_str() {
                "$ORIGIN" => {
                    if let Some(value) = tokens.get(1) {
                        origin = resolve_name(&value.text, &origin)?;
                    }
                }
                "$TTL" => {
                    if let Some(value) = tokens.get(1) {
                        default_ttl = parse_ttl(&value.text).ok_or_else(|| {
                            AppRecordError::Text(format!("invalid $TTL value {:?}", value.text))
                        })?;
                    }
                }
                _ => {}
            }
            out.push_str(&logical);
            continue;
        }

        // Track the owner even for ordinary lines so an owner-less APP line
        // below them resolves like BIND does.
        let owner_token = if starts_with_ws {
            None
        } else {
            Some(tokens[0].text.clone())
        };
        if let Some(token) = &owner_token {
            last_owner = Some(resolve_name(token, &origin)?);
        }

        // The type token can only appear after the owner field (a line that
        // does not start with whitespace always begins with its owner, even
        // when that owner is literally "app").
        let search_start = usize::from(!starts_with_ws);
        let Some(type_index) = tokens[search_start..]
            .iter()
            .position(|token| {
                token.text.eq_ignore_ascii_case("APP")
                    || token.text.eq_ignore_ascii_case("TYPE65282")
            })
            .map(|index| search_start + index)
        else {
            out.push_str(&logical);
            continue;
        };

        let owner = match (&owner_token, &last_owner) {
            (Some(_), Some(owner)) => owner.clone(),
            (None, Some(owner)) => owner.clone(),
            (None, None) => {
                return Err(AppRecordError::Text(
                    "APP record has no owner and no previous owner".into(),
                ));
            }
            (Some(token), None) => resolve_name(token, &origin)?,
        };

        let prefix_start = usize::from(owner_token.is_some());
        let mut ttl = None;
        let mut class = None;
        for token in &tokens[prefix_start..type_index] {
            if let Some(value) = parse_ttl(&token.text) {
                if ttl.replace(value).is_some() {
                    return Err(AppRecordError::Text(
                        "APP record has more than one TTL".into(),
                    ));
                }
            } else if is_class(&token.text) {
                if class.replace(token.text.to_ascii_uppercase()).is_some() {
                    return Err(AppRecordError::Text(
                        "APP record has more than one class".into(),
                    ));
                }
            } else {
                return Err(AppRecordError::Text(format!(
                    "unexpected token {:?} before APP",
                    token.text
                )));
            }
        }
        if let Some(class) = &class
            && class != "IN"
        {
            return Err(AppRecordError::Text(format!(
                "APP record uses unsupported class {class}"
            )));
        }
        let ttl = ttl.unwrap_or(default_ttl);
        let type_token = tokens[type_index].text.to_ascii_uppercase();
        let rest = &tokens[type_index + 1..];

        let data = if type_token == "APP" {
            if rest.len() != 3 {
                return Err(AppRecordError::Text(
                    "APP presentation needs \"app name\" \"class path\" <data|->".into(),
                ));
            }
            AppRecordData::from_presentation(&rest[0].text, &rest[1].text, &rest[2].text)?
        } else {
            if rest.len() < 2 || rest[0].text != "\\#" {
                return Err(AppRecordError::Text(
                    "TYPE65282 needs \\# <length> <hex>".into(),
                ));
            }
            let length: usize = rest[1]
                .text
                .parse()
                .map_err(|_| AppRecordError::Text("invalid TYPE65282 RDATA length".into()))?;
            let mut hex_text = String::new();
            for token in &rest[2..] {
                hex_text.push_str(&token.text);
            }
            let bytes = hex::decode(&hex_text)
                .map_err(|error| AppRecordError::Text(format!("invalid hex RDATA: {error}")))?;
            if bytes.len() != length {
                return Err(AppRecordError::Text(format!(
                    "TYPE65282 declares {length} RDATA bytes but carries {}",
                    bytes.len()
                )));
            }
            AppRecordData::from_raw_rdata(&bytes)?
        };

        records.push(data.to_record(owner, ttl)?);
        for _ in 0..line_count {
            out.push_str("; APP record extracted by TechnitiumDNSRust\n");
        }
    }

    Ok((out, records))
}

/// Zone-file text of one record, using Technitium's APP presentation for APP
/// records and hickory's formatting for everything else.
pub fn record_text(record: &Record) -> String {
    if is_app_type(record.record_type())
        && let Some(app) = AppRecordData::from_record(record)
    {
        return format!(
            "{} {} {} {}",
            record.name,
            record.ttl,
            record.dns_class,
            app.presentation()
        );
    }
    // hickory renders unknown types as "Unknown <base64>", which no parser
    // reads back. Emit the RFC 3597 generic form instead.
    if let RData::Unknown { code, rdata } = &record.data {
        let mut out = format!(
            "{} {} {} TYPE{} \\# {} ",
            record.name,
            record.ttl,
            record.dns_class,
            u16::from(*code),
            rdata.anything.len()
        );
        for byte in &rdata.anything {
            let _ = write!(out, "{byte:02x}");
        }
        return out;
    }
    record.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    #[test]
    fn roundtrips_through_rdata() {
        let app = AppRecordData::new("Wild IP", "WildIp.App", "{\"ip\":\"192.0.2.1\"}").unwrap();
        let bytes = app.encode().unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(AppRecordData::decode(&bytes).unwrap(), app);

        let record = app.to_record(name("www.example.com."), 300).unwrap();
        assert!(is_app_type(record.record_type()));
        assert_eq!(AppRecordData::from_record(&record), Some(app));
    }

    #[test]
    fn long_data_is_chunked() {
        let data = "x".repeat(1000);
        let app = AppRecordData::new("app", "Class", data.clone()).unwrap();
        let bytes = app.encode().unwrap();
        // version + 2 short strings + chunks.
        assert_eq!(bytes.len(), 1 + 4 + 6 + data.len() + 8);
        assert_eq!(AppRecordData::decode(&bytes).unwrap().data(), data);
    }

    #[test]
    fn empty_data_roundtrips() {
        let app = AppRecordData::new("app", "Class", "").unwrap();
        let bytes = app.encode().unwrap();
        assert_eq!(bytes.len(), 1 + 4 + 6);
        assert_eq!(AppRecordData::decode(&bytes).unwrap(), app);
        assert!(app.presentation().ends_with(" -"));
    }

    #[test]
    fn decode_rejects_malformed_input() {
        assert_eq!(AppRecordData::decode(&[]), Err(AppRecordError::Empty));
        assert_eq!(
            AppRecordData::decode(&[2, 1, b'a', 1, b'b']),
            Err(AppRecordError::UnsupportedVersion(2))
        );
        // Truncated app name.
        assert_eq!(
            AppRecordData::decode(&[1, 5, b'a']),
            Err(AppRecordError::Truncated)
        );
        // Missing class path.
        assert_eq!(
            AppRecordData::decode(&[1, 1, b'a']),
            Err(AppRecordError::Truncated)
        );
        // High bit set on a data chunk length.
        assert_eq!(
            AppRecordData::decode(&[1, 1, b'a', 1, b'b', 0x80]),
            Err(AppRecordError::InvalidChunkLength(0x80))
        );
        // Chunk longer than the remaining bytes.
        assert_eq!(
            AppRecordData::decode(&[1, 1, b'a', 1, b'b', 3, b'x']),
            Err(AppRecordError::Truncated)
        );
        // Invalid UTF-8 in the data.
        assert_eq!(
            AppRecordData::decode(&[1, 1, b'a', 1, b'b', 1, 0xff]),
            Err(AppRecordError::InvalidUtf8)
        );
    }

    #[test]
    fn new_validates_fields() {
        assert_eq!(
            AppRecordData::new("", "Class", ""),
            Err(AppRecordError::EmptyField { field: "app name" })
        );
        assert!(AppRecordData::new("a", "", "").is_err());
        assert!(AppRecordData::new("a".repeat(256), "Class", "").is_err());
        assert!(AppRecordData::new("a", "b".repeat(256), "").is_err());
    }

    #[test]
    fn presentation_roundtrips() {
        let app = AppRecordData::new("My \"App\"", "Path\\Class", "some data").unwrap();
        let presentation = app.presentation();
        assert_eq!(
            presentation,
            "APP \"My \\\"App\\\"\" \"Path\\\\Class\" c29tZSBkYXRh"
        );
        let fields: Vec<&str> = presentation.split_whitespace().collect();
        assert_eq!(fields[0], "APP");
        assert_eq!(
            AppRecordData::from_presentation("My \"App\"", "Path\\Class", "c29tZSBkYXRh").unwrap(),
            app
        );
    }

    #[test]
    fn extracts_technitium_presentation() {
        let text =
            "$ORIGIN example.com.\n$TTL 60\nwww 300 IN APP \"Wild IP\" \"WildIp.App\" aGVsbG8=\n";
        let (rewritten, records) = extract_app_records(text, &name("example.com."), 300).unwrap();
        assert!(!rewritten.contains("APP \""));
        assert!(rewritten.contains("$ORIGIN"));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, name("www.example.com."));
        assert_eq!(records[0].ttl, 300);
        let app = AppRecordData::from_record(&records[0]).unwrap();
        assert_eq!(app.app_name(), "Wild IP");
        assert_eq!(app.class_path(), "WildIp.App");
        assert_eq!(app.data(), "hello");
    }

    #[test]
    fn extracts_generic_type() {
        let app = AppRecordData::new("app", "Class", "data").unwrap();
        let bytes = app.encode().unwrap();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let text = format!("sub 120 IN TYPE65282 \\# {} {}\n", bytes.len(), hex);
        let (_, records) = extract_app_records(&text, &name("example.com."), 300).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].ttl, 120);
        assert_eq!(AppRecordData::from_record(&records[0]), Some(app));
    }

    #[test]
    fn owner_and_ttl_defaults_follow_bind_rules() {
        let text = "first A 192.0.2.1\n  APP \"app\" \"Class\" -\n";
        let (_, records) = extract_app_records(text, &name("example.com."), 42).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, name("first.example.com."));
        assert_eq!(records[0].ttl, 42);
    }

    #[test]
    fn multiline_app_is_extracted() {
        let text = "www 300 IN APP \"Wild IP\" \"WildIp.App\" (\n  aGVsbG8=\n)\n";
        let (rewritten, records) = extract_app_records(text, &name("example.com."), 300).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            AppRecordData::from_record(&records[0]).unwrap().data(),
            "hello"
        );
        // Three physical lines became three comments.
        assert_eq!(rewritten.lines().count(), 3);
        assert!(rewritten.lines().all(|line| line.starts_with(';')));
    }

    #[test]
    fn malformed_app_lines_are_rejected() {
        for text in [
            "www IN APP \"app\" \"Class\"\n",             // missing data
            "www IN APP \"\" \"Class\" -\n",              // empty app name
            "www IN APP \"app\" \"Class\" not-base64!\n", // bad base64
            "www IN APP \"app\" \"Class\" - extra\n",     // trailing token
            "www CH APP \"app\" \"Class\" -\n",           // wrong class
            "www IN TYPE65282 \\# 2 ff\n",                // length mismatch
            "www IN TYPE65282 \\# 3 010201\n",            // bad version
        ] {
            assert!(
                extract_app_records(text, &name("example.com."), 300).is_err(),
                "accepted {text:?}"
            );
        }
    }

    #[test]
    fn record_text_renders_app_and_generic_unknown() {
        let app = AppRecordData::new("Wild IP", "WildIp.App", "data").unwrap();
        let record = app.to_record(name("www.example.com."), 60).unwrap();
        let text = record_text(&record);
        assert!(text.starts_with("www.example.com. 60 IN APP \"Wild IP\" \"WildIp.App\" "));

        let broken = Record::from_rdata(
            name("bad.example.com."),
            60,
            RData::Unknown {
                code: APP_RECORD_TYPE,
                rdata: NULL::with(vec![9, 9, 9]),
            },
        );
        assert_eq!(
            record_text(&broken),
            "bad.example.com. 60 IN TYPE65282 \\# 3 090909"
        );
    }
}
