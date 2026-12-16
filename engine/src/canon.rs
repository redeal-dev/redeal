//! Strict RFC 8259 integer-only parser and RFC 8785 JCS serializer.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_DEPTH: usize = 64;

/// Errors carry closed codes mapped by callers to HTTP errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonError {
    InvalidJson,
    NonIntegerNumber,
}

impl CanonError {
    pub fn code(self) -> &'static str {
        match self {
            CanonError::InvalidJson => "INVALID_JSON",
            CanonError::NonIntegerNumber => "NON_INTEGER_NUMBER",
        }
    }
}

/// One object field. Objects are sorted by UTF-16 code units at JCS time.
#[derive(Clone, Debug, Default, Zeroize, ZeroizeOnDrop)]
pub struct CanonField {
    pub key: String,
    pub val: CanonValue,
}

impl CanonField {
    pub fn new(key: impl Into<String>, val: CanonValue) -> Self {
        CanonField {
            key: key.into(),
            val,
        }
    }
}

///_canonical value. Integers span `i64::MIN..=u64::MAX` via `i128`.
#[derive(Clone, Debug, Default, Zeroize, ZeroizeOnDrop)]
pub enum CanonValue {
    #[default]
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<CanonValue>),
    Object(Vec<CanonField>),
}

impl CanonValue {
    pub fn int(v: i128) -> CanonValue {
        CanonValue::Int(v)
    }
    pub fn string(s: impl Into<String>) -> CanonValue {
        CanonValue::Str(s.into())
    }
    pub fn object(fields: Vec<CanonField>) -> CanonValue {
        CanonValue::Object(fields)
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            CanonValue::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            CanonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i128> {
        match self {
            CanonValue::Int(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[CanonValue]> {
        match self {
            CanonValue::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_object(&self) -> Option<&[CanonField]> {
        match self {
            CanonValue::Object(o) => Some(o),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&CanonValue> {
        match self {
            CanonValue::Object(fields) => fields.iter().find(|f| f.key == key).map(|f| &f.val),
            _ => None,
        }
    }

    /// RFC 8785 serialization into `out` (no intermediate allocation).
    pub fn write_jcs(&self, out: &mut Vec<u8>) {
        match self {
            CanonValue::Null => out.extend_from_slice(b"null"),
            CanonValue::Bool(true) => out.extend_from_slice(b"true"),
            CanonValue::Bool(false) => out.extend_from_slice(b"false"),
            CanonValue::Int(v) => write_i128(*v, out),
            CanonValue::Str(s) => write_json_string(s, out),
            CanonValue::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.write_jcs(out);
                }
                out.push(b']');
            }
            CanonValue::Object(fields) => {
                let mut refs: Vec<&CanonField> = fields.iter().collect();
                refs.sort_by(|a, b| a.key.encode_utf16().cmp(b.key.encode_utf16()));
                out.push(b'{');
                for (n, f) in refs.iter().enumerate() {
                    if n > 0 {
                        out.push(b',');
                    }
                    write_json_string(&f.key, out);
                    out.push(b':');
                    f.val.write_jcs(out);
                }
                out.push(b'}');
            }
        }
    }

    pub fn to_jcs(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_jcs(&mut out);
        out
    }

    /// Exact RFC 8785 byte length without intermediate allocations.
    pub fn jcs_len(&self) -> usize {
        match self {
            CanonValue::Null | CanonValue::Bool(true) => 4,
            CanonValue::Bool(false) => 5,
            CanonValue::Int(v) => i128_jcs_len(*v),
            CanonValue::Str(s) => json_string_jcs_len(s),
            CanonValue::Array(items) => {
                2 + items.len().saturating_sub(1)
                    + items.iter().map(CanonValue::jcs_len).sum::<usize>()
            }
            CanonValue::Object(fields) => {
                2 + fields.len().saturating_sub(1)
                    + fields
                        .iter()
                        .map(|f| json_string_jcs_len(&f.key) + 1 + f.val.jcs_len())
                        .sum::<usize>()
            }
        }
    }
}

fn i128_jcs_len(mut v: i128) -> usize {
    if v == 0 {
        return 1;
    }
    let mut len = usize::from(v < 0);
    while v != 0 {
        v /= 10;
        len += 1;
    }
    len
}

fn json_string_jcs_len(s: &str) -> usize {
    let mut len = 2;
    for ch in s.chars() {
        len += match ch {
            '"' | '\\' | '\u{0008}' | '\t' | '\n' | '\u{000c}' | '\r' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
    }
    len
}

fn write_i128(mut v: i128, out: &mut Vec<u8>) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 40];
    let neg = v < 0;
    let mut i = buf.len();
    while v != 0 && i > 0 {
        i -= 1;
        let rem = (v % 10).unsigned_abs() as u8;
        v /= 10;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + rem;
        }
    }
    if neg && i > 0 {
        i -= 1;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'-';
        }
    }
    if let Some(slice) = buf.get(i..) {
        out.extend_from_slice(slice);
    }
    buf.zeroize();
}

fn write_json_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{000c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let b = c as usize;
                let hi = HEX.get((b >> 4) & 0x0f).copied().unwrap_or(b'0');
                let lo = HEX.get(b & 0x0f).copied().unwrap_or(b'0');
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Byte-index parser over caller's UTF-8 buffer (no secret copies).
struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

type PResult<T> = Result<T, CanonError>;

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.src.get(self.pos..)?.chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, want: char) -> PResult<()> {
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(CanonError::InvalidJson)
        }
    }

    fn parse_value(&mut self, depth: usize) -> PResult<CanonValue> {
        if depth > MAX_DEPTH {
            return Err(CanonError::InvalidJson);
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => self.parse_object(depth),
            Some('[') => self.parse_array(depth),
            Some('"') => Ok(CanonValue::Str(self.parse_string()?)),
            Some('t') => self.parse_lit("true", CanonValue::Bool(true)),
            Some('f') => self.parse_lit("false", CanonValue::Bool(false)),
            Some('n') => self.parse_lit("null", CanonValue::Null),
            Some(c) if c == '-' || c == '+' || c.is_ascii_digit() => self.parse_number(),
            _ => Err(CanonError::InvalidJson),
        }
    }

    fn parse_lit(&mut self, lit: &str, value: CanonValue) -> PResult<CanonValue> {
        for want in lit.chars() {
            if self.bump() != Some(want) {
                return Err(CanonError::InvalidJson);
            }
        }
        Ok(value)
    }

    fn parse_array(&mut self, depth: usize) -> PResult<CanonValue> {
        self.expect('[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(CanonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.bump() {
                Some(',') => {}
                Some(']') => break,
                _ => return Err(CanonError::InvalidJson),
            }
        }
        Ok(CanonValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> PResult<CanonValue> {
        self.expect('{')?;
        let mut fields: Vec<CanonField> = Vec::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(CanonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if fields.iter().any(|f| f.key == key) {
                return Err(CanonError::InvalidJson);
            }
            self.skip_ws();
            self.expect(':')?;
            let val = self.parse_value(depth + 1)?;
            fields.push(CanonField::new(key, val));
            self.skip_ws();
            match self.bump() {
                Some(',') => {}
                Some('}') => break,
                _ => return Err(CanonError::InvalidJson),
            }
        }
        Ok(CanonValue::Object(fields))
    }

    fn parse_hex4(&mut self) -> PResult<u32> {
        let mut value: u32 = 0;
        for _ in 0..4 {
            let c = self.bump().ok_or(CanonError::InvalidJson)?;
            let digit = c.to_digit(16).ok_or(CanonError::InvalidJson)?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn parse_escape(&mut self, out: &mut Zeroizing<String>) -> PResult<()> {
        match self.bump() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000c}'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let unit = self.parse_hex4()?;
                if (0xD800..0xDC00).contains(&unit) {
                    if self.bump() != Some('\\') || self.bump() != Some('u') {
                        return Err(CanonError::InvalidJson);
                    }
                    let low = self.parse_hex4()?;
                    if !(0xDC00..0xE000).contains(&low) {
                        return Err(CanonError::InvalidJson);
                    }
                    let combined = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                    let ch = char::from_u32(combined).ok_or(CanonError::InvalidJson)?;
                    out.push(ch);
                } else if (0xDC00..0xE000).contains(&unit) {
                    return Err(CanonError::InvalidJson);
                } else {
                    let ch = char::from_u32(unit).ok_or(CanonError::InvalidJson)?;
                    out.push(ch);
                }
            }
            _ => return Err(CanonError::InvalidJson),
        }
        Ok(())
    }

    fn parse_string(&mut self) -> PResult<String> {
        self.expect('"')?;
        let rest = self.src.get(self.pos..).unwrap_or("");
        let mut cap = 0usize;
        let mut esc = false;
        for b in rest.bytes() {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                break;
            }
            cap += 1;
        }
        let mut out = Zeroizing::new(String::with_capacity(cap));
        loop {
            match self.bump() {
                None => return Err(CanonError::InvalidJson),
                Some('"') => break,
                Some('\\') => self.parse_escape(&mut out)?,
                Some(c) if (c as u32) < 0x20 => return Err(CanonError::InvalidJson),
                Some(c) => out.push(c),
            }
        }
        Ok(std::mem::take(&mut *out))
    }

    fn parse_number(&mut self) -> PResult<CanonValue> {
        let negative = match self.peek() {
            Some('+') => return Err(CanonError::NonIntegerNumber),
            Some('-') => {
                self.pos += 1;
                true
            }
            _ => false,
        };
        let first = self.bump().ok_or(CanonError::InvalidJson)?;
        if !first.is_ascii_digit() {
            return Err(CanonError::InvalidJson);
        }
        let mut magnitude: i128 = (first as i128) - ('0' as i128);
        let mut overflow = false;
        if first == '0' {
            if matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                return Err(CanonError::NonIntegerNumber);
            }
        } else {
            while let Some(c) = self.peek() {
                if !c.is_ascii_digit() {
                    break;
                }
                self.pos += 1;
                let d = (c as i128) - ('0' as i128);
                match magnitude.checked_mul(10).and_then(|m| m.checked_add(d)) {
                    Some(v) => magnitude = v,
                    None => overflow = true,
                }
            }
        }
        if matches!(self.peek(), Some('.' | 'e' | 'E')) {
            return Err(CanonError::NonIntegerNumber);
        }
        if overflow {
            return Err(CanonError::NonIntegerNumber);
        }
        let value = if negative { -magnitude } else { magnitude };
        if value < i64::MIN as i128 || value > u64::MAX as i128 {
            return Err(CanonError::NonIntegerNumber);
        }
        Ok(CanonValue::Int(value))
    }
}

/// Parse strict JSON text. Invalid UTF-8 maps to `InvalidJson`.
pub fn parse(input: &[u8]) -> PResult<CanonValue> {
    let src = std::str::from_utf8(input).map_err(|_| CanonError::InvalidJson)?;
    let mut parser = Parser { src, pos: 0 };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(CanonError::InvalidJson);
    }
    Ok(value)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let Some(c) = HEX.get((b >> 4) as usize) {
            out.push(*c as char);
        }
        if let Some(c) = HEX.get((b & 0x0f) as usize) {
            out.push(*c as char);
        }
    }
    out
}

/// Zeroizing lowercase hex decode; wipes partial buffer on error.
pub fn decode_hex_lower_zeroizing(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len() / 2));
    let mut i = 0;
    while i < raw.len() {
        let hi = nibble(*raw.get(i)?)?;
        let lo = nibble(*raw.get(i + 1)?)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

/// Strict lowercase hex decode; rejects uppercase, odd length, non-hex.
pub fn decode_hex_lower(s: &str) -> Option<Vec<u8>> {
    decode_hex_lower_zeroizing(s).map(|z| z.to_vec())
}

pub fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
