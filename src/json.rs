//! Hand-rolled JSON: parser + Python-parity canonical writer (zero deps).
//!
//! Canonical form matches `json.dumps(obj, sort_keys=True, separators=(",", ":"))`
//! byte-for-byte: keys sorted by UTF-8 byte order (== Python's code-point order for
//! valid UTF-8), compact separators, `ensure_ascii=True` escapes, and the
//! int/float distinction preserved (JSON `1` stays `1`, `1.0` stays `1.0`).
//! Numbers keep their ORIGINAL source token so re-hashing a parsed tape record
//! reproduces the exact bytes the producer wrote. Float repr parity: shortest
//! round-trip DIGITS now match CPython `repr`/ryū including the round-half-even
//! tie (0.2.1 — jb0-conformance-differential.md §3.1 case 40; 43/43 vectors
//! byte-pinned in tests/canonical_vectors.rs). The exponent-band SPELLING
//! versus ryū remains open — see README "Canonicalization", design doc §6 Q6.

/// A JSON value. `Obj` preserves insertion order; the canonical writer sorts.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Raw numeric token text ("17", "1.33", "6.02e23").
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Num(t) => t.parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Num(t) => t.parse::<u64>().ok(),
            _ => None,
        }
    }

    /// Signed integer token without float round-trip (unix-ns timestamps
    /// must never pass through f64 — house rule, prereg ledger.rs:33).
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Num(t) => t.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Value]> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }

    /// Shortest-roundtrip token for a float we generate ourselves (`.0` suffix
    /// preserved for integral floats, like Python `repr`/`json.dumps`).
    pub fn num_f(x: f64) -> Value {
        Value::Num(f64_token(x))
    }

    pub fn num_u(x: u64) -> Value {
        Value::Num(x.to_string())
    }

    /// Signed integer token (mtime_ns/ctime_ns live in the i64 domain).
    pub fn num_i(x: i64) -> Value {
        Value::Num(x.to_string())
    }

    pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
        Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    pub fn parse(text: &str) -> Result<Value, String> {
        let b = text.as_bytes();
        let mut p = P { b, i: 0 };
        p.ws();
        let v = p.value()?;
        p.ws();
        if p.i != b.len() {
            return Err(format!("trailing bytes at offset {}", p.i));
        }
        Ok(v)
    }

    /// Canonical bytes (sorted keys, compact) — the tape-chain hash input.
    pub fn canonical(&self) -> String {
        let mut s = String::new();
        self.write_canon(&mut s);
        s
    }

    fn write_canon(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Num(t) => write_canon_num(t, out),
            Value::Str(s) => escape_json(s, out),
            Value::Arr(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_canon(out);
                }
                out.push(']');
            }
            Value::Obj(m) => {
                let mut keys: Vec<&String> = m.iter().map(|(k, _)| k).collect();
                keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    escape_json(k, out);
                    out.push(':');
                    m.iter()
                        .find(|(kk, _)| kk == *k)
                        .map(|(_, v)| v)
                        .unwrap()
                        .write_canon(out);
                }
                out.push('}');
            }
        }
    }

    /// Human-readable pretty JSON, insertion order (envelope stdout form).
    pub fn pretty(&self) -> String {
        let mut s = String::new();
        self.write_pretty(&mut s, 0);
        s
    }

    fn write_pretty(&self, out: &mut String, depth: usize) {
        let ind = "  ".repeat(depth + 1);
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Num(t) => out.push_str(t),
            Value::Str(s) => escape_json(s, out),
            Value::Arr(a) => {
                if a.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str(&ind);
                    v.write_pretty(out, depth + 1);
                }
                out.push('\n');
                out.push_str(&"  ".repeat(depth));
                out.push(']');
            }
            Value::Obj(m) => {
                if m.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str(&ind);
                    escape_json(k, out);
                    out.push_str(": ");
                    v.write_pretty(out, depth + 1);
                }
                out.push('\n');
                out.push_str(&"  ".repeat(depth));
                out.push('}');
            }
        }
    }
}

/// Shortest round-trip float token in Python-`repr` style — REQUIRED for tape
/// chain parity: `json.dumps(json.loads(s))` normalizes floats through repr
/// (`1.00000000000000000` -> `1.0`, `1e2` -> `100.0`, `1e16` -> `1e+16`).
pub fn f64_token(x: f64) -> String {
    if !x.is_finite() {
        return "0.0".to_string(); // JSON has no inf/NaN; refuse to emit invalid JSON
    }
    py_float(x)
}

/// Python-identical float rendering for finite x.
///
/// Digits come from Rust std's shortest round-trip (`{:e}`) plus the
/// round-half-even tie correction in [`tie_even_digit`]: at an exact decimal
/// midpoint between the two adjacent shortest forms, std rounds up to the
/// odd digit while CPython `repr` / ryū take the even one (0.2.1 fix,
/// jb0-conformance-differential.md §3.1 — case 40 broke the tape.py
/// byte-parity promise otherwise). Spelling bands are unchanged.
pub fn py_float(x: f64) -> String {
    let neg = x < 0.0 || (x == 0.0 && x.is_sign_negative());
    let ax = x.abs();
    let e = format!("{:e}", ax); // shortest round-trip, "d[.ddd]eEX"
    let (mant, exps) = e.split_once('e').unwrap_or(("0", "0"));
    let exp: i32 = exps.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0').to_string();
    let digits = if digits.is_empty() {
        "0".to_string()
    } else {
        digits
    };
    let decpt: i32 = exp + 1;
    let digits = tie_even_digit(ax, digits, decpt);
    let mut s = String::new();
    if ax == 0.0 {
        s.push_str("0.0");
    } else if !(-3..=16).contains(&decpt) {
        s.push_str(&digits[..1]);
        if digits.len() > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        let e2 = decpt - 1;
        s.push_str(&format!(
            "e{}{:02}",
            if e2 < 0 { '-' } else { '+' },
            e2.abs()
        ));
    } else if decpt <= 0 {
        s.push_str("0.");
        s.push_str(&"0".repeat((-decpt) as usize));
        s.push_str(&digits);
    } else if (decpt as usize) >= digits.len() {
        s.push_str(&digits);
        s.push_str(&"0".repeat(decpt as usize - digits.len()));
        s.push_str(".0");
    } else {
        s.push_str(&digits[..decpt as usize]);
        s.push('.');
        s.push_str(&digits[decpt as usize..]);
    }
    if neg {
        s.insert(0, '-');
    }
    s
}

/// David Gay / ryū tie correction (jb0-conformance-differential.md §3.1,
/// quilt main canonical-vectors case 40, added upstream by 971f9f1 2026-12-24):
/// when the double's exact value sits at a decimal midpoint between the two
/// adjacent shortest round-trip forms, Rust std's `{:e}` resolves the tie
/// upward and emits the ODD last digit, while CPython `repr`, `json.dumps`,
/// and ryū take the EVEN digit (`574536394552473.25` → `574536394552473.2`,
/// not `...473.3`). Everything else passes through byte-identical, so the
/// Python-repr spelling bands stay exactly as documented (README
/// §Canonicalization, differential §3.2 KNOWN-LIMIT classes — unchanged).
///
/// The midpoint test is exact and bignum-free: writing `ax = m * 2^e2` with
/// `m` odd (subnormals: `m * 2^-1074`), the exact decimal expansion of ax has
/// `den = -(e2 + trailing_zeros(m))` fractional digits, and it ends in a lone
/// `5` one place below the last significant digit — an exact tie between the
/// two adjacent `digits.len()`-digit forms — iff
/// `den == digits.len() + 1 - decpt`. Then exactly one even-digit neighbor
/// round-trips back to ax; that one is the repr digit. Validated against
/// CPython `repr()` on 2.4M doubles (differential harness, 0 mismatches).
fn tie_even_digit(ax: f64, digits: String, decpt: i32) -> String {
    let d = match digits.as_bytes().last() {
        Some(b'1') | Some(b'3') | Some(b'5') | Some(b'7') | Some(b'9') => {
            (*digits.as_bytes().last().unwrap() - b'0') as i32
        }
        _ => return digits, // even/zero final digit: std already matches repr
    };
    let bits = ax.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let (mant, e2) = if raw_exp == 0 {
        (bits & ((1u64 << 52) - 1), -1074)
    } else {
        (bits | (1u64 << 52), raw_exp - 1075)
    };
    if mant == 0 {
        return digits; // zero: no tie possible
    }
    let den = -(e2 + mant.trailing_zeros() as i32);
    if den != digits.len() as i32 + 1 - decpt {
        return digits; // not a midpoint: the shortest form is unique
    }
    let mut hits = 0usize;
    let mut pick = String::new();
    for nd in [d - 1, d + 1] {
        if !(0..=9).contains(&nd) {
            continue;
        }
        let mut cand = digits.clone();
        cand.pop();
        cand.push((b'0' + nd as u8) as char);
        if format!("{}e{}", cand, decpt - digits.len() as i32).parse::<f64>() == Ok(ax) {
            hits += 1;
            pick = cand;
        }
    }
    if hits == 1 {
        pick
    } else {
        digits
    } // ambiguous (never observed): keep std
}

/// Canonical numeric token: pure-integer literals pass through untouched (Python
/// keeps arbitrary-precision ints verbatim); anything with `.`/`e` re-emits via
/// Python repr. `-0` collapses to `0` like Python.
fn write_canon_num(t: &str, out: &mut String) {
    let is_int = t.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        && !t.contains('.')
        && !t.contains('e')
        && !t.is_empty();
    if is_int {
        if t == "-0" {
            out.push('0');
        } else {
            out.push_str(t);
        }
        return;
    }
    match t.parse::<f64>() {
        Ok(x) if x.is_finite() => out.push_str(&py_float(x)),
        _ => out.push_str(t),
    }
}

/// Escape a string exactly like Python `json.dumps` with `ensure_ascii=True`.
pub fn escape_json(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let v = cp - 0x1_0000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xD800 + (v >> 10),
                        0xDC00 + (v & 0x3FF)
                    ));
                }
            }
        }
    }
    out.push('"');
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn value(&mut self) -> Result<Value, String> {
        self.ws();
        let c = *self.b.get(self.i).ok_or("unexpected end of input")?;
        match c {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.lit("true", Value::Bool(true)),
            b'f' => self.lit("false", Value::Bool(false)),
            b'n' => self.lit("null", Value::Null),
            _ if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(format!(
                "unexpected byte {:?} at offset {}",
                c as char, self.i
            )),
        }
    }

    fn lit(&mut self, w: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            Err(format!("invalid literal at offset {}", self.i))
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len()
            && matches!(
                self.b[self.i],
                b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
            )
        {
            self.i += 1;
        }
        let tok = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        if tok.parse::<f64>().is_err() || tok.is_empty() {
            return Err(format!("invalid number {:?}", tok));
        }
        Ok(Value::Num(tok.to_string()))
    }

    fn string(&mut self) -> Result<String, String> {
        if self.b[self.i] != b'"' {
            return Err(format!("expected string at offset {}", self.i));
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = *self.b.get(self.i).ok_or("unterminated string")?;
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("bad escape")?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // surrogate pair
                                if self.b.get(self.i) == Some(&b'\\')
                                    && self.b.get(self.i + 1) == Some(&b'u')
                                {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let full = 0x1_0000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(full).unwrap_or('\u{fffd}'));
                                    } else {
                                        out.push('\u{fffd}');
                                        out.push('\u{fffd}');
                                    }
                                } else {
                                    out.push('\u{fffd}');
                                }
                            } else {
                                out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                            }
                        }
                        _ => return Err(format!("bad escape \\{}", e as char)),
                    }
                }
                _ => {
                    // UTF-8 continuation: copy the original byte span.
                    let start = self.i - 1;
                    let len = utf8_len(c);
                    self.i = start + len;
                    if self.i > self.b.len() {
                        return Err("invalid utf-8".into());
                    }
                    out.push_str(
                        std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?,
                    );
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() {
            return Err("bad \\u escape".into());
        }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|e| e.to_string())?;
        let v = u32::from_str_radix(s, 16).map_err(|_| format!("bad \\u{:?}", s))?;
        self.i += 4;
        Ok(v)
    }

    fn object(&mut self) -> Result<Value, String> {
        self.i += 1; // {
        let mut m: Vec<(String, Value)> = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Value::Obj(m));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err(format!("expected ':' after key at offset {}", self.i));
            }
            self.i += 1;
            let v = self.value()?;
            m.push((k, v));
            self.ws();
            match self.b.get(self.i) {
                Some(&b',') => self.i += 1,
                Some(&b'}') => {
                    self.i += 1;
                    return Ok(Value::Obj(m));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.i)),
            }
        }
    }

    fn array(&mut self) -> Result<Value, String> {
        self.i += 1; // [
        let mut a: Vec<Value> = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Value::Arr(a));
        }
        loop {
            let v = self.value()?;
            a.push(v);
            self.ws();
            match self.b.get(self.i) {
                Some(&b',') => self.i += 1,
                Some(&b']') => {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.i)),
            }
        }
    }
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >= 0xF0 {
        4
    } else if b >= 0xE0 {
        3
    } else if b >= 0xC0 {
        2
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matches_python_dumps() {
        // json.dumps({"b":1,"a":[1.5,true,null,"\u00e9","x\ny"],"c":{}}, sort_keys=True, separators=(",",":"))
        let v = Value::parse(r#"{"c":{}, "b":1, "a":[1.5,true,null,"é","x\ny"]}"#).unwrap();
        assert_eq!(
            v.canonical(),
            r#"{"a":[1.5,true,null,"\u00e9","x\ny"],"b":1,"c":{}}"#
        );
    }

    #[test]
    fn int_float_distinction_preserved() {
        let v = Value::parse(r#"{"i":1,"f":1.0,"e":1e2}"#).unwrap();
        assert_eq!(v.canonical(), r#"{"e":100.0,"f":1.0,"i":1}"#); // python-normalized
        assert_eq!(
            Value::parse(r#"{"c":1.00000000000000000}"#)
                .unwrap()
                .canonical(),
            r#"{"c":1.0}"#
        );
        assert_eq!(
            Value::parse(r#"{"b":10000000000000000.0}"#)
                .unwrap()
                .canonical(),
            r#"{"b":1e+16}"#
        );
        assert_eq!(
            Value::parse(r#"{"n":10000000000000000}"#)
                .unwrap()
                .canonical(),
            r#"{"n":10000000000000000}"#
        ); // int verbatim
    }

    #[test]
    fn py_float_matches_python_repr() {
        assert_eq!(py_float(1.5), "1.5");
        assert_eq!(py_float(0.0001), "0.0001");
        assert_eq!(py_float(1e-5), "1e-05");
        assert_eq!(py_float(1e16), "1e+16");
        assert_eq!(py_float(1e15), "1000000000000000.0");
        assert_eq!(py_float(-0.0), "-0.0");
        assert_eq!(py_float(1798622148.956295), "1798622148.956295");
        assert_eq!(py_float(1.33), "1.33");
        assert_eq!(py_float(10.6), "10.6");
    }

    #[test]
    fn py_float_tie_digit_matches_python_repr() {
        // jb0-conformance-differential.md §3.1, quilt main canonical-vectors case
        // 40 ("an exact tie between two shortest forms takes the even digit",
        // upstream 971f9f1): the double nearest 574536394552473.2 is exactly
        // 574536394552473.25 — Rust std {:e}/Display round that midpoint up to
        // the ODD digit (574536394552473.3); CPython repr/ryū take the EVEN one.
        // The .8 value is not a midpoint: unchanged.
        assert_eq!(py_float(574536394552473.2), "574536394552473.2");
        assert_eq!(py_float(-574536394552473.8), "-574536394552473.8");
        assert_eq!(f64_token(574536394552473.2), "574536394552473.2");
        // canonical() of the exact case-40 vector — the tape.py byte-parity
        // promise this crate froze in json.rs's header (broken in 0.2.0):
        let v = Value::parse("[574536394552473.2, -574536394552473.8]").unwrap();
        assert_eq!(v.canonical(), "[574536394552473.2,-574536394552473.8]");
        // mined tie samples from the 2M-double scan (repr() cross-verified):
        assert_eq!(py_float(1658206780088562.2), "1658206780088562.2");
        assert_eq!(py_float(662936471232937.2), "662936471232937.2");
        assert_eq!(py_float(13804445983131.062), "13804445983131.062");
    }

    #[test]
    fn py_float_known_limit_bands_unchanged() {
        // Boundary classes from the differential §3.2 stay Python-repr-style
        // (they differ from ryū's minimal-width/plain spelling — KNOWN-LIMIT,
        // pinned by tests/canonical_vectors.rs; NOT touched by the tie fix):
        assert_eq!(py_float(1e-6), "1e-06"); // vs ryū "1e-6"
        assert_eq!(py_float(9.99999e-6), "9.99999e-06"); // vs ryū "9.99999e-6"
        assert_eq!(py_float(1e-5), "1e-05"); // kk=-4 band: vs ryū "0.00001"
        assert_eq!(py_float(1e-4), "0.0001");
        assert_eq!(py_float(1e16), "1e+16");
        assert_eq!(py_float(5e-324), "5e-324"); // subnormal: no tie possible
        assert_eq!(py_float(1.7976931348623157e308), "1.7976931348623157e+308"); // odd digit but NOT a midpoint
        assert_eq!(py_float(-0.0), "-0.0");
        assert_eq!(py_float(3000.5), "3000.5"); // exact dyadic, unique shortest
    }

    #[test]
    fn raw_token_roundtrip_byte_exact() {
        // Verifying an existing tape must re-hash the ORIGINAL bytes of numbers.
        let src =
            r#"{"measurement":{"wall_s":1.33},"prev_hash":"000","seq":0,"ts":1798622148.956295}"#;
        let v = Value::parse(src).unwrap();
        assert_eq!(v.canonical(), src); // already canonical: sorted, compact, raw tokens kept
    }

    #[test]
    fn f64_token_python_style() {
        assert_eq!(f64_token(1798673512.34), "1798673512.34");
        assert_eq!(f64_token(3.0), "3.0");
        assert_eq!(f64_token(0.5), "0.5");
    }

    #[test]
    fn escapes_match_python() {
        let v = Value::Str("a\u{1}b\u{7f}c".into());
        assert_eq!(v.canonical(), r#""a\u0001b\u007fc""#);
        let v = Value::Str("\u{1f600}".into()); // astral -> surrogate pair, like Python
        assert_eq!(v.canonical(), r#""\ud83d\ude00""#);
    }

    #[test]
    fn parse_errors() {
        assert!(Value::parse("{\"a\":}").is_err());
        assert!(Value::parse("[1,2").is_err());
        assert!(Value::parse("").is_err());
        assert!(Value::parse("{} extra").is_err());
    }
}
