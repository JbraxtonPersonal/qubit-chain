//! Just enough JSON writing for the API: no parsing, no numbers with decimals.

use std::fmt::Write;

/// A finished JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Json(String);

impl Json {
    pub fn null() -> Self {
        Json("null".into())
    }

    pub fn list(items: impl IntoIterator<Item = Json>) -> Self {
        let items: Vec<String> = items.into_iter().map(|j| j.0).collect();
        Json(format!("[{}]", items.join(",")))
    }

    /// Coins as text. Amounts go past what a JavaScript number can hold, and a
    /// reader that rounds a balance is worse than one that has to parse it.
    pub fn amount(value: u128) -> Self {
        Json(format!("\"{value}\""))
    }

    pub fn hex(bytes: &[u8]) -> Self {
        let mut out = String::with_capacity(bytes.len() * 2 + 2);
        out.push('"');
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out.push('"');
        Json(out)
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl From<u64> for Json {
    fn from(value: u64) -> Self {
        Json(value.to_string())
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Json(value.to_string())
    }
}

impl From<&str> for Json {
    fn from(text: &str) -> Self {
        let mut out = String::with_capacity(text.len() + 2);
        out.push('"');
        for c in text.chars() {
            match c {
                '"' | '\\' => {
                    out.push('\\');
                    out.push(c);
                }
                c if c.is_control() => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
        Json(out)
    }
}

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(value: Option<T>) -> Self {
        value.map_or_else(Json::null, Into::into)
    }
}

/// An object, in the order the fields are given.
pub fn object<const N: usize>(fields: [(&str, Json); N]) -> Json {
    let fields: Vec<String> = fields
        .into_iter()
        .map(|(name, value)| format!("{}:{}", Json::from(name).0, value.0))
        .collect();
    Json(format!("{{{}}}", fields.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_written_as_valid_json() {
        let json = object([
            ("height", 7u64.into()),
            ("coins", Json::amount(u128::MAX)),
            ("hash", Json::hex(&[0, 255])),
            ("none", None::<u64>.into()),
            ("list", Json::list([true.into(), "a\"\\\n".into()])),
        ]);
        assert_eq!(
            json.into_string(),
            r#"{"height":7,"coins":"340282366920938463463374607431768211455","hash":"00ff","none":null,"list":[true,"a\"\\\u000a"]}"#
        );
    }
}
