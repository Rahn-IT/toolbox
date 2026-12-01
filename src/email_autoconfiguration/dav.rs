use std::collections::BTreeSet;

use reqwest::Url;

#[derive(Clone, Debug, Default)]
pub(super) struct Path {
    pub value: Option<String>,
    pub notes: Vec<String>,
    pub invalid: bool,
}

pub(super) fn path(records: &[Vec<Vec<u8>>]) -> Path {
    let mut result = Path::default();
    let mut paths = BTreeSet::new();
    for record in records {
        let mut keys = BTreeSet::new();
        for attribute in record {
            let Some(separator) = attribute.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let key = String::from_utf8_lossy(&attribute[..separator]).to_ascii_lowercase();
            if !keys.insert(key.clone()) {
                result
                    .notes
                    .push(format!("Duplicate TXT key {key}; first value retained"));
                continue;
            }
            if key != "path" {
                continue;
            }
            match std::str::from_utf8(&attribute[separator + 1..]) {
                Ok(value) if valid(value) => {
                    paths.insert(value.to_owned());
                }
                _ => {
                    result.invalid = true;
                    result.notes.push("Malformed DAV TXT path".into());
                }
            }
        }
    }
    if paths.len() > 1 {
        result.invalid = true;
        result.notes.push("Conflicting DAV TXT path records".into());
    } else {
        result.value = paths.into_iter().next();
    }
    result
}

fn valid(path: &str) -> bool {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
        || path.chars().any(|character| character.is_control())
    {
        return false;
    }
    let bytes = path.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'%'
            && (index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit())
        {
            return false;
        }
    }
    true
}

pub(super) fn url(host: &str, port: u16, secure: bool, path: &str) -> Result<Url, &'static str> {
    if !valid(path) {
        return Err("Malformed DAV path");
    }
    let mut url = Url::parse(&format!(
        "{}://{host}:{port}/",
        if secure { "https" } else { "http" }
    ))
    .map_err(|_| "Malformed DAV target")?;
    let (path, query) = path
        .split_once('?')
        .map_or((path, None), |(path, query)| (path, Some(query)));
    url.set_path(path);
    url.set_query(query);
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_strings_are_attributes_and_duplicate_first_wins() {
        let result = path(&[vec![
            b"path=/dav".to_vec(),
            b"version=1".to_vec(),
            b"PATH=/other".to_vec(),
        ]]);
        assert_eq!(result.value.as_deref(), Some("/dav"));
        assert!(!result.invalid);
        assert_eq!(result.notes.len(), 1);
    }

    #[test]
    fn path_cannot_change_origin_or_advertised_transport() {
        for path in [
            "//evil.test/dav",
            "https://evil.test",
            "/dav#fragment",
            "/bad%2",
            "/\\evil.test",
        ] {
            assert!(url("dav.example.test", 8080, false, path).is_err());
        }
        let target = url("dav.example.test", 8080, false, "/dav?x=1").unwrap();
        assert_eq!(target.as_str(), "http://dav.example.test:8080/dav?x=1");
    }
}
