//! Bounded UTF-8 XML decoding shared by discovery formats.

pub(crate) const BODY_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("XML exceeds the 1 MiB body limit")]
    BodyLimit,
    #[error("Only UTF-8 XML is supported")]
    Encoding,
    #[error("XML exceeds the maximum element depth of 64")]
    Depth,
    #[error("Invalid XML: {0}")]
    Parse(String),
    #[error("Unexpected XML schema: {0}")]
    Schema(&'static str),
}

pub(crate) fn decode(bytes: &[u8]) -> Result<&str, Error> {
    if bytes.len() > BODY_LIMIT {
        return Err(Error::BodyLimit);
    }
    std::str::from_utf8(bytes)
        .map(|text| text.trim_start_matches('\u{feff}'))
        .map_err(|_| Error::Encoding)
}

pub(crate) fn parse(text: &str) -> Result<roxmltree::Document<'_>, Error> {
    if text.len() > BODY_LIMIT {
        return Err(Error::BodyLimit);
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(declaration) = text
        .strip_prefix("<?xml")
        .and_then(|tail| tail.split_once("?>").map(|(head, _)| head))
    {
        let declaration = declaration.to_ascii_lowercase();
        if let Some((_, tail)) = declaration.split_once("encoding") {
            let tail = tail
                .trim_start()
                .strip_prefix('=')
                .ok_or(Error::Encoding)?
                .trim_start();
            let quote = tail.chars().next().ok_or(Error::Encoding)?;
            if !matches!(quote, '\'' | '"') {
                return Err(Error::Encoding);
            }
            let encoding = tail[1..].split(quote).next().ok_or(Error::Encoding)?;
            if !encoding.eq_ignore_ascii_case("utf-8") {
                return Err(Error::Encoding);
            }
        }
    }
    let document = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 20_000,
        },
    )
    .map_err(|error| Error::Parse(error.to_string()))?;
    for node in document.descendants().filter(|node| node.is_element()) {
        if node
            .ancestors()
            .filter(|node| node.is_element())
            .take(65)
            .count()
            > 64
        {
            return Err(Error::Depth);
        }
    }
    Ok(document)
}

pub(crate) fn text(node: roxmltree::Node<'_, '_>) -> String {
    node.text()
        .unwrap_or_default()
        .trim()
        .chars()
        .take(2048)
        .collect()
}

pub(crate) fn child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children().find(|child| {
        child.is_element()
            && child.tag_name().name() == name
            && child.tag_name().namespace() == node.tag_name().namespace()
    })
}

pub(crate) fn value(node: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    child(node, name)
        .map(text)
        .filter(|value| !value.is_empty())
}

pub(crate) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_untrusted_xml_and_rejects_entity_definitions() {
        assert!(parse(&"x".repeat(BODY_LIMIT + 1)).is_err());
        assert!(parse("<!DOCTYPE x [<!ENTITY x 'secret'>]><x>&x;</x>").is_err());
        let deep = format!("{}{}", "<x>".repeat(65), "</x>".repeat(65));
        assert!(matches!(parse(&deep), Err(Error::Depth)));
        let many = format!("<root>{}</root>", "<x/>".repeat(20_001));
        assert!(parse(&many).is_err());
        assert_eq!(
            parse("<x>a&amp;b</x>").unwrap().root_element().text(),
            Some("a&b")
        );
    }

    #[test]
    fn encoding_is_explicit() {
        assert!(parse("<?xml version='1.0' encoding='ISO-8859-1'?><x/>").is_err());
        assert!(parse("<?xml version='1.0' encoding='UTF-8'?><x/>").is_ok());
        assert!(decode(&[0xff, 0xfe, 0, 0]).is_err());
        assert_eq!(decode(b"\xef\xbb\xbf<x/>").unwrap(), "<x/>");
    }
}
