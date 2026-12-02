use super::{Error, Kind, Value};
use hickory_client::proto::{
    op::ResponseCode,
    rr::{Name, RData, RecordType},
};
use std::{collections::BTreeSet, net::SocketAddr};

pub(super) async fn records(
    server: SocketAddr,
    owner: String,
    kind: Kind,
) -> Result<Vec<Value>, Error> {
    let mut current =
        Name::from_utf8(&format!("{}.", owner.trim_end_matches('.'))).map_err(|_| Error::Name)?;
    let record_type = if kind == Kind::Mx {
        RecordType::MX
    } else {
        RecordType::TXT
    };
    let mut seen = BTreeSet::new();
    let mut aliases = 0;
    loop {
        if !seen.insert(current.to_lowercase().to_utf8()) {
            return Err(Error::Alias);
        }
        let response = crate::dns::Server::Plain(server)
            .query(current.clone(), record_type, true)
            .await
            .map_err(|error| Error::Dns(error.to_string()))?;
        match response.response_code() {
            ResponseCode::NXDomain => return Ok(Vec::new()),
            ResponseCode::NoError => {}
            code => return Err(Error::Dns(format!("DNS {code}"))),
        }
        let mut follow_up = false;
        loop {
            let values = select(
                kind,
                response
                    .answers()
                    .iter()
                    .filter(|record| record.name() == &current)
                    .map(|record| record.data()),
            )?;
            if !values.is_empty() {
                return Ok(values);
            }
            let next = response.answers().iter().find_map(|record| {
                if record.name() == &current
                    && let RData::CNAME(name) = record.data()
                {
                    Some(name.0.clone())
                } else {
                    None
                }
            });
            let Some(next) = next else {
                break;
            };
            aliases += 1;
            if aliases > 5 || seen.contains(&next.to_lowercase().to_utf8()) {
                return Err(Error::Alias);
            }
            current = next;
            if !response
                .answers()
                .iter()
                .any(|record| record.name() == &current)
            {
                follow_up = true;
                break;
            }
            seen.insert(current.to_lowercase().to_utf8());
        }
        if !follow_up {
            return Ok(Vec::new());
        }
    }
}

fn select<'a>(kind: Kind, records: impl Iterator<Item = &'a RData>) -> Result<Vec<Value>, Error> {
    let mut values = Vec::new();
    for data in records {
        match (kind, data) {
            (Kind::Mx, RData::MX(mx)) => values.push(Value::Mx {
                hostname: mx.exchange().to_utf8(),
                priority: mx.preference(),
            }),
            (Kind::Spf | Kind::Dmarc, RData::TXT(txt)) => {
                // TXT character strings are concatenated without inserting spaces.
                let bytes: Vec<_> = txt
                    .txt_data()
                    .iter()
                    .flat_map(|part| part.iter().copied())
                    .collect();
                let prefix = if kind == Kind::Spf {
                    b"v=spf1".as_slice()
                } else {
                    b"v=DMARC1".as_slice()
                };
                if bytes.len() < prefix.len() || !bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
                {
                    continue;
                }
                if bytes.get(prefix.len()).is_some_and(|byte| {
                    !byte.is_ascii_whitespace() && !(kind == Kind::Dmarc && *byte == b';')
                }) {
                    continue;
                }
                values.push(Value::Text(
                    String::from_utf8(bytes).map_err(|_| Error::Text)?,
                ));
            }
            _ => {}
        }
    }
    if kind == Kind::Mx {
        values.sort_by_key(|value| match value {
            Value::Mx { priority, hostname } => (*priority, hostname.clone()),
            _ => unreachable!(),
        });
    }
    Ok(values)
}

pub(super) fn spf_warnings(value: &str) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    for token in value.split_ascii_whitespace().skip(1) {
        let warning = if token.eq_ignore_ascii_case("+all") || token.eq_ignore_ascii_case("all") {
            "+all"
        } else if token.eq_ignore_ascii_case("?all") {
            "?all"
        } else {
            continue;
        };
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    warnings
}

pub(super) fn includes(value: &str) -> Vec<&str> {
    value
        .split_ascii_whitespace()
        .skip(1)
        .filter_map(|token| {
            let token = token.strip_prefix(['+', '-', '~', '?']).unwrap_or(token);
            let (mechanism, domain) = token.split_once(':')?;
            mechanism.eq_ignore_ascii_case("include").then_some(domain)
        })
        .collect()
}

pub(super) fn include_domain(raw: &str) -> Result<String, Error> {
    let name = Name::from_utf8(raw).map_err(|_| Error::Name)?;
    let owner = name.to_lowercase().to_utf8();
    let owner = owner.strip_suffix('.').unwrap_or(&owner);
    // Include targets are DNS owners, not hostnames: _spf and _netblocks are valid.
    if owner.is_empty()
        || owner.len() > 253
        || owner.parse::<std::net::IpAddr>().is_ok()
        || owner.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(Error::Name);
    }
    Ok(owner.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn include_domains_accept_underscores_and_normalize_for_deduplication() {
        assert_eq!(
            include_domain("_SPF.EXAMPLE.NET.").unwrap(),
            "_spf.example.net"
        );
        assert_eq!(
            include_domain("_netblocks._spf.example.net").unwrap(),
            "_netblocks._spf.example.net"
        );
        for invalid in [
            "",
            ".",
            "example..net",
            "https://example.net",
            "example.net/path",
            "192.0.2.1",
        ] {
            assert!(include_domain(invalid).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn underscore_include_owner_is_queried_as_txt() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let mut response = Message::from_vec(&buffer[..size]).unwrap();
            let query = response.queries()[0].clone();
            assert_eq!(query.query_type(), RecordType::TXT);
            assert_eq!(query.name().to_utf8(), "_netblocks._spf.example.net.");
            response
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError);
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::TXT(TXT::new(vec!["v=spf1 ip4:192.0.2.0/24 -all".into()])),
            ));
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let owner = include_domain("_NETBLOCKS._SPF.EXAMPLE.NET").unwrap();
        assert_eq!(
            records(address, owner, Kind::Spf).await.unwrap(),
            [Value::Text("v=spf1 ip4:192.0.2.0/24 -all".into())]
        );
        responder.await.unwrap();
    }

    #[test]
    fn include_tokens_support_qualifiers_and_do_not_match_other_mechanisms() {
        assert_eq!(
            includes(
                "v=spf1 include:one.test +INCLUDE:two.test ?include:three.test ~include:four.test -include:five.test redirect=six.test exists:include:seven.test"
            ),
            [
                "one.test",
                "two.test",
                "three.test",
                "four.test",
                "five.test"
            ]
        );
    }
    use hickory_client::proto::{
        op::{Message, MessageType},
        rr::{
            Record,
            rdata::{CNAME, MX, TXT},
        },
    };

    #[test]
    fn txt_records_join_chunks_filter_versions_and_preserve_every_matching_record() {
        let txt = [
            RData::TXT(TXT::new(vec![
                "v=spf1 include:".into(),
                "example.net ?all".into(),
            ])),
            RData::TXT(TXT::new(vec!["other TXT record".into()])),
            RData::TXT(TXT::new(vec!["v=spf10 +all".into()])),
            RData::TXT(TXT::new(vec!["v=spf1 -all".into()])),
            RData::TXT(TXT::new(vec!["v=DMARC1; p=reject;".into()])),
            RData::TXT(TXT::new(vec!["v=DMARC10; p=none".into()])),
        ];
        assert_eq!(
            select(Kind::Spf, txt.iter()).unwrap(),
            [
                Value::Text("v=spf1 include:example.net ?all".into()),
                Value::Text("v=spf1 -all".into())
            ]
        );
        assert_eq!(
            select(Kind::Dmarc, txt.iter()).unwrap(),
            [Value::Text("v=DMARC1; p=reject;".into())]
        );
        assert!(select(Kind::Mx, txt.iter()).unwrap().is_empty());
    }

    #[test]
    fn spf_warning_tokens_do_not_match_domains_or_restrictive_qualifiers() {
        assert_eq!(spf_warnings("v=spf1 +all ?all +ALL"), ["+all", "?all"]);
        assert_eq!(spf_warnings("v=spf1 all"), ["+all"]);
        for value in [
            "v=spf1 -all",
            "v=spf1 ~all",
            "v=spf1 include:all.example.com",
            "v=spf1 redirect=?all",
            "v=spf1 include:example.com+all",
        ] {
            assert!(spf_warnings(value).is_empty(), "{value}");
        }
    }

    #[test]
    fn mx_preserves_priority_order_and_null_mx() {
        let records = [
            RData::MX(MX::new(
                20,
                Name::from_ascii("backup.example.com.").unwrap(),
            )),
            RData::MX(MX::new(10, Name::from_ascii("mail.example.com.").unwrap())),
        ];
        assert_eq!(
            select(Kind::Mx, records.iter()).unwrap(),
            [
                Value::Mx {
                    hostname: "mail.example.com.".into(),
                    priority: 10
                },
                Value::Mx {
                    hostname: "backup.example.com.".into(),
                    priority: 20
                }
            ]
        );
        assert_eq!(
            select(Kind::Mx, [RData::MX(MX::new(0, Name::root()))].iter()).unwrap(),
            [Value::Mx {
                hostname: ".".into(),
                priority: 0
            }]
        );
    }

    #[tokio::test]
    async fn lookup_follows_cname_and_ignores_unrelated_answers() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            for attempt in 0..2 {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let mut response = Message::from_vec(&buffer[..size]).unwrap();
                let owner = response.queries()[0].name().clone();
                response
                    .set_message_type(MessageType::Response)
                    .set_response_code(ResponseCode::NoError);
                if attempt == 0 {
                    response.add_answer(Record::from_rdata(
                        owner,
                        60,
                        RData::CNAME(CNAME(Name::from_ascii("policy.example.test.").unwrap())),
                    ));
                    response.add_answer(Record::from_rdata(
                        Name::from_ascii("unrelated.example.test.").unwrap(),
                        60,
                        RData::TXT(TXT::new(vec!["v=spf1 +all".into()])),
                    ));
                } else {
                    assert_eq!(owner.to_utf8(), "policy.example.test.");
                    response.add_answer(Record::from_rdata(
                        owner,
                        60,
                        RData::TXT(TXT::new(vec!["v=spf1 -all".into()])),
                    ));
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        assert_eq!(
            records(address, "example.test".into(), Kind::Spf)
                .await
                .unwrap(),
            [Value::Text("v=spf1 -all".into())]
        );
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn dns_failure_and_record_absence_have_different_results() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            for code in [ResponseCode::NXDomain, ResponseCode::ServFail] {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let mut response = Message::from_vec(&buffer[..size]).unwrap();
                response
                    .set_message_type(MessageType::Response)
                    .set_response_code(code);
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        assert!(
            records(address, "example.test".into(), Kind::Spf)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            records(address, "_dmarc.example.test".into(), Kind::Dmarc).await,
            Err(Error::Dns(_))
        ));
        responder.await.unwrap();
    }
}
