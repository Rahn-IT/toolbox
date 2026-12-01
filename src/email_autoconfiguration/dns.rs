use std::{collections::BTreeSet, net::SocketAddr};

use hickory_client::proto::{
    op::ResponseCode,
    rr::{Name, RData, RecordType},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub(super) struct Answer {
    pub owner: String,
    pub records: Vec<RData>,
    pub details: Vec<String>,
    pub status: Status,
}

#[derive(Clone, Debug)]
pub(super) enum Status {
    Found,
    Absent,
    Failed(String),
    Cancelled,
}

pub(super) async fn lookup(
    server: SocketAddr,
    owner: String,
    kind: RecordType,
    cancel: &CancellationToken,
) -> Answer {
    let mut answer = Answer {
        owner: owner.clone(),
        records: Vec::new(),
        details: vec![format!("Resolver {server}; {kind}")],
        status: Status::Absent,
    };
    let mut current = match Name::from_utf8(&owner) {
        Ok(name) => name,
        Err(_) => {
            answer.status = Status::Failed("Invalid DNS owner".into());
            return answer;
        }
    };
    let mut seen = BTreeSet::new();
    let mut aliases = 0;
    for _ in 0..6 {
        if !seen.insert(current.to_lowercase().to_utf8()) {
            answer.status = Status::Failed("CNAME loop".into());
            return answer;
        }
        let response = tokio::select! {
            biased;
            _ = cancel.cancelled() => { answer.status = Status::Cancelled; return answer; },
            result = crate::dns::Server::Plain(server).query(current.clone(), kind, true) => result,
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                answer.status = Status::Failed(error.to_string());
                return answer;
            }
        };
        answer
            .details
            .push(format!("{current}: {}", response.response_code()));
        match response.response_code() {
            ResponseCode::NXDomain => return answer,
            ResponseCode::NoError => {}
            code => {
                answer.status = Status::Failed(format!("DNS {code}"));
                return answer;
            }
        }
        // Recursive replies may contain the full chain; walk only owners reachable
        // from the query, so unrelated answer records never become endpoints.
        let mut next = None;
        for _ in 0..6 {
            let records: Vec<_> = response
                .answers()
                .iter()
                .filter(|record| record.name() == &current && record.record_type() == kind)
                .take(257)
                .map(|record| record.data().clone())
                .collect();
            if !records.is_empty() {
                answer.records = records;
                answer.status = Status::Found;
                return answer;
            }
            let alias = response.answers().iter().find_map(|record| {
                if record.name() == &current
                    && let RData::CNAME(name) = record.data()
                {
                    Some(name.0.clone())
                } else {
                    None
                }
            });
            let Some(alias) = alias else {
                break;
            };
            aliases += 1;
            if aliases > 5 {
                answer.status = Status::Failed("CNAME follow-up limit reached".into());
                return answer;
            }
            answer.details.push(format!("CNAME {current} → {alias}"));
            if seen.contains(&alias.to_lowercase().to_utf8()) {
                answer.status = Status::Failed("CNAME loop".into());
                return answer;
            }
            current = alias;
            next = Some(current.clone());
        }
        if next.is_none() {
            return answer;
        }
    }
    answer.status = Status::Failed("CNAME follow-up limit reached".into());
    answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_client::proto::{
        op::{Message, MessageType},
        rr::{Record, rdata::SRV},
    };

    #[tokio::test]
    async fn retains_all_srv_priorities_and_disabled_target() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut bytes = [0; 2048];
            let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let mut response = Message::from_vec(&bytes[..len]).unwrap();
            let name = response.queries()[0].name().clone();
            response.set_message_type(MessageType::Response);
            response.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::SRV(SRV::new(
                    0,
                    5,
                    993,
                    Name::from_ascii("imap.example.test.").unwrap(),
                )),
            ));
            response.add_answer(Record::from_rdata(
                name,
                60,
                RData::SRV(SRV::new(10, 0, 0, Name::root())),
            ));
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let answer = lookup(
            server,
            "_imaps._tcp.example.test.".into(),
            RecordType::SRV,
            &CancellationToken::new(),
        )
        .await;
        assert!(matches!(answer.status, Status::Found));
        assert_eq!(answer.records.len(), 2);
        task.await.unwrap();
    }
}
