use pcsc::{
    Card, Context, Disposition, Error, Protocol, Protocols, ReaderState, Scope, ShareMode, State,
};
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectionOutcome {
    PcscServiceUnavailable,
    NoReaderFound,
    ReaderReadyNoCard,
    CardBusy,
    CardUnreadable,
    CardNotRecognized,
    LegacyCard,
    PivCard,
    CheckFailed,
}

#[derive(Serialize)]
pub struct ReaderStatus {
    name: String,
    outcome: DetectionOutcome,
    #[serde(flatten)]
    auth: Option<AuthCheck>,
}

#[derive(Serialize)]
struct AuthCheck {
    authentication: Authentication,
    // None means that the card didn't report a count.
    pin_tries: Option<u8>,
    #[cfg(windows)]
    #[serde(flatten)]
    health: Option<crate::windows_store::CertificateHealth>,
    #[cfg(windows)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    certificates: Vec<CardCertificate>,
    // Keep the card binding in Rust. Never send it to the webview or logs.
    #[cfg(windows)]
    #[serde(skip)]
    fingerprint: Option<[u8; 32]>,
}

#[cfg(windows)]
#[derive(Serialize)]
struct CardCertificate {
    purpose: Purpose,
    // None with absent unset means that the certificate couldn't be read.
    #[serde(flatten)]
    summary: Option<crate::windows_store::Summary>,
    absent: bool,
}

#[cfg(windows)]
#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Authentication,
    Signature,
    Encryption,
    CardOnly,
}

#[cfg(windows)]
#[derive(Debug, Eq, PartialEq)]
enum Object {
    Found(Vec<u8>),
    Absent,
    Unreadable,
}

#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authentication {
    #[cfg(windows)]
    Matched,
    #[cfg(windows)]
    OtherProvider,
    #[cfg(windows)]
    NoKeyLink,
    #[cfg(windows)]
    NotCurrent,
    #[cfg(windows)]
    NotInWindows,
    #[cfg(windows)]
    CertificateUnreadable,
    #[cfg(windows)]
    CertificateAbsent,
    #[cfg(windows)]
    StoreUnavailable,
    #[cfg(not(windows))]
    ManualCheck,
}

#[derive(Serialize)]
pub struct DetectionResult {
    pub outcome: DetectionOutcome,
    pub readers: Vec<ReaderStatus>,
}

#[cfg(windows)]
impl DetectionResult {
    pub fn test_target(&self) -> Option<[u8; 32]> {
        // Never guess which card to use for a private-key operation.
        let mut cards = self.readers.iter().filter_map(|r| r.auth.as_ref());
        let first = cards.next()?;
        if cards.next().is_some() {
            return None;
        }
        first.fingerprint
    }
}

#[derive(Serialize, Debug, Default, PartialEq, Eq)]
pub struct Presence {
    readers: usize,
    cards: usize,
    // Insertions and removals so far. Shows a swap that leaves counts equal.
    events: u32,
}

// Reads reader state only. Never connects to a card, so it can't disturb
// another app or a PIN prompt.
pub fn presence() -> Presence {
    let count = || -> Result<Presence, Error> {
        let states = reader_states(&Context::establish(Scope::User)?)?;
        Ok(Presence {
            readers: states.len(),
            cards: states
                .iter()
                .filter(|s| s.event_state().contains(State::PRESENT))
                .count(),
            events: states.iter().map(|s| s.event_count()).sum(),
        })
    };
    count().unwrap_or_default()
}

fn is_reader(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !name.contains("uicc") && !name.contains(r"\?pnp?\notification")
}

fn outcome_for(outcomes: &[DetectionOutcome]) -> DetectionOutcome {
    use DetectionOutcome::*;
    [
        PivCard,
        LegacyCard,
        PcscServiceUnavailable,
        CardBusy,
        CardUnreadable,
        CardNotRecognized,
        CheckFailed,
        ReaderReadyNoCard,
    ]
    .into_iter()
    .find(|o| outcomes.contains(o))
    .unwrap_or(NoReaderFound)
}

fn failure(err: Error) -> DetectionOutcome {
    use DetectionOutcome::*;
    match err {
        Error::NoService | Error::ServiceStopped => PcscServiceUnavailable,
        Error::NoReadersAvailable => NoReaderFound,
        Error::NoSmartcard | Error::RemovedCard => ReaderReadyNoCard,
        Error::SharingViolation => CardBusy,
        _ => CheckFailed,
    }
}

pub fn detect_readers() -> DetectionResult {
    scan().unwrap_or_else(|err| DetectionResult {
        outcome: failure(err),
        readers: vec![],
    })
}

fn reader_states(ctx: &Context) -> Result<Vec<ReaderState>, Error> {
    let mut states: Vec<_> = ctx
        .list_readers_owned()?
        .into_iter()
        .filter(|name| is_reader(&name.to_string_lossy()))
        .map(|name| ReaderState::new(name, State::UNAWARE))
        .collect();
    if !states.is_empty() {
        ctx.get_status_change(Duration::ZERO, &mut states)?;
    }
    Ok(states)
}

fn scan() -> Result<DetectionResult, Error> {
    let ctx = Context::establish(Scope::User)?;
    let states = reader_states(&ctx)?;
    let mut readers = Vec::new();
    for state in states {
        let (outcome, auth) = inspect(&ctx, &state);
        readers.push(ReaderStatus {
            name: state.name().to_string_lossy().into_owned(),
            outcome,
            auth,
        });
    }
    let outcomes: Vec<_> = readers.iter().map(|r| r.outcome).collect();
    Ok(DetectionResult {
        outcome: outcome_for(&outcomes),
        readers,
    })
}

fn connect_failure(err: Error) -> DetectionOutcome {
    match failure(err) {
        DetectionOutcome::CheckFailed => DetectionOutcome::CardUnreadable,
        other => other,
    }
}

fn inspect(ctx: &Context, reader: &ReaderState) -> (DetectionOutcome, Option<AuthCheck>) {
    use DetectionOutcome::*;
    let state = reader.event_state();
    if state.intersects(State::MUTE | State::UNKNOWN | State::UNAVAILABLE) {
        return (CardUnreadable, None);
    }
    if !state.contains(State::PRESENT) {
        return (ReaderReadyNoCard, None);
    }
    if state.contains(State::EXCLUSIVE) {
        return (CardBusy, None);
    }

    let mut card = match ctx.connect(reader.name(), ShareMode::Shared, Protocols::ANY) {
        Ok(card) => card,
        Err(e) => return (connect_failure(e), None),
    };
    // Keep the SELECT and GET DATA together. Never reset a card another app may use.
    let first = match card.transaction() {
        Ok(tx) => Ok(probe(&tx)),
        Err(e) => Err(e),
    };
    let result = match first {
        Ok(result) => result,
        Err(Error::ResetCard) => {
            // Windows CertPropSvc commonly resets a newly inserted card; reconnect once.
            if card
                .reconnect(ShareMode::Shared, Protocols::ANY, Disposition::LeaveCard)
                .is_ok()
            {
                match card.transaction() {
                    Ok(tx) => probe(&tx),
                    Err(e) => (connect_failure(e), None),
                }
            } else {
                (CardUnreadable, None)
            }
        }
        Err(e) => (connect_failure(e), None),
    };
    let _ = card.disconnect(Disposition::LeaveCard);
    result
}

// NIST SP 800-73, parts 1 and 2. Only public application selection and
// public object reads, plus the PIN status query in pin_tries (ADR-008).
// Never send a PIN, use a private key or sign anything here.
// Prefer the version-independent AID. Some cards expect the full AID.
const PIV: &[u8] = &[0, 0xa4, 4, 0, 9, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 0];
const PIV_V1: &[u8] = &[
    0x00, 0xa4, 0x04, 0x00, 0x0b, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0,
];
const CCC: &[u8] = &[
    0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0, 0, 1, 0x16, 0xdb, 0, 0,
];
const CAC_ID: &[u8] = &[0x00, 0xa4, 0x04, 0x00, 0x07, 0xa0, 0, 0, 0, 0x79, 1, 0, 0];

fn probe(card: &Card) -> (DetectionOutcome, Option<AuthCheck>) {
    let Some(protocol) = card.status2_owned().ok().and_then(|s| s.protocol2()) else {
        return (DetectionOutcome::CardUnreadable, None);
    };
    let outcome = identify(|cmd| exchange(card, protocol, cmd).map(|(sw, _)| sw));
    let auth = (outcome == DetectionOutcome::PivCard).then(|| {
        let mut auth = check_authentication(card, protocol);
        auth.pin_tries = pin_tries(card, protocol);
        auth
    });
    (outcome, auth)
}

fn identify(mut select: impl FnMut(&[u8]) -> Option<u16>) -> DetectionOutcome {
    use DetectionOutcome::*;
    for (aid, outcome) in [
        (PIV, PivCard),
        (PIV_V1, PivCard),
        (CCC, LegacyCard),
        (CAC_ID, LegacyCard),
    ] {
        match select(aid) {
            Some(0x9000) => return outcome,
            Some(0x6a82 | 0x6a86 | 0x6a81 | 0x6a80 | 0x6d00 | 0x6e00 | 0x6700) => continue,
            _ => return CardUnreadable,
        }
    }
    CardNotRecognized
}

fn exchange(card: &Card, protocol: Protocol, command: &[u8]) -> Option<(u16, Vec<u8>)> {
    exchange_with(protocol, command, |cmd| {
        let mut buf = [0; 4096];
        card.transmit(cmd, &mut buf).ok().map(<[u8]>::to_vec)
    })
}

fn exchange_with(
    protocol: Protocol,
    command: &[u8],
    mut send: impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Option<(u16, Vec<u8>)> {
    const MAX_RESPONSE_BYTES: usize = 65_536;
    const MAX_EXCHANGES: usize = 512;
    let mut cmd = command.to_vec();
    let mut data = Vec::new();
    // Bound both the response size and the number of continuation requests.
    for _ in 0..MAX_EXCHANGES {
        // Under T=0, commands with outgoing data omit Le. GET RESPONSE
        // is a separate five-byte command and always includes Le.
        let omit_le = protocol == Protocol::T0 && cmd.len() > 5;
        let response = send(if omit_le { &cmd[..cmd.len() - 1] } else { &cmd })?;
        let [body @ .., hi, lo] = response.as_slice() else {
            return None;
        };
        if *hi == 0x6c {
            if omit_le {
                return None;
            }
            *cmd.last_mut()? = *lo;
            continue;
        }
        if data.len().saturating_add(body.len()) > MAX_RESPONSE_BYTES {
            return None;
        }
        data.extend_from_slice(body);
        if *hi != 0x61 {
            return Some((u16::from_be_bytes([*hi, *lo]), data));
        }
        cmd = vec![0, 0xc0, 0, 0, *lo];
    }
    None
}

// The Discovery Object says if the card's main PIN is the PIV PIN (80) or the
// global PIN (00). NIST SP 800-73-5, part 1, section 3.3.2.
fn pin_reference(discovery: &[u8]) -> u8 {
    let policy = discovery.windows(5).find(|w| w[..3] == [0x5f, 0x2f, 2]);
    match policy {
        Some([.., first, 0x20]) if first & 0x20 != 0 => 0x00,
        _ => 0x80,
    }
}

// NIST SP 800-73-5, part 2, section 3.2.1: VERIFY without a data field returns
// the tries left and leaves the retry counter unchanged. T=0 needs a zero
// length byte.
fn pin_status_command(protocol: Protocol, reference: u8) -> Vec<u8> {
    let mut command = vec![0, 0x20, 0, reference];
    if protocol == Protocol::T0 {
        command.push(0);
    }
    command
}

fn tries_left(reply: &[u8]) -> Option<u8> {
    match reply {
        [0x63, count @ 0xc0..=0xcf] => Some(count & 0x0f),
        [0x69, 0x83] => Some(0),
        // 90 00 means that the PIN is already accepted, so there is no count.
        _ => None,
    }
}

fn pin_tries(card: &Card, protocol: Protocol) -> Option<u8> {
    const DISCOVERY: &[u8] = &[0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0];
    let discovery = match exchange(card, protocol, DISCOVERY)? {
        (0x9000, data) => data,
        _ => vec![],
    };
    // Send this once and directly. exchange() can resend a command with a
    // changed length, which must never happen to VERIFY.
    let mut buf = [0; 258];
    let command = pin_status_command(protocol, pin_reference(&discovery));
    tries_left(card.transmit(&command, &mut buf).ok()?)
}

#[cfg(windows)]
fn check_authentication(card: &Card, protocol: Protocol) -> AuthCheck {
    use sha2::{Digest, Sha256};
    // NIST SP 800-73-5, part 1, table 3. The read rule for all four public
    // certificates is Always, so a contact reader never needs a PIN.
    let [auth, others @ ..] = [
        (Purpose::Authentication, 0x05),
        (Purpose::Signature, 0x0a),
        (Purpose::Encryption, 0x0b),
        (Purpose::CardOnly, 0x01),
    ]
    .map(|(purpose, tag)| (purpose, read_certificate(card, protocol, tag)));
    let (authentication, health, fingerprint) = match &auth.1 {
        Object::Found(der) => {
            let authentication = crate::windows_store::authentication(der);
            (
                authentication,
                crate::windows_store::health(der),
                (authentication == Authentication::Matched).then(|| Sha256::digest(der).into()),
            )
        }
        Object::Absent => (Authentication::CertificateAbsent, None, None),
        Object::Unreadable => (Authentication::CertificateUnreadable, None, None),
    };
    AuthCheck {
        authentication,
        pin_tries: None,
        health,
        certificates: std::iter::once(auth)
            .chain(others)
            .map(|(purpose, object)| CardCertificate {
                purpose,
                absent: object == Object::Absent,
                summary: match object {
                    Object::Found(der) => crate::windows_store::summary(&der),
                    _ => None,
                },
            })
            .collect(),
        fingerprint,
    }
}

#[cfg(windows)]
fn read_certificate(card: &Card, protocol: Protocol, tag: u8) -> Object {
    classify_object(exchange(
        card,
        protocol,
        &[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, tag, 0],
    ))
}

#[cfg(windows)]
fn classify_object(reply: Option<(u16, Vec<u8>)>) -> Object {
    match reply {
        Some((0x6a82, _)) => Object::Absent,
        // Some cards return an empty object for a certificate they don't have.
        Some((0x9000, data)) if matches!(data[..], [] | [0x53, 0] | [0x53, _, 0x70, 0, ..]) => {
            Object::Absent
        }
        Some((0x9000, data)) => certificate(&data).map_or(Object::Unreadable, Object::Found),
        _ => Object::Unreadable,
    }
}

#[cfg(not(windows))]
fn check_authentication(_: &Card, _: Protocol) -> AuthCheck {
    AuthCheck {
        authentication: Authentication::ManualCheck,
        pin_tries: None,
    }
}

#[cfg(windows)]
fn next_tlv<'a>(data: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let [tag, length, rest @ ..] = *data else {
        return None;
    };
    let (len, rest) = match length {
        0..=127 => (*length as usize, rest),
        0x81 => (*rest.first()? as usize, rest.get(1..)?),
        0x82 => (
            u16::from_be_bytes([*rest.first()?, *rest.get(1)?]) as usize,
            rest.get(2..)?,
        ),
        _ => return None,
    };
    *data = rest.get(len..)?;
    Some((*tag, rest.get(..len)?))
}

#[cfg(windows)]
fn certificate(mut data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let (tag, mut object) = next_tlv(&mut data)?;
    if tag != 0x53 {
        return None;
    }
    let mut cert_bytes = None;
    let mut cert_info = None;
    while !object.is_empty() {
        let (child_tag, value) = next_tlv(&mut object)?;
        match child_tag {
            0x70 => cert_bytes = Some(value),
            0x71 => cert_info = Some(value),
            _ => {}
        }
    }
    let bytes = cert_bytes.filter(|b| !b.is_empty())?;
    match cert_info? {
        [0] => Some(bytes.to_vec()),
        [1] => {
            let mut der = Vec::new();
            flate2::read::GzDecoder::new(bytes)
                .take(65537)
                .read_to_end(&mut der)
                .ok()?;
            (1..=65536).contains(&der.len()).then_some(der)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DetectionOutcome::*;

    #[cfg(windows)]
    #[test]
    fn key_test_binds_one_card_and_keeps_its_fingerprint_private() {
        let card = |id| ReaderStatus {
            name: "reader".into(),
            outcome: PivCard,
            auth: Some(AuthCheck {
                authentication: Authentication::Matched,
                pin_tries: Some(3),
                health: None,
                certificates: vec![],
                fingerprint: Some([id; 32]),
            }),
        };
        let mut result = DetectionResult {
            outcome: PivCard,
            readers: vec![card(1)],
        };
        assert_eq!(result.test_target(), Some([1; 32]));
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(
            json["readers"][0],
            serde_json::json!({
                "name": "reader", "outcome": "PivCard", "authentication": "Matched",
                "pin_tries": 3
            })
        );
        result.readers.push(card(2));
        assert_eq!(result.test_target(), None);
        result.readers.remove(0);
        assert_ne!(result.test_target(), Some([1; 32]));
        result.readers.clear();
        assert_eq!(result.test_target(), None);
    }

    #[test]
    fn the_pin_status_query_never_carries_data() {
        assert_eq!(pin_status_command(Protocol::T1, 0x80), [0, 0x20, 0, 0x80]);
        // P3 is 0, so the card expects no bytes after the header.
        assert_eq!(
            pin_status_command(Protocol::T0, 0x80),
            [0, 0x20, 0, 0x80, 0]
        );
    }

    #[test]
    fn pin_tries_come_only_from_a_status_reply() {
        assert_eq!(tries_left(&[0x63, 0xc3]), Some(3));
        assert_eq!(tries_left(&[0x63, 0xc0]), Some(0));
        assert_eq!(tries_left(&[0x69, 0x83]), Some(0));
        for other in [
            &[0x90, 0][..],
            &[0x63, 0x00],
            &[0x6a, 0x88],
            &[0x6c, 8],
            &[],
        ] {
            assert_eq!(tries_left(other), None);
        }
    }

    #[test]
    fn the_discovery_object_selects_the_main_pin() {
        let object = |first, second| {
            let mut data = vec![0x7e, 0x12, 0x4f, 0x0b];
            data.extend([0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0]);
            data.extend([0x5f, 0x2f, 2, first, second]);
            data
        };
        assert_eq!(pin_reference(&object(0x40, 0)), 0x80);
        assert_eq!(pin_reference(&object(0x60, 0x10)), 0x80);
        assert_eq!(pin_reference(&object(0x60, 0x20)), 0x00);
        // The second byte has no meaning when the global PIN is not enabled.
        assert_eq!(pin_reference(&object(0x40, 0x20)), 0x80);
        assert_eq!(pin_reference(&[]), 0x80);
    }

    #[test]
    fn ignores_sim_and_notification_readers() {
        assert!(!is_reader("Microsoft UICC ISO Reader 0"));
        assert!(!is_reader(r"\\?PnP?\Notification"));
        assert!(is_reader("Identiv SCR3310 0"));
    }

    #[test]
    fn service_and_reader_failures_are_distinct() {
        assert_eq!(failure(Error::NoService), PcscServiceUnavailable);
        assert_eq!(failure(Error::ServiceStopped), PcscServiceUnavailable);
        assert_eq!(failure(Error::NoReadersAvailable), NoReaderFound);
        assert_eq!(failure(Error::SharingViolation), CardBusy);
        assert_eq!(failure(Error::Timeout), CheckFailed);
        assert_eq!(outcome_for(&[]), NoReaderFound);
        assert_eq!(outcome_for(&[CheckFailed]), CheckFailed);
        assert_eq!(
            outcome_for(&[ReaderReadyNoCard, CardUnreadable, PivCard]),
            PivCard
        );
    }

    #[test]
    fn only_a_successful_piv_select_counts() {
        assert_eq!(
            identify(|cmd| {
                assert_eq!(cmd, PIV);
                Some(0x9000)
            }),
            PivCard
        );
        assert_eq!(
            identify(|cmd| Some(if cmd == CCC { 0x9000 } else { 0x6a82 })),
            LegacyCard
        );
        assert_eq!(
            identify(|cmd| Some(if cmd == CCC { 0x9000 } else { 0x6a81 })),
            LegacyCard
        );
        assert_eq!(
            identify(|cmd| Some(if cmd == PIV_V1 { 0x9000 } else { 0x6a82 })),
            PivCard
        );
        assert_eq!(identify(|_| Some(0x6a82)), CardNotRecognized);
        assert_eq!(identify(|_| Some(0x6e00)), CardNotRecognized);
        assert_eq!(identify(|_| None), CardUnreadable);
        assert_eq!(identify(|_| Some(0x6982)), CardUnreadable);
    }

    #[test]
    fn handles_response_chaining_corrected_length_and_malformed_replies() {
        let mut replies = [vec![0x6c, 1], vec![7, 0x61, 2], vec![8, 9, 0x90, 0]].into_iter();
        let mut commands = Vec::new();
        let result = exchange_with(Protocol::T1, PIV, |cmd| {
            commands.push(cmd.to_vec());
            replies.next()
        });
        assert_eq!(result, Some((0x9000, vec![7, 8, 9])));
        assert_eq!(commands[1].last(), Some(&1));
        assert_eq!(commands[2], [0, 0xc0, 0, 0, 2]);
        assert!(exchange_with(Protocol::T1, PIV, |_| Some(vec![0x61, 0])).is_none());
        assert!(exchange_with(Protocol::T1, PIV, |_| Some(vec![0x90])).is_none());
        // Small-chunk cards (>64 chunks) still succeed within the total byte bound.
        let mut remaining = 70usize;
        let small_chunks = exchange_with(Protocol::T0, PIV, |_| {
            remaining -= 1;
            let mut chunk = vec![0xaa; 32];
            if remaining > 0 {
                chunk.extend_from_slice(&[0x61, 32]);
            } else {
                chunk.extend_from_slice(&[0x90, 0x00]);
            }
            Some(chunk)
        });
        assert_eq!(small_chunks, Some((0x9000, vec![0xaa; 70 * 32])));
        // Responses exceeding 64 KiB are rejected.
        let oversized = exchange_with(Protocol::T1, PIV, |_| {
            let mut chunk = vec![0xbb; 256];
            chunk.extend_from_slice(&[0x61, 0x00]);
            Some(chunk)
        });
        assert!(oversized.is_none());
    }

    #[test]
    fn t0_omits_le_on_select_but_preserves_get_response_length() {
        let result = exchange_with(Protocol::T0, PIV, |cmd| {
            if cmd[1] == 0xa4 {
                assert_eq!(cmd.len(), 5 + cmd[4] as usize);
                Some(vec![0x61, 1])
            } else {
                assert_eq!(cmd, [0, 0xc0, 0, 0, 1]);
                Some(vec![42, 0x90, 0])
            }
        });
        assert_eq!(result, Some((0x9000, vec![42])));
    }

    #[cfg(windows)]
    #[test]
    fn extracts_only_the_public_certificate_and_rejects_truncation() {
        let data = [0x53, 0x82, 0, 9, 0x70, 0x81, 3, 1, 2, 3, 0x71, 1, 0];
        assert_eq!(certificate(&data), Some(vec![1, 2, 3]));
        for len in 0..data.len() {
            assert!(certificate(&data[..len]).is_none());
        }
        let mut invalid = data;
        invalid[12] = 1;
        assert!(certificate(&invalid).is_none());
        // Out-of-order TLV (0x71 before 0x70) and optional 0x72 tag.
        let reordered = [
            0x53, 14, 0x71, 1, 0, 0x72, 2, 0xaa, 0xbb, 0x70, 3, 4, 5, 6, 0xfe, 0,
        ];
        assert_eq!(certificate(&reordered), Some(vec![4, 5, 6]));
    }

    #[cfg(windows)]
    #[test]
    fn a_missing_certificate_is_not_a_read_error() {
        let found = vec![0x53, 8, 0x70, 3, 1, 2, 3, 0x71, 1, 0];
        assert_eq!(
            classify_object(Some((0x9000, found))),
            Object::Found(vec![1, 2, 3])
        );
        for empty in [vec![], vec![0x53, 0], vec![0x53, 5, 0x70, 0, 0x71, 1, 0]] {
            assert_eq!(classify_object(Some((0x9000, empty))), Object::Absent);
        }
        assert_eq!(classify_object(Some((0x6a82, vec![]))), Object::Absent);
        assert_eq!(classify_object(Some((0x6982, vec![]))), Object::Unreadable);
        assert_eq!(
            classify_object(Some((0x9000, vec![0x53, 9]))),
            Object::Unreadable
        );
        assert_eq!(classify_object(None), Object::Unreadable);
    }

    #[cfg(windows)]
    #[test]
    fn accepts_gzip_but_caps_decoded_size() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        for len in [2000, 65537] {
            let input = vec![0x30; len];
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(&input).unwrap();
            let gzip = encoder.finish().unwrap();
            let mut object = vec![0x53, (gzip.len() + 7) as u8, 0x70, gzip.len() as u8];
            object.extend(gzip);
            object.extend([0x71, 1, 1, 0xfe, 0]);
            assert_eq!(certificate(&object), (len == 2000).then_some(input));
        }
    }
}
