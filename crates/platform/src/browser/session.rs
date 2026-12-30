//! The encrypted channel of the extension: Noise NN, in CBOR frames.
//!
//! The extension starts every handshake, because it asks and the app answers. So
//! only that side is here.

use std::fmt;

use serde::{Deserialize, Serialize};
use snow::StatelessTransportState;
use zeroize::Zeroizing;

/// What Noise adds to a message.
const TAG: usize = 16;
const MAX_NOISE_MESSAGE: usize = 65535;

#[derive(Debug, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
enum Ciphersuite {
    Noise_NN_25519_ChaChaPoly_BLAKE2s,
    Noise_NN_25519_AESGCM_SHA256,
    Noise_NN_P256_AESGCM_SHA256,
}

// The names are part of the protocol.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Serialize, Deserialize)]
enum Frame {
    HandshakeStart {
        ciphersuite: Ciphersuite,
        noise_frame: Vec<u8>,
    },
    HandshakeFinish(Vec<u8>),
    TransportFrame {
        payload: serde_bytes::ByteBuf,
        nonce: u64,
    },
    /// The sender cannot read what it got. Both sides start over.
    CryptoInvalidated,
}

impl Frame {
    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).ok()?;
        Some(bytes)
    }
}

/// What came out of a received frame.
pub(super) enum Incoming {
    Message(Zeroizing<Vec<u8>>),
    /// A frame to send back.
    Reply(Vec<u8>),
}

/// The channel to one endpoint. Starts without keys.
#[derive(Default)]
pub(super) struct Session(Option<Established>);

struct Established {
    transport: StatelessTransportState,
    /// The last nonce in each direction. The first is 1.
    sent: u64,
    received: u64,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Session").field(&self.0.is_some()).finish()
    }
}

impl Session {
    pub fn receive(&mut self, frame: &[u8]) -> Option<Incoming> {
        match ciborium::from_reader(frame).ok()? {
            Frame::HandshakeStart {
                ciphersuite,
                noise_frame,
            } => {
                // A new handshake replaces the old keys: the extension restarted.
                self.0 = None;
                let (established, finish) = respond(&ciphersuite, &noise_frame).ok()?;
                self.0 = Some(established);
                Frame::HandshakeFinish(finish).encode().map(Incoming::Reply)
            }
            Frame::TransportFrame { payload, nonce } => {
                let Some(established) = &mut self.0 else {
                    return invalidated();
                };
                if nonce <= established.received {
                    return None;
                }
                let mut plaintext = Zeroizing::new(vec![0; payload.len()]);
                match established
                    .transport
                    .read_message(nonce, &payload, &mut plaintext)
                {
                    Ok(length) => {
                        established.received = nonce;
                        plaintext.truncate(length);
                        Some(Incoming::Message(plaintext))
                    }
                    Err(_) => {
                        self.0 = None;
                        invalidated()
                    }
                }
            }
            Frame::HandshakeFinish(_) => {
                self.0 = None;
                invalidated()
            }
            Frame::CryptoInvalidated => {
                self.0 = None;
                None
            }
        }
    }

    /// `None` without keys, or for a message that would have to be split. No answer
    /// of ours is that long.
    pub fn encrypt(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        let established = self.0.as_mut()?;
        if message.len() > MAX_NOISE_MESSAGE - TAG {
            return None;
        }
        let nonce = established.sent.checked_add(1)?;
        let mut payload = vec![0; message.len() + TAG];
        let length = established
            .transport
            .write_message(nonce, message, &mut payload)
            .ok()?;
        established.sent = nonce;
        payload.truncate(length);
        Frame::TransportFrame {
            payload: payload.into(),
            nonce,
        }
        .encode()
    }
}

fn invalidated() -> Option<Incoming> {
    Frame::CryptoInvalidated.encode().map(Incoming::Reply)
}

fn respond(ciphersuite: &Ciphersuite, start: &[u8]) -> Result<(Established, Vec<u8>), snow::Error> {
    // The names of the variants are the names in the Noise specification.
    let mut handshake =
        snow::Builder::new(format!("{ciphersuite:?}").parse()?).build_responder()?;
    let mut buffer = vec![0; MAX_NOISE_MESSAGE];
    handshake.read_message(start, &mut buffer)?;
    let length = handshake.write_message(&[], &mut buffer)?;
    buffer.truncate(length);
    let transport = handshake.into_stateless_transport_mode()?;
    Ok((
        Established {
            transport,
            sent: 0,
            received: 0,
        },
        buffer,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The extension's side of a handshake.
    fn connect(session: &mut Session, ciphersuite: Ciphersuite) -> StatelessTransportState {
        let builder = snow::Builder::new(format!("{ciphersuite:?}").parse().unwrap());
        let mut handshake = builder.build_initiator().unwrap();
        let mut buffer = vec![0; MAX_NOISE_MESSAGE];
        let length = handshake.write_message(&[], &mut buffer).unwrap();
        let start = Frame::HandshakeStart {
            ciphersuite,
            noise_frame: buffer[..length].to_vec(),
        };
        let Some(Incoming::Reply(reply)) = session.receive(&start.encode().unwrap()) else {
            panic!("no reply")
        };
        let Frame::HandshakeFinish(finish) = ciborium::from_reader(&*reply).unwrap() else {
            panic!("no finish")
        };
        handshake.read_message(&finish, &mut buffer).unwrap();
        handshake.into_stateless_transport_mode().unwrap()
    }

    fn frame(transport: &StatelessTransportState, nonce: u64, message: &[u8]) -> Vec<u8> {
        let mut payload = vec![0; message.len() + TAG];
        transport
            .write_message(nonce, message, &mut payload)
            .unwrap();
        Frame::TransportFrame {
            payload: payload.into(),
            nonce,
        }
        .encode()
        .unwrap()
    }

    fn is_invalidated(incoming: Option<Incoming>) -> bool {
        let Some(Incoming::Reply(reply)) = incoming else {
            return false;
        };
        matches!(ciborium::from_reader(&*reply), Ok(Frame::CryptoInvalidated))
    }

    #[test]
    fn talks_with_every_ciphersuite() {
        for suite in [
            Ciphersuite::Noise_NN_25519_ChaChaPoly_BLAKE2s,
            Ciphersuite::Noise_NN_25519_AESGCM_SHA256,
            Ciphersuite::Noise_NN_P256_AESGCM_SHA256,
        ] {
            let mut session = Session::default();
            let transport = connect(&mut session, suite);
            let first = frame(&transport, 1, b"hello");
            assert!(
                matches!(session.receive(&first), Some(Incoming::Message(m)) if *m == b"hello")
            );
            assert!(session.receive(&first).is_none(), "a replay is dropped");

            let answer = session.encrypt(b"answer").unwrap();
            let Frame::TransportFrame { payload, nonce: 1 } =
                ciborium::from_reader(&*answer).unwrap()
            else {
                panic!("not the first frame")
            };
            let mut plaintext = vec![0; payload.len()];
            let length = transport.read_message(1, &payload, &mut plaintext).unwrap();
            assert_eq!(&plaintext[..length], b"answer");
        }
    }

    #[test]
    fn starts_over_when_keys_are_missing_or_wrong() {
        let mut session = Session::default();
        let other = connect(
            &mut Session::default(),
            Ciphersuite::Noise_NN_P256_AESGCM_SHA256,
        );
        assert!(is_invalidated(session.receive(&frame(&other, 1, b"x"))));
        connect(&mut session, Ciphersuite::Noise_NN_P256_AESGCM_SHA256);
        assert!(is_invalidated(session.receive(&frame(&other, 1, b"x"))));
        assert!(session.encrypt(b"x").is_none());
        assert!(session.receive(b"\xff garbage").is_none());
    }
}
