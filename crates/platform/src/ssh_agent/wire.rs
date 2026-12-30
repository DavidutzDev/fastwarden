//! The byte format shared by SSH messages: big-endian lengths and tagged bodies.
//! <https://datatracker.ietf.org/doc/draft-ietf-sshm-ssh-agent/>

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const EXTENSION: u8 = 27;
pub const EXTENSION_FAILURE: u8 = 28;
pub const EXTENSION_RESPONSE: u8 = 29;

pub const FLAG_RSA_SHA2_256: u32 = 2;
pub const FLAG_RSA_SHA2_512: u32 = 4;

/// Reads fields off the front of a message. Every method gives `None` once the
/// message is too short.
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    pub fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn boolean(&mut self) -> Option<bool> {
        self.byte().map(|b| b != 0)
    }

    pub fn number(&mut self) -> Option<u32> {
        self.take(4)?.try_into().ok().map(u32::from_be_bytes)
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.number()?;
        self.take(usize::try_from(len).ok()?)
    }

    pub fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.string()?).ok()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Builds a message.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn tagged(kind: u8) -> Self {
        Self(vec![kind])
    }

    pub fn number(mut self, value: usize) -> Self {
        let value = u32::try_from(value).expect("our messages are far below 4 GiB");
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    pub fn string(self, bytes: impl AsRef<[u8]>) -> Self {
        let bytes = bytes.as_ref();
        let mut this = self.number(bytes.len());
        this.0.extend_from_slice(bytes);
        this
    }
}
