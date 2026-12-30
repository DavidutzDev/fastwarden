//! Reading tables, JSON, XML and archives with limits.

use std::{
    borrow::Cow,
    cell::Cell,
    io::{Cursor, Read},
    ops::Deref,
};

use fastwarden_model::OffsetDateTime;
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use super::ImportError;
use crate::dates;

/// Parsed JSON takes many times the size of its text.
const MAX_TEXT: usize = 64 * 1024 * 1024;

/// UTF-8 or UTF-16, by byte order mark. What is neither is read as Latin-1,
/// which old Windows programs write.
pub(super) fn decode(bytes: &[u8]) -> Result<Zeroizing<String>, ImportError> {
    if bytes.len() > MAX_TEXT {
        return Err(ImportError::TooLarge);
    }
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = bytes.as_chunks::<2>().0.iter().map(|pair| unit(*pair));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    };
    let text = match bytes {
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => match std::str::from_utf8(bytes) {
            Ok(text) => text.to_owned(),
            Err(_) => bytes.iter().copied().map(char::from).collect(),
        },
    };
    Ok(Zeroizing::new(text))
}

/// A row of a table. Remembers which cells were read, so that what a format
/// did not expect can be kept as well.
pub(super) struct Row {
    /// Its number in the file, for messages. The header is 1.
    pub(super) number: usize,
    cells: Vec<Zeroizing<String>>,
    used: Vec<Cell<bool>>,
}

impl Row {
    /// The cell at a position, or an empty text.
    pub(super) fn at(&self, index: usize) -> &str {
        if let Some(used) = self.used.get(index) {
            used.set(true);
        }
        self.cells.get(index).map_or("", |cell| cell.as_str())
    }

    /// Like [`at`](Self::at), without marking the cell as read.
    pub(super) fn peek(&self, index: usize) -> &str {
        self.cells.get(index).map_or("", |cell| cell.trim())
    }

    pub(super) fn len(&self) -> usize {
        self.cells.len()
    }
}

/// A table with a header row.
pub(super) struct Table {
    headers: Vec<String>,
    pub(super) rows: Vec<Row>,
}

impl Table {
    /// Finds out the delimiter by itself.
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, ImportError> {
        Self::parse_text(&decode(bytes)?)
    }

    pub(super) fn parse_text(text: &str) -> Result<Self, ImportError> {
        Self::from_rows(rows(text)?)
    }

    pub(super) fn from_rows(mut rows: Vec<Row>) -> Result<Self, ImportError> {
        if rows.is_empty() {
            return Err(ImportError::WrongFormat);
        }
        let header = rows.remove(0);
        let headers = header
            .cells
            .iter()
            .map(|cell| cell.trim().to_owned())
            .collect();
        Ok(Self { headers, rows })
    }

    /// Whether one of these columns exists. Names are separated by `|`.
    pub(super) fn has(&self, names: &str) -> bool {
        self.position(names).is_some()
    }

    fn position(&self, names: &str) -> Option<usize> {
        names.split('|').find_map(|name| {
            self.headers
                .iter()
                .position(|header| header.eq_ignore_ascii_case(name))
        })
    }

    pub(super) fn header(&self, index: usize) -> &str {
        self.headers.get(index).map_or("", String::as_str)
    }

    pub(super) fn width(&self) -> usize {
        self.headers.len()
    }

    /// The first of these columns that has a value in the row.
    pub(super) fn get<'a>(&self, row: &'a Row, names: &str) -> &'a str {
        let mut found = "";
        for name in names.split('|') {
            for (index, header) in self.headers.iter().enumerate() {
                if header.eq_ignore_ascii_case(name) && found.is_empty() {
                    found = row.at(index);
                }
            }
        }
        found
    }

    /// Name and value of the cells nobody asked for.
    pub(super) fn rest<'a>(&'a self, row: &'a Row) -> impl Iterator<Item = (&'a str, &'a str)> {
        row.cells
            .iter()
            .enumerate()
            .filter(|(index, cell)| !row.used[*index].get() && !cell.trim().is_empty())
            .map(|(index, cell)| (self.header(index), cell.as_str()))
    }
}

/// The rows of a table without a header.
pub(super) fn rows(text: &str) -> Result<Vec<Row>, ImportError> {
    rows_with(text, delimiter(text), false)
}

pub(super) fn rows_with(
    text: &str,
    delimiter: u8,
    backslash: bool,
) -> Result<Vec<Row>, ImportError> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter)
        .escape(backslash.then_some(b'\\'))
        .double_quote(!backslash)
        .from_reader(text.as_bytes());
    let mut rows = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|_| ImportError::Damaged)?;
        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        let cells: Vec<_> = record
            .iter()
            .map(|cell| Zeroizing::new(cell.to_owned()))
            .collect();
        rows.push(Row {
            number: record.position().map_or(0, |at| at.record() as usize + 1),
            used: vec![Cell::new(false); cells.len()],
            cells,
        });
    }
    Ok(rows)
}

/// The most frequent candidate in the first line, outside quotes.
fn delimiter(text: &str) -> u8 {
    let mut counts = [(b',', 0), (b';', 0), (b'\t', 0), (b'|', 0)];
    let mut quoted = false;
    for byte in text.trim_start().bytes() {
        match byte {
            b'"' => quoted = !quoted,
            b'\n' if !quoted => break,
            _ if !quoted => {
                if let Some(count) = counts.iter_mut().find(|(candidate, _)| *candidate == byte) {
                    count.1 += 1;
                }
            }
            _ => {}
        }
    }
    // On a tie the first wins: a comma.
    let best = counts.iter().rev().max_by_key(|(_, count)| *count);
    best.map_or(b',', |(candidate, _)| *candidate)
}

/// Parsed JSON. Its texts are wiped when it is dropped.
pub(super) struct Json(Value);

impl Json {
    /// Nesting is limited to 128 levels by the parser.
    pub(super) fn parse(text: &str) -> Result<Self, ImportError> {
        serde_json::from_str(text.trim())
            .map(Self)
            .map_err(|_| ImportError::WrongFormat)
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ImportError> {
        Self::parse(&decode(bytes)?)
    }
}

impl Deref for Json {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl Drop for Json {
    fn drop(&mut self) {
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Array(values) => values.iter_mut().for_each(wipe),
                Value::Object(map) => map.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

/// Access to JSON of uncertain shape: what is missing or of another type reads
/// as empty.
pub(super) trait Lenient {
    fn at(&self, key: &str) -> &Value;
    fn as_text(&self) -> Cow<'_, str>;
    fn items(&self) -> &[Value];

    fn text(&self, key: &str) -> Cow<'_, str> {
        self.at(key).as_text()
    }

    fn list(&self, key: &str) -> &[Value] {
        self.at(key).items()
    }

    /// `true`, `"true"`, or a number that is not 0.
    fn flag(&self, key: &str) -> bool {
        !matches!(&*self.text(key), "" | "0" | "false" | "no")
    }

    /// A Unix time in seconds or milliseconds, or RFC 3339.
    fn moment(&self, key: &str) -> Option<OffsetDateTime> {
        let value = self.at(key);
        match value.as_i64().or_else(|| value.as_str()?.parse().ok()) {
            Some(0) => None,
            Some(time) => dates::from_unix(time),
            None => dates::parse(value.as_str()?),
        }
    }
}

impl Lenient for Value {
    fn at(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }

    fn as_text(&self) -> Cow<'_, str> {
        match self {
            Value::String(text) => Cow::Borrowed(text),
            Value::Number(number) => Cow::Owned(number.to_string()),
            Value::Bool(value) => Cow::Borrowed(if *value { "true" } else { "false" }),
            _ => Cow::Borrowed(""),
        }
    }

    fn items(&self) -> &[Value] {
        self.as_array().map_or(&[], Vec::as_slice)
    }
}

/// Parses XML. Document type declarations, and with them every entity a file
/// could define, are refused.
pub(super) fn xml(text: &str) -> Result<roxmltree::Document<'_>, ImportError> {
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 10_000_000,
        ..Default::default()
    };
    roxmltree::Document::parse_with_options(text, options).map_err(|error| match error {
        roxmltree::Error::DtdDetected => ImportError::Forbidden,
        roxmltree::Error::NodesLimitReached => ImportError::TooLarge,
        _ => ImportError::WrongFormat,
    })
}

pub(super) trait Element<'a, 'i: 'a> {
    fn child(self, name: &str) -> Option<roxmltree::Node<'a, 'i>>;
    fn all(self, name: &str) -> impl Iterator<Item = roxmltree::Node<'a, 'i>>;
    /// The text of a child, or an empty one.
    fn text_of(self, name: &str) -> &'a str;
}

impl<'a, 'i> Element<'a, 'i> for roxmltree::Node<'a, 'i> {
    fn child(self, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
        self.children()
            .find(|node| node.tag_name().name().eq_ignore_ascii_case(name))
    }

    fn all(self, name: &str) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> {
        self.children()
            .filter(move |node| node.tag_name().name().eq_ignore_ascii_case(name))
    }

    fn text_of(self, name: &str) -> &'a str {
        self.child(name).and_then(|node| node.text()).unwrap_or("")
    }
}

pub(super) fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
}

/// An archive of which single entries are read, each up to a limit. The sizes
/// an archive states are not trusted.
pub(super) struct Archive<'a> {
    zip: zip::ZipArchive<Cursor<&'a [u8]>>,
    /// By position. A name that is no text is empty.
    names: Vec<String>,
}

impl<'a> Archive<'a> {
    pub(super) fn open(bytes: &'a [u8]) -> Result<Self, ImportError> {
        let zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| ImportError::Damaged)?;
        let name = |index| Some(zip.name_for_index(index)?.ok()?.into_owned());
        let names = (0..zip.len())
            .map(|index| name(index).unwrap_or_default())
            .collect();
        Ok(Self { zip, names })
    }

    /// The first entry whose path passes, or `None`.
    pub(super) fn read(
        &mut self,
        wanted: impl Fn(&str) -> bool,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ImportError> {
        let Some(index) = self.names.iter().position(|name| wanted(name)) else {
            return Ok(None);
        };
        let entry = self.zip.by_index(index).map_err(|error| match error {
            zip::result::ZipError::UnsupportedArchive(_) => ImportError::Encrypted,
            _ => ImportError::Damaged,
        })?;
        let mut content = Zeroizing::new(Vec::new());
        entry
            .take(MAX_TEXT as u64 + 1)
            .read_to_end(&mut content)
            .map_err(|_| ImportError::Damaged)?;
        if content.len() > MAX_TEXT {
            return Err(ImportError::TooLarge);
        }
        Ok(Some(content))
    }

    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_what_windows_writes() {
        let text = "naïve";
        let little: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let big: Vec<u8> = [0xfe, 0xff]
            .into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        for bytes in [
            text.as_bytes(),
            b"\xef\xbb\xbfna\xc3\xafve",
            b"na\xefve",
            &little,
            &big,
        ] {
            assert_eq!(decode(bytes).unwrap().as_str(), text);
        }
    }

    #[test]
    fn finds_the_delimiter() {
        assert_eq!(delimiter("a,b,c\n;;;;"), b',');
        assert_eq!(delimiter("\"a,b,c\";d"), b';');
        assert_eq!(delimiter("a\tb"), b'\t');
        assert_eq!(delimiter("single"), b',');
    }

    #[test]
    fn remembers_what_was_read() {
        let table = Table::parse(b"Name,URL,Extra,url\nn,,e,u,more\n\n").unwrap();
        let row = &table.rows[0];
        assert_eq!(row.number, 2);
        assert_eq!(table.get(row, "title|name"), "n");
        assert_eq!(table.get(row, "url"), "u");
        assert_eq!(
            table.rest(row).collect::<Vec<_>>(),
            [("Extra", "e"), ("", "more")]
        );
    }
}
