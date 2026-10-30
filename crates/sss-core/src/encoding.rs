//! Minimal fixed-layout reader shared by the share and plan formats.

pub(crate) struct Reader<'a, E: Copy> {
    bytes: &'a [u8],
    error: E,
}

impl<'a, E: Copy> Reader<'a, E> {
    pub(crate) fn new(bytes: &'a [u8], error: E) -> Self {
        Self { bytes, error }
    }

    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], E> {
        if self.bytes.len() < length {
            return Err(self.error);
        }
        let (head, tail) = self.bytes.split_at(length);
        self.bytes = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], E> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, E> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, E> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, E> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn finish(self) -> Result<(), E> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(self.error)
        }
    }
}
