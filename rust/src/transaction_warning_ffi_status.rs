#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningFfiStatus {
    Success = 0,
    InvalidInput = -1,
    NullPointer = -2,
    BufferTooSmall = -3,
    TooManyWarnings = -4,
    InternalError = -5,
}

impl WarningFfiStatus {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}
