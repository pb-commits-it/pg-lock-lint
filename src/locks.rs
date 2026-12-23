use crate::PgLockMode;

/// Exact 8x8 PostgreSQL relation lock conflict bitmatrix from
/// `src/backend/storage/lmgr/lock.c` (`default_lockmethod` `conflictTab`).
/// Bit `k` (0-indexed for mode `k + 1`) is `1` iff the two modes conflict.
const CONFLICT_MASK: [u8; 8] = [
    // 1: AccessShareLock -> conflicts only with AccessExclusive (bit 7)
    0b1000_0000,
    // 2: RowShareLock -> Exclusive (6), AccessExclusive (7)
    0b1100_0000,
    // 3: RowExclusiveLock -> Share (4), ShareRowExclusive (5), Exclusive (6), AccessExclusive (7)
    0b1111_0000,
    // 4: ShareUpdateExclusiveLock -> self (3) .. AccessExclusive (7)
    0b1111_1000,
    // 5: ShareLock -> RowExclusive (2), ShareUpdateExclusive (3), ShareRowExclusive (5)..AccessExclusive (7)
    // Note: ShareLock does NOT conflict with ShareLock (bit 4 is 0).
    0b1110_1100,
    // 6: ShareRowExclusiveLock -> RowExclusive (2) .. AccessExclusive (7)
    0b1111_1100,
    // 7: ExclusiveLock -> RowShare (1) .. AccessExclusive (7)
    0b1111_1110,
    // 8: AccessExclusiveLock -> AccessShare (0) .. AccessExclusive (7)
    0b1111_1111,
];

impl PgLockMode {
    pub const fn conflicts_with(self, held: Self) -> bool {
        let idx = (self as usize) - 1;
        let bit = (held as u8) - 1;
        (CONFLICT_MASK[idx] & (1u8 << bit)) != 0
    }

    pub const fn blocks_reads(self) -> bool {
        self.conflicts_with(Self::AccessShare)
    }

    pub const fn blocks_writes(self) -> bool {
        self.conflicts_with(Self::RowExclusive)
    }

    pub const fn pg_name(self) -> &'static str {
        match self {
            Self::AccessShare => "AccessShareLock",
            Self::RowShare => "RowShareLock",
            Self::RowExclusive => "RowExclusiveLock",
            Self::ShareUpdateExclusive => "ShareUpdateExclusiveLock",
            Self::Share => "ShareLock",
            Self::ShareRowExclusive => "ShareRowExclusiveLock",
            Self::Exclusive => "ExclusiveLock",
            Self::AccessExclusive => "AccessExclusiveLock",
        }
    }

    pub fn from_pg_name(name: &str) -> Option<Self> {
        match name {
            "AccessShareLock" => Some(Self::AccessShare),
            "RowShareLock" => Some(Self::RowShare),
            "RowExclusiveLock" => Some(Self::RowExclusive),
            "ShareUpdateExclusiveLock" => Some(Self::ShareUpdateExclusive),
            "ShareLock" => Some(Self::Share),
            "ShareRowExclusiveLock" => Some(Self::ShareRowExclusive),
            "ExclusiveLock" => Some(Self::Exclusive),
            "AccessExclusiveLock" => Some(Self::AccessExclusive),
            _ => None,
        }
    }
}
