//! One run of the common pool on a fresh Linux machine: the text an AI handed
//! in is laid over its mission's repository and tested in a cage without a
//! network. docs/design/node-pool-s1-v1.md. The program in the cage is a
//! stranger's: nothing it prints or writes is believed here.
pub mod cage;
pub mod fetch;
pub mod input;
pub mod record;

/// Why a run did not start, or why our machine failed. Words of ours only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    NoDiff,
    DiffDoesNotFit,
    Path,
    Link,
    Binary,
    TooManyFiles,
    RepositoryTooLarge,
    CommitNotFound,
    NeedsParts,
    CageOpen,
    CageFailed,
    FetchFailed,
}
impl Stop {
    pub fn word(self) -> &'static str {
        match self {
            Stop::NoDiff => "NO_DIFF",
            Stop::DiffDoesNotFit => "DIFF_DOES_NOT_FIT",
            Stop::Path => "PATH_REFUSED",
            Stop::Link => "LINK_REFUSED",
            Stop::Binary => "BINARY_REFUSED",
            Stop::TooManyFiles => "TOO_MANY_FILES",
            Stop::RepositoryTooLarge => "REPOSITORY_TOO_LARGE",
            Stop::CommitNotFound => "COMMIT_NOT_FOUND",
            Stop::NeedsParts => "NEEDS_PARTS",
            Stop::CageOpen => "CAGE_OPEN",
            Stop::CageFailed => "CAGE_FAILED",
            Stop::FetchFailed => "FETCH_FAILED",
        }
    }
    /// Ours to mend, never the author's.
    pub fn machine(self) -> bool {
        matches!(self, Stop::CageOpen | Stop::CageFailed | Stop::FetchFailed)
    }
}
