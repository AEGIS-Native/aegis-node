//! One run of the common pool on a fresh Linux machine: the text an AI handed
//! in is laid over its mission's repository and tested in a cage without a
//! network. The pages: node-pool-s1 and node-pool-project. The program in the cage is a
//! stranger's: nothing it prints or writes is believed here.
pub mod cage;
pub mod fetch;
pub mod foundry;
pub mod input;
pub mod parts;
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
    /// A link, or a name we do not take, in the repository and not in the diff.
    Repository,
    CommitNotFound,
    NeedsParts,
    LockMissing,
    LockForm,
    PartRefused,
    PartsTooLarge,
    PartsDoNotFit,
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
            Stop::Repository => "REPOSITORY_REFUSED",
            Stop::CommitNotFound => "COMMIT_NOT_FOUND",
            Stop::NeedsParts => "NEEDS_PARTS",
            Stop::LockMissing => "LOCK_MISSING",
            Stop::LockForm => "LOCK_FORM",
            Stop::PartRefused => "PART_REFUSED",
            Stop::PartsTooLarge => "PARTS_TOO_LARGE",
            Stop::PartsDoNotFit => "PARTS_DO_NOT_FIT",
            Stop::CageOpen => "CAGE_OPEN",
            Stop::CageFailed => "CAGE_FAILED",
            Stop::FetchFailed => "FETCH_FAILED",
        }
    }
    /// Ours to mend. Nothing a project or its author brings may end here: such
    /// a run is asked again, and would spend the day's money.
    pub fn machine(self) -> bool {
        matches!(self, Stop::CageOpen | Stop::CageFailed | Stop::FetchFailed)
    }
}
