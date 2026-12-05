//! Compile tests for `#[derive(TreeHash)]`, in three directories.
//!
//! - `tests/compile_fail/`: each file is one invalid use of the derive, refused by `cargo check`.
//! - `tests/compile_fail_monomorphized/`: each file is an illegal instance of a generic union.
//!   `cargo check` accepts it, and `cargo build` refuses it.
//! - `tests/compile_pass/`: each file is a legal union, built and run.
//!
//! Each refused file pins its diagnostic in the `.stderr` file alongside it.
//! These messages are the macro's contract as much as the happy path.
//! If a rejection stops firing, or its message regresses, this suite fails.
//!
//! To regenerate the `.stderr` files after an intentional diagnostic change, run:
//!
//! ```text
//! TRYBUILD=overwrite cargo test --test trybuild
//! ```

#[test]
fn compile_fail() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/*.rs");
}

/// Builds legal unions, and generic unions that only an instance can refuse.
///
/// A pass case makes trybuild build rather than check, so instances are compiled and checked.
#[test]
fn compile_fail_monomorphized_and_compile_pass() {
    let t = trybuild::TestCases::new();
    t.pass("tests/compile_pass/*.rs");
    t.compile_fail("tests/compile_fail_monomorphized/*.rs");
}
