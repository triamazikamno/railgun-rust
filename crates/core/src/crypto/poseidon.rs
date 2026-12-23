//! Circomlib-compatible Poseidon hash over the BN254 scalar field.
//!
//! The algorithm and its constants table are those of `poseidon_opt` in circomlibjs, adapted from
//! <https://github.com/logos-storage/rs-poseidon> (MIT or Apache-2.0).

use std::{slice::Iter, sync::LazyLock};

use alloy::primitives::U256;
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, Field, PrimeField};
use serde::Deserialize;

use crate::crypto::ark_utils::prime_field_to_u256;

/// The hash state holds one cell more than there are inputs, and the table covers 16 inputs.
const MAX_WIDTH: usize = 17;

/// Constants for one state width. Matrices are flattened, with one row per output cell.
struct Constants {
    round: Vec<Fr>,
    mds: Vec<Fr>,
    /// Replaces `mds` in the last full round before the partial rounds.
    pre_sparse: Vec<Fr>,
    /// `2 * width - 1` factors for each partial round: the first row, then the first column of a
    /// matrix that is otherwise the identity.
    sparse: Vec<Fr>,
}

/// Ordered by width, starting at 2.
static CONSTANTS: LazyLock<Vec<Constants>> = LazyLock::new(|| {
    #[derive(Deserialize)]
    #[serde(rename_all = "UPPERCASE")]
    struct Table {
        c: Vec<Vec<U256>>,
        m: Vec<Vec<Vec<U256>>>,
        p: Vec<Vec<Vec<U256>>>,
        s: Vec<Vec<U256>>,
    }

    let table: Table = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/resources/poseidon/poseidon_constants_opt.json"
    )))
    .expect("embedded Poseidon constants are valid");

    let list = |values: Vec<U256>| values.into_iter().map(field).collect();
    // The table stores matrices by input cell.
    let matrix = |columns: Vec<Vec<U256>>| {
        (0..columns.len())
            .flat_map(|row| columns.iter().map(move |column| field(column[row])))
            .collect()
    };
    table
        .c
        .into_iter()
        .zip(table.m)
        .zip(table.p)
        .zip(table.s)
        .map(|(((round, mds), pre_sparse), sparse)| Constants {
            round: list(round),
            mds: matrix(mds),
            pre_sparse: matrix(pre_sparse),
            sparse: list(sparse),
        })
        .collect()
});

/// Hashes `inputs`, each reduced modulo the scalar field.
///
/// # Panics
///
/// Panics unless there are 1 to 16 inputs.
#[must_use]
pub fn poseidon(inputs: Vec<U256>) -> U256 {
    let width = inputs.len() + 1;
    assert!(
        (2..=MAX_WIDTH).contains(&width),
        "Poseidon takes 1 to 16 inputs"
    );
    let constants = &CONSTANTS[width - 2];
    let mut round_constants = constants.round.iter();

    let mut cells = [Fr::ZERO; MAX_WIDTH];
    let state = &mut cells[..width];
    for (cell, input) in state[1..].iter_mut().zip(inputs) {
        *cell = field(input);
    }

    add_constants(state, &mut round_constants);
    for matrix in [
        &constants.mds,
        &constants.mds,
        &constants.mds,
        &constants.pre_sparse,
    ] {
        full_round(state, &mut round_constants, matrix);
    }

    for factors in constants.sparse.chunks_exact(2 * width - 1) {
        let (row, column) = factors.split_at(width);
        state[0] = pow5(state[0]);
        add_constants(&mut state[..1], &mut round_constants);
        let first = state[0];
        state[0] = dot(row, state);
        for (cell, factor) in state[1..].iter_mut().zip(column) {
            *cell += first * factor;
        }
    }

    // The last round adds no constants: the table has none left for it.
    for _ in 0..4 {
        full_round(state, &mut round_constants, &constants.mds);
    }

    prime_field_to_u256(state[0])
}

fn field(value: U256) -> Fr {
    Fr::from_be_bytes_mod_order(&value.to_be_bytes::<32>())
}

fn full_round(state: &mut [Fr], round_constants: &mut Iter<'_, Fr>, matrix: &[Fr]) {
    for cell in &mut *state {
        *cell = pow5(*cell);
    }
    add_constants(state, round_constants);

    let width = state.len();
    let mut previous = [Fr::ZERO; MAX_WIDTH];
    previous[..width].copy_from_slice(state);
    for (cell, row) in state.iter_mut().zip(matrix.chunks_exact(width)) {
        *cell = dot(row, &previous);
    }
}

fn add_constants(cells: &mut [Fr], round_constants: &mut Iter<'_, Fr>) {
    for (cell, constant) in cells.iter_mut().zip(round_constants) {
        *cell += constant;
    }
}

fn pow5(value: Fr) -> Fr {
    value.square().square() * value
}

fn dot(left: &[Fr], right: &[Fr]) -> Fr {
    left.iter().zip(right).map(|(a, b)| *a * b).sum()
}

#[cfg(test)]
mod tests {
    use ruint::uint;

    use super::*;
    use crate::crypto::SCALAR_FIELD;

    /// Hashes of `[1]`, `[1, 2]` and so on up to 16 inputs, computed with `rs-poseidon`.
    const EXPECTED: [U256; 16] = uint!([
        0x29176100eaa962bdc1fe6c654d6a3c130e96a4d1168b33848b897dc502820133_U256,
        0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a_U256,
        0x0e7732d89e6939c0ff03d5e58dab6302f3230e269dc5b968f725df34ab36d732_U256,
        0x299c867db6c1fdd79dcefa40e4510b9837e60ebb1ce0663dbaa525df65250465_U256,
        0x0dab9449e4a1398a15224c0b15a49d598b2174d305a316c918125f8feeb123c0_U256,
        0x2d1a03850084442813c8ebf094dea47538490a68b05f2239134a4cca2f6302e1_U256,
        0x1c2f3482dbb140c4ebb9ada49abdbc374a9a85fcfc6533ec2e9df45b4921c318_U256,
        0x2921ab9bd0140cbc98e40395c0fefb40337a4d54fbbecd9a4d43b3d8d0c4d8d1_U256,
        0x1e0b893aa2ad802275e749d260330b7675b22bb3aaa4461d204af32e60cd9078_U256,
        0x0816126a09c29ecfcc0628461dacfb9459816fc60d6738b78db9ad07206fdc21_U256,
        0x07e5b070aa2dba008f30a6b785b6c5ae2429e211f71cacdbdae0e07fc05b47a8_U256,
        0x058814945232937db248a01e7cc55b3d681cc08702c8168494e856c1ef7693b5_U256,
        0x0f918939632fadca6456a2fe6e65a124828d4c3920d379cc744e90a666887806_U256,
        0x1278779aaafc5ca58bf573151005830cdb4683fb26591c85a7464d4f0e527776_U256,
        0x094ae33b67a845998abb55e917642d4022d078d96f7c36ea11da4273ecf20f50_U256,
        0x16159a551cbb66108281a48099fff949ae08afd7f1f2ec06de2ffb96b919b765_U256,
    ]);

    #[test]
    fn matches_circomlib_for_every_input_count_and_reduces_inputs() {
        for (expected, count) in EXPECTED.into_iter().zip(1_u64..) {
            let inputs: Vec<U256> = (1..=count).map(U256::from).collect();
            let unreduced = inputs.iter().map(|input| input + SCALAR_FIELD).collect();
            assert_eq!(poseidon(inputs), expected, "{count} inputs");
            assert_eq!(poseidon(unreduced), expected, "{count} unreduced inputs");
        }
    }
}
