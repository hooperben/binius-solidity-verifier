// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GF128} from "./GF128.sol";

/// @title FRI fold arithmetic (additive-NTT folding, GenericOnTheFly domain).
/// @notice Ports the upstream `fri::fold::fold_chunk`. The NTT twiddle is a XOR of
///         per-layer subspace basis vectors selected by the block bits:
///         `twiddle(layer, block) = XOR_{j<layer, bit j of block set} twtab[off(layer)+j]`
///         where `off(layer)=layer·(layer−1)/2`. Each layer has its OWN basis
///         (upstream `GenericOnTheFly::twiddle` = evals[…−layer−1]), so `twtab` is a flat
///         per-layer table (proof-independent domain constant; twtab[off(L)+j] =
///         ntt.twiddle(L, 1<<j)). For log_domain_size 17 the table has 136 entries
///         (Σ_{L=1}^{16} L).
library FriFold {
    /// @notice NTT twiddle for (layer, block): XOR of the layer's basis vectors.
    function twiddle(uint256[] memory twtab, uint256 layer, uint256 blk)
        internal
        pure
        returns (uint256 t)
    {
        uint256 off = (layer * (layer - 1)) / 2;
        for (uint256 j = 0; j < layer; j++) {
            if ((blk >> j) & 1 == 1) t = GF128.add(t, twtab[off + j]);
        }
    }

    /// @notice FRI-fold a coset of `2^n` values to a single value using the `n` fold
    ///         challenges (upstream fold_chunk). `values` is consumed in place. `logLen`
    ///         is the log code length at this round; `chunkIndex` the coset index.
    function foldChunk(
        uint256[] memory values,
        uint256[] memory challenges,
        uint256[] memory twtab,
        uint256 logLen,
        uint256 chunkIndex
    ) internal pure returns (uint256) {
        uint256 n = challenges.length;
        uint256 logSize = n;
        uint256 size = values.length; // 2^n
        for (uint256 r = 0; r < n; r++) {
            uint256 layer = (logLen - r) - 1;
            uint256 half = size >> 1;
            for (uint256 io = 0; io < half; io++) {
                uint256 blk = (chunkIndex << (logSize - 1)) | io;
                uint256 t = twiddle(twtab, layer, blk);
                values[io] = GF128.foldPair(values[2 * io], values[2 * io + 1], t, challenges[r]);
            }
            size = half;
            logSize -= 1;
        }
        return values[0];
    }
}
