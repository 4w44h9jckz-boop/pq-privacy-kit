// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

/// @title A pool of ether notes shaped like Railgun, whose transfers are proved on leanPCS
/// @notice pq-privacy-kit's pool (spec/pool.md), for its local chain. Unreviewed: not for real funds.
/// @dev A transfer's EIP-8141 transaction carries two leanPCS proof frames: the transfer's, whose public
/// value is the digest, and the approval's, whose public value is `auth`, both proved for one bound. The
/// contract rebuilds digest and bound from its call and asks `claims` whether the transaction proves both
/// claims under LEANPCS_VERIFIER. Solidity cannot emit `HASCLAIM`, so `claims` is a few bytes of code that
/// does (contracts/build/Claims.json).
contract Pool {
    uint256 private constant LEVELS = 10;
    bytes32 private constant NOTE = "pqkit/pool/note/v1";
    bytes32 private constant BOUND = "pqkit/pool/bound/v1";

    /// @notice Returns whether this transaction proves the claim in its calldata under LEANPCS_VERIFIER.
    address public immutable claims;
    /// @notice The PIOP contract of approvals by one secret.
    address public immutable approvals;
    /// @notice The PIOP contract of transfers with one input.
    address public immutable transfersOne;
    /// @notice The PIOP contract of transfers with two inputs.
    address public immutable transfersTwo;

    /// @notice The number of notes in the tree.
    uint256 public count;
    /// @notice The current root.
    bytes32 public root;
    /// @notice Every root the tree has had.
    mapping(bytes32 => bool) public isRoot;
    /// @notice The nullifiers seen.
    mapping(bytes32 => bool) public isSpent;

    bytes32[LEVELS] private empty;
    bytes32[3][LEVELS] private filled;

    /// @notice A note entered the tree at `index`, with the envelope that tells its owner.
    event Note(uint256 indexed index, bytes32 note, bytes envelope);
    /// @notice These notes were spent.
    event Nullified(bytes32[] nullifiers);

    constructor(address claims_, address approvals_, address transfersOne_, address transfersTwo_) {
        claims = claims_;
        approvals = approvals_;
        transfersOne = transfersOne_;
        transfersTwo = transfersTwo_;
        bytes32 e = 0;
        for (uint256 l = 0; l < LEVELS; l++) {
            empty[l] = e;
            e = keccak256(abi.encodePacked(e, e, e, e));
        }
        root = e;
        isRoot[e] = true;
    }

    /// @notice Puts `msg.value` into a note for `npk`. Needs no proof: the contract computes the note.
    function shield(bytes32 npk, bytes calldata envelope) external payable {
        require(msg.value >> 128 == 0, "amount");
        insert(noteOf(npk, msg.value), envelope);
    }

    /// @notice Spends one or two notes into two outputs. With `amount` above zero the second output is a
    /// withdrawal of `amount` to `to`, paid last and kept out of the tree.
    function transfer(
        bytes32 auth,
        bytes32[] calldata roots,
        bytes32[] calldata nullifiers,
        bytes32[2] calldata outputs,
        address to,
        uint128 amount,
        bytes calldata envelope0,
        bytes calldata envelope1
    ) external {
        uint256 n = roots.length;
        require((n == 1 || n == 2) && nullifiers.length == n, "shape");
        for (uint256 i = 0; i < n; i++) {
            require(isRoot[roots[i]], "root");
            require(!isSpent[nullifiers[i]], "spent");
            isSpent[nullifiers[i]] = true;
        }
        bytes32 bound = boundOf(to, amount, envelope0, envelope1);
        bytes32 digest = keccak256(abi.encodePacked(auth, roots, nullifiers, outputs, bytes32(0)));
        require(proved(n == 1 ? transfersOne : transfersTwo, digest, bound), "transfer");
        require(proved(approvals, auth, bound), "approval");
        emit Nullified(nullifiers);
        insert(outputs[0], envelope0);
        if (amount == 0) {
            require(to == address(0), "recipient");
            insert(outputs[1], envelope1);
        } else {
            require(outputs[1] == noteOf(bytes32(uint256(uint160(to))), amount), "withdrawal");
            require(envelope1.length == 0, "envelope");
            (bool ok,) = to.call{value: amount}("");
            require(ok, "payment");
        }
    }

    function boundOf(address to, uint128 amount, bytes calldata envelope0, bytes calldata envelope1)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                BOUND,
                block.chainid,
                uint256(uint160(address(this))),
                uint256(uint160(to)),
                uint256(amount),
                keccak256(envelope0),
                keccak256(envelope1)
            )
        );
    }

    /// @dev The claim `32 ‖ 64 ‖ piop ‖ piop_key ‖ y ‖ bound`, with no `piop_key`: 12 zero bytes.
    function proved(address piop, bytes32 y, bytes32 bound) private view returns (bool) {
        (bool ok, bytes memory out) =
            claims.staticcall(abi.encodePacked(uint8(32), uint8(64), piop, bytes12(0), y, bound));
        return ok && out.length == 32 && abi.decode(out, (bool));
    }

    /// @dev An ether note: its token word is zero.
    function noteOf(bytes32 npk, uint256 amount) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(NOTE, npk, bytes32(0), amount));
    }

    function insert(bytes32 leaf, bytes calldata envelope) private {
        uint256 index = count;
        require(index < 4 ** LEVELS, "full");
        count = index + 1;
        bytes32 node = leaf;
        uint256 at = index;
        for (uint256 l = 0; l < LEVELS; l++) {
            uint256 p = at & 3;
            bytes32[4] memory c;
            for (uint256 j = 0; j < 4; j++) {
                c[j] = j < p ? filled[l][j] : j == p ? node : empty[l];
            }
            if (p < 3) filled[l][p] = node;
            node = keccak256(abi.encodePacked(c));
            at >>= 2;
        }
        root = node;
        isRoot[node] = true;
        emit Note(index, leaf, envelope);
    }
}
