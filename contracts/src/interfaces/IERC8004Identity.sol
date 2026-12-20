// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC8004Identity {
    function ownerOf(uint256 tokenId) external view returns (address);
    function getAgentWallet(uint256 agentId) external view returns (address);
    function tokenURI(uint256 tokenId) external view returns (string memory);
}
