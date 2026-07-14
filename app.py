import streamlit as st
import pandas as pd
from eth_utils.address import to_checksum_address, is_address
from eth_utils import keccak, to_bytes
from eth_abi import encode
import json

st.set_page_config(page_title="Exsaverse Whitelist Checker", page_icon="🛡️", layout="wide")

def get_leaf(address: str, amount: int = None) -> bytes:
    addr = to_checksum_address(address)
    if amount and amount > 0:
        encoded = encode(['address', 'uint256'], [addr, amount])
        return keccak(keccak(encoded))
    return keccak(to_bytes(hexstr=addr))

def verify_merkle_proof(leaf: bytes, proof: list, root: bytes) -> bool:
    computed = leaf
    for p in proof:
        computed = keccak(computed + p) if computed < p else keccak(p + computed)
    return computed == root

def parse_proof(text: str):
    text = text.strip()
    if not text: return []
    try:
        data = json.loads(text) if text.startswith("[") else [line.strip() for line in text.split("\n") if line.strip()]
        return [to_bytes(hexstr=p) for p in data]
    except:
        return None

def build_merkle_tree(leaves):
    if not leaves: return [], None
    leaves = sorted(leaves)
    tree = [leaves]
    while len(tree[-1]) > 1:
        level = []
        for i in range(0, len(tree[-1]), 2):
            left = tree[-1][i]
            right = tree[-1][i+1] if i+1 < len(tree[-1]) else left
            level.append(keccak(left + right) if left < right else keccak(right + left))
        tree.append(level)
    return tree, tree[-1][0]

def get_merkle_proof(tree, index):
    proof = []
    for level in tree[:-1]:
        sib = index + 1 if index % 2 == 0 else index - 1
        if sib < len(level): proof.append(level[sib])
        index //= 2
    return proof

st.title("🛡️ Exsaverse Whitelist Checker")
st.markdown("**Tool Internal Exsaverse** — Verifikasi & Generate Merkle Proof")

tab1, tab2, tab3, tab4 = st.tabs(["📋 CSV Checker", "🌳 Verify Proof", "🌲 Generate Proof", "📜 Solidity"])

with tab1:
    st.header("Cek dari Daftar CSV")
    wallet = st.text_input("Wallet Address")
    if wallet and 'projects' in st.session_state:
        norm = normalize_address(wallet)
        if is_address(wallet):
            data = [{"Project": name, "Status": "✅ ELIGIBLE" if norm in addrs else "❌ Tidak"} 
                    for name, addrs in st.session_state.projects.items()]
            st.dataframe(pd.DataFrame(data), use_container_width=True, hide_index=True)

with tab2:
    st.header("Verifikasi Merkle Proof")
    with st.form("verify"):
        root = st.text_input("Merkle Root")
        address = st.text_input("Wallet Address")
        amount = st.number_input("Amount", min_value=0, value=0)
        proof_text = st.text_area("Merkle Proof", height=120)
        if st.form_submit_button("Verifikasi"):
            if root and address and proof_text:
                leaf = get_leaf(address, amount if amount > 0 else None)
                proof = parse_proof(proof_text)
                if proof and verify_merkle_proof(leaf, proof, to_bytes(hexstr=root)):
                    st.success("✅ VALID")
                else:
                    st.error("❌ INVALID")

with tab3:
    st.header("🌲 Generate Merkle Proof")
    csv_file = st.file_uploader("Upload CSV Whitelist", type="csv")
    if csv_file:
        df = pd.read_csv(csv_file)
        addr_col = next((c for c in df.columns if 'address' in c.lower() or 'wallet' in c.lower()), None)
        if addr_col:
            valid_data = []
            for _, row in df.iterrows():
                addr = str(row[addr_col]).strip()
                amt = int(row.get('amount', 0)) if pd.notna(row.get('amount', 0)) else 0
                if is_address(addr):
                    valid_data.append({"address": to_checksum_address(addr), "amount": amt, "leaf": get_leaf(addr, amt if amt > 0 else None)})
            st.success(f"{len(valid_data)} alamat valid")
            if st.button("Bangun Merkle Tree"):
                tree, root = build_merkle_tree([d["leaf"] for d in valid_data])
                st.session_state.merkle_tree = tree
                st.session_state.merkle_data = valid_data
                st.session_state.merkle_root = root.hex()
                st.success("Merkle Tree dibuat!")
            if 'merkle_tree' in st.session_state:
                target_addr = st.text_input("Target Wallet")
                target_amt = st.number_input("Target Amount", min_value=0, value=0)
                if st.button("Generate Proof"):
                    target_leaf = get_leaf(target_addr, target_amt if target_amt > 0 else None)
                    for i, data in enumerate(st.session_state.merkle_data):
                        if data["leaf"] == target_leaf:
                            proof = ["0x" + p.hex() for p in get_merkle_proof(st.session_state.merkle_tree, i)]
                            st.json({"address": target_addr, "amount": target_amt, "merkleRoot": "0x"+st.session_state.merkle_root, "proof": proof})
                            break

with tab4:
    st.header("📜 Solidity Contract")
    st.code('''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

contract ExsaverseMerkleWhitelist is Ownable {
    bytes32 public merkleRoot;
    constructor(bytes32 _merkleRoot) Ownable(msg.sender) { merkleRoot = _merkleRoot; }
    function verifyWhitelist(address account, uint256 amount, bytes32[] calldata proof) public view returns (bool) {
        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(account, amount))));
        return MerkleProof.verify(proof, merkleRoot, leaf);
    }
}''', language="solidity")
