-- The signers of one transaction are looked up whenever its record is indexed, and whenever
-- the row they refer to is deleted. The primary key begins with the signer and does not help.
CREATE INDEX chain_record_signer_tx_idx ON cw_core.chain_record_signer (tx_hash);
