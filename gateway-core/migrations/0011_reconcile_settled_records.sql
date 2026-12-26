-- A transaction could settle without its record: one whose send was never acknowledged left
-- the record behind, and one that landed instead of its replacement left it riding nothing.
--
-- A record still under way is settled by the confirm loop, which records the event and the
-- index work as well: the transaction is put back to where that loop has yet to settle it.
-- A record has one active transaction, so where another is active this one is put next to it.
UPDATE cw_core.chain_attempt a
SET status = CASE WHEN EXISTS (
                      SELECT 1 FROM cw_core.chain_attempt other
                      WHERE other.record_id = a.record_id
                        AND (other.status IN ('recorded', 'broadcast', 'stuck')
                             OR (other.status = 'confirmed' AND other.id < a.id)))
                  THEN 'superseded' ELSE 'broadcast' END,
    block_height = NULL, block_time = NULL, updated_at = now()
FROM cw_core.poe_record r
WHERE r.id = a.record_id
  AND a.status = 'confirmed' AND r.status IN ('submitting', 'submitted');

-- A settled record rides the transaction it shows, so that a rollback finds it by that one.
UPDATE cw_core.poe_record r
SET current_attempt_id = a.id
FROM cw_core.chain_attempt a
WHERE a.record_id = r.id AND a.tx_hash = r.tx_hash
  AND a.status = 'confirmed' AND r.status = 'confirmed'
  AND r.current_attempt_id IS DISTINCT FROM a.id;

-- A listed output that counts as spent can turn out unspent, and must then be seen to carry
-- nothing but ADA before it is offered, like every other one.
UPDATE cw_core.wallet_utxo
SET canonical = false, updated_at = now()
WHERE source = 'snapshot' AND canonical AND state = 'confirmed_spent';
