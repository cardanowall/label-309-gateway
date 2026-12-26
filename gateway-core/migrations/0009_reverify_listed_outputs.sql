-- An output the chain lists is offered to a publish only once it is seen to carry nothing
-- but ADA. The ones tracked so far were judged on a listing that did not say so, and a
-- transaction spending one that holds a token is refused. They are offered again once the
-- next grooming pass, at most fifteen minutes away, has seen what they carry.
UPDATE cw_core.wallet_utxo
SET canonical = false, updated_at = now()
WHERE source = 'snapshot' AND canonical AND state <> 'confirmed_spent';
