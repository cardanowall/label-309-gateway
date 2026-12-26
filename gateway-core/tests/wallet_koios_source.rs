//! The wallet's Koios UTxO source against a server that answers the way Koios does:
//! it caps a page, applies the filters of the query string, and reports what an
//! output carries only when asked to.
//!
//! Driven over a loopback socket with no live HTTP and no Postgres.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::routing::post;
use axum::{Json, Router};
use gateway_core::chain::egress::ChainEgress;
use gateway_core::chain::gateway::ProviderKind;
use gateway_core::chain::params::Network;
use gateway_core::wallet::utxo::{KoiosUtxoSource, ObservedUtxo, UtxoRef, UtxoSource};
use serde_json::{json, Value};

/// The most rows public Koios returns for one request.
const PAGE_CAP: usize = 1000;

/// The outputs at the wallet's address, as Koios holds them.
type Outputs = Arc<Vec<Value>>;

fn output(n: u32) -> Value {
    json!({
        "tx_hash": format!("{n:064x}"),
        "tx_index": n % 3,
        "value": "6000000",
        "asset_list": [],
        "reference_script": null,
    })
}

async fn address_utxos(
    State(outputs): State<Outputs>,
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> Json<Vec<Value>> {
    let place = |row: &Value| {
        let hash = row["tx_hash"].as_str().expect("tx_hash").to_string();
        (hash, row["tx_index"].as_u64().expect("tx_index"))
    };
    // `(tx_hash.gt.H,and(tx_hash.eq.H,tx_index.gt.I))`
    let after = query.get("or").map(|filter| {
        let part = |operator: &str| {
            let rest = filter.split(operator).nth(1).expect("a keyset filter");
            rest.split([',', ')']).next().expect("a value").to_string()
        };
        let index: u64 = part("tx_index.gt.").parse().expect("an index");
        (part("tx_hash.gt."), index)
    });
    let limit = query.get("limit").map_or(PAGE_CAP, |l| l.parse().unwrap());

    let mut rows: Vec<Value> = outputs.iter().cloned().collect();
    rows.sort_by_key(place);
    for row in &mut rows {
        if body["_extended"] != true {
            row["asset_list"] = Value::Null;
            row["reference_script"] = Value::Null;
        }
    }
    rows.retain(|row| {
        after.as_ref().is_none_or(|after| place(row) > *after)
            && (!query.contains_key("asset_list") || row["asset_list"] == json!([]))
            && (!query.contains_key("reference_script") || row["reference_script"].is_null())
    });
    rows.truncate(limit.min(PAGE_CAP));
    Json(rows)
}

/// Answers for the outputs it knows by name; output 7 is spent. The body is as long as
/// the public tier takes.
async fn utxo_info(State(outputs): State<Outputs>, body: String) -> Json<Vec<Value>> {
    assert!(body.len() <= 1024, "a request of {} bytes", body.len());
    let body: Value = serde_json::from_str(&body).expect("JSON");
    let asked = body["_utxo_refs"].as_array().expect("refs");
    let known = outputs.iter().filter(|row| {
        let name = format!("{}#{}", row["tx_hash"].as_str().unwrap(), row["tx_index"]);
        asked.contains(&json!(name))
    });
    let answer = known.map(|row| {
        let is_spent = row["tx_hash"] == output(7)["tx_hash"];
        json!({ "tx_hash": row["tx_hash"], "tx_index": row["tx_index"], "is_spent": is_spent })
    });
    Json(answer.collect())
}

async fn source_over(outputs: Vec<Value>) -> KoiosUtxoSource {
    let app = Router::new()
        .route("/address_utxos", post(address_utxos))
        .route("/utxo_info", post(utxo_info))
        .with_state(Arc::new(outputs));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let egress = ChainEgress::unlimited(Network::Preprod).provider(ProviderKind::Koios);
    KoiosUtxoSource::new(base_url, None, egress).expect("source")
}

fn plain(observed: &[ObservedUtxo]) -> usize {
    observed.iter().filter(|o| o.plain).count()
}

/// Anyone can send outputs to the wallet's address, so neither how many there are nor
/// how much one of them carries may hide the wallet's own.
#[tokio::test]
async fn every_output_is_listed_however_many_there_are_and_whatever_they_carry() {
    let mut outputs: Vec<Value> = (0..1100).map(output).collect();
    outputs[3]["asset_list"] = json!([{ "asset_name": "00".repeat(9 * 1024 * 1024 / 2) }]);
    outputs[4]["reference_script"] = json!({ "hash": "cd", "size": 5951 });

    let observed = source_over(outputs)
        .await
        .address_utxos("addr_test1")
        .await
        .expect("list the address");

    assert_eq!(observed.len(), 1100);
    assert_eq!(plain(&observed), 1098);
    assert!(!observed[3].plain && !observed[4].plain);
}

/// An output Koios does not know gets no answer, which is not the same as unspent.
#[tokio::test]
async fn outputs_are_asked_about_by_name() {
    let source = source_over((0..40).map(output).collect()).await;
    let named = |n: u32| UtxoRef {
        tx_hash: hex::decode(format!("{n:064x}"))
            .unwrap()
            .try_into()
            .unwrap(),
        output_index: n % 3,
    };
    let asked: Vec<UtxoRef> = (0..41).map(named).collect();

    let spent = source.spent_status(&asked).await.expect("spent status");

    let expected = (0..40).map(|n| (named(n), n == 7)).collect();
    assert_eq!(spent, expected);
}
