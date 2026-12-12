use qor_verify_core::vectors::evaluate_vector;
use qor_verify_core::Value;

fn obj(rows: Vec<(&str, Value)>) -> Value {
    Value::Object(rows.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
fn s(v: &str) -> Value { Value::String(v.into()) }
fn i(v: i64) -> Value { Value::Int(v) }
fn verdict_map(rows: Vec<(&str, Value)>) -> Value { obj(rows) }
fn vector(map: Value, exit_code: Value) -> Value {
    obj(vec![("id", s("t")), ("kind", s("verdict_map_check")), ("verdict_map", map), ("exit_code", exit_code)])
}
fn code(row: &Value) -> String {
    format!("{}:{}", row.get("status").and_then(Value::as_str).unwrap_or(""), row.get("code").and_then(Value::as_str).unwrap_or(""))
}
fn eval(map: Value, exit_code: Value) -> String { code(&evaluate_vector(&vector(map, exit_code))) }

#[test]
fn verdict_map_is_validated_fail_closed() {
    let accept = || verdict_map(vec![("0", s("ACCEPT"))]);
    assert_eq!(eval(accept(), i(0)), "ACCEPT:OK");
    assert_eq!(eval(verdict_map(vec![("0", s("ACCEPT")), ("1", s("BOGUS"))]), i(0)), "REFUSE:CONTRACT_BAD_VERDICT");
    assert_eq!(eval(verdict_map(vec![("0", s("ACCEPT")), ("01", s("REJECT"))]), i(0)), "REFUSE:CONTRACT_BAD_EXIT_CODE");
    assert_eq!(eval(verdict_map(vec![("0", s("ACCEPT")), ("+1", s("REJECT"))]), i(0)), "REFUSE:CONTRACT_BAD_EXIT_CODE");
    assert_eq!(eval(verdict_map(vec![("0", s("PASS"))]), i(0)), "REFUSE:CONTRACT_BAD_VERDICT");
    assert_eq!(eval(verdict_map(vec![("0", s("accept"))]), i(0)), "REFUSE:CONTRACT_BAD_VERDICT");
    assert_eq!(eval(verdict_map(vec![]), i(0)), "REFUSE:CONTRACT_BAD_EXIT_CODE");
    assert_eq!(eval(Value::Array(vec![]), i(0)), "REFUSE:CONTRACT_SCHEMA_INVALID");
    assert_eq!(eval(s("x"), i(0)), "REFUSE:CONTRACT_SCHEMA_INVALID");
    assert_eq!(eval(verdict_map(vec![("0", i(5))]), i(0)), "REFUSE:CONTRACT_BAD_VERDICT");
    assert_eq!(eval(accept(), Value::Bool(true)), "REFUSE:CONTRACT_BAD_EXIT_CODE");
    assert_eq!(eval(accept(), i(9)), "REFUSE:VERDICT_UNMAPPED_EXIT");
}

#[test]
fn negative_pin_timestamps_and_role_schema_are_exact() {
    let pin = obj(vec![
        ("id", s("p")), ("kind", s("pin_expiry_check")),
        ("valid_until_ms", i(-1)), ("now_ms", i(-2)),
    ]);
    assert_eq!(code(&evaluate_vector(&pin)), "REFUSE:INTERFACE_CONTRACT_PIN_INVALID");

    for role in [s("builder"), s(""), i(5), Value::Null] {
        let v = obj(vec![("id", s("r")), ("kind", s("hop_role_check")), ("role", role)]);
        assert_eq!(code(&evaluate_vector(&v)), "REFUSE:CONTRACT_SCHEMA_INVALID");
    }
    let owner = obj(vec![("id", s("r")), ("kind", s("hop_role_check")), ("role", s("OWNER"))]);
    assert_eq!(code(&evaluate_vector(&owner)), "REFUSE:INTERFACE_ROLE_KEY_MISMATCH");
}

#[test]
fn uppercase_vector_input_hex_is_rejected() {
    let v = obj(vec![("id", s("h")), ("kind", s("jcs_canon")), ("input_hex", s("7B2261223A317D"))]);
    assert_eq!(code(&evaluate_vector(&v)), "REFUSE:JSON_PARSE_ERROR");
}
