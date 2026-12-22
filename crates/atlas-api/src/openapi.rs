use crate::schema::{http_path, rpc_names, streaming_rpcs};

pub fn document(proto: &str) -> String {
    let mut paths = serde_json::Map::new();
    for rpc in rpc_names(proto) {
        let path = http_path(&rpc);
        let streaming = streaming_rpcs().contains(&rpc.as_str());
        let mut operation = serde_json::Map::new();
        operation.insert("operationId".into(), serde_json::Value::String(rpc.clone()));
        operation.insert(
            "tags".into(),
            serde_json::Value::Array(vec![serde_json::Value::String("Atlas".into())]),
        );
        if streaming {
            operation.insert(
                "description".into(),
                serde_json::Value::String(
                    "Server-sent events filtered to the subscriber view.".into(),
                ),
            );
        }
        let mut request = serde_json::Map::new();
        request.insert("required".into(), serde_json::Value::Bool(true));
        request.insert(
            "content".into(),
            serde_json::json!({
                "application/json": {
                    "schema": { "$ref": format!("#/components/schemas/{rpc}Request") }
                }
            }),
        );
        operation.insert("requestBody".into(), serde_json::Value::Object(request));
        let content_type = if streaming {
            "text/event-stream"
        } else {
            "application/json"
        };
        operation.insert(
            "responses".into(),
            serde_json::json!({
                "200": {
                    "description": "Success",
                    "content": {
                        content_type: {
                            "schema": { "$ref": format!("#/components/schemas/{rpc}Response") }
                        }
                    }
                },
                "404": { "description": "Not found" }
            }),
        );
        paths.insert(
            path,
            serde_json::json!({ "post": serde_json::Value::Object(operation) }),
        );
    }

    let doc = serde_json::json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Atlas API",
            "version": "1.0.0",
            "description": "Public Atlas server API. Denied requests are indistinguishable from not found."
        },
        "servers": [{ "url": "/" }],
        "paths": paths,
        "components": {
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": { "error": { "type": "string" } }
                }
            }
        }
    });
    serde_json::to_string_pretty(&doc).expect("openapi")
}
