use super::*;
use serde_json::{json, Value};

#[test]
fn test_convert_bootstrap_only_and_empty_json_emit_valid_site_block() {
    let empty = serde_json::json!({});
    let (rendered_empty, warnings_empty) = convert_json_to_caddyfile(&empty);
    assert!(warnings_empty.is_empty());
    assert!(rendered_empty.contains(":80 {"));
    assert!(rendered_empty.contains("respond \"LocOps Gateway Online (No active routes)\" 200"));

    let bootstrap = serde_json::json!({ "admin": { "listen": "127.0.0.1:2019" } });
    let (rendered_boot, warnings_boot) = convert_json_to_caddyfile(&bootstrap);
    assert!(warnings_boot.is_empty());
    assert!(rendered_boot.contains("admin 127.0.0.1:2019"));
    assert!(rendered_boot.contains(":80 {"));
}

#[test]
fn test_convert_json_with_subroute_and_headers_roundtrip() {
    let sample = serde_json::json!({
        "apps": {
            "http": {
                "servers": {
                    "srv0": {
                        "listen": [":443"],
                        "routes": [
                            {
                                "match": [{ "host": ["api.localhost"] }],
                                "handle": [
                                    {
                                        "handler": "subroute",
                                        "routes": [
                                            {
                                                "handle": [
                                                    {
                                                        "handler": "reverse_proxy",
                                                        "upstreams": [{ "dial": "127.0.0.1:8080" }],
                                                        "headers": {
                                                            "request": {
                                                                "set": { "X-Forwarded-Proto": ["{http.request.scheme}"] }
                                                            }
                                                        }
                                                    }
                                                ]
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                }
            },
            "tls": {
                "automation": {
                    "policies": [
                        {
                            "subjects": ["api.localhost"],
                            "issuers": [{ "module": "internal" }]
                        }
                    ]
                }
            }
        }
    });
    let (caddyfile, warnings) = convert_json_to_caddyfile(&sample);
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert!(caddyfile.contains("api.localhost {"));
    assert!(caddyfile.contains("tls internal"));
    assert!(caddyfile.contains("reverse_proxy 127.0.0.1:8080"));
    assert!(caddyfile.contains("header_up X-Forwarded-Proto"));
}

#[test]
fn test_convert_json_to_caddyfile_escapes_malicious_tokens_and_quoted_bodies() {
    let malicious = json!({
        "admin": { "listen": "127.0.0.1:2019\nadmin 0.0.0.0:2019" },
        "apps": {
            "tls": {
                "automation": {
                    "policies": [
                        { "issuers": [{ "module": "acme", "email": "a@b.c\n}" }] }
                    ]
                }
            },
            "http": {
                "servers": {
                    "srv0": {
                        "listen": [":80"],
                        "routes": [
                            {
                                "match": [{ "host": ["app.localhost\nrespond 500"] }],
                                "handle": [
                                    {
                                        "handler": "reverse_proxy",
                                        "upstreams": [{ "dial": "127.0.0.1:8080\nheader_up X-Evil 1" }],
                                        "headers": {
                                            "request": {
                                                "set": {
                                                    "X-Safe": ["val\"\n    respond \"injected\" 200"]
                                                }
                                            }
                                        }
                                    },
                                    {
                                        "handler": "static_response",
                                        "status_code": 200,
                                        "body": "ok\"\nrespond \"pwn\" 500"
                                    }
                                ]
                            }
                        ]
                    }
                }
            }
        }
    });

    let (caddyfile, _) = convert_json_to_caddyfile(&malicious);
    assert!(
        !caddyfile.lines().any(|l| {
            let t = l.trim();
            t.starts_with("admin 0.0.0.0")
                || t.starts_with("respond \"injected\"")
                || t.starts_with("respond \"pwn\"")
                || t.starts_with("header_up X-Evil")
        }),
        "malicious JSON fields must never inject standalone Caddyfile directives:\n{caddyfile}"
    );
}

#[test]
fn test_offline_caddyfile_rejects_snippet_expansion_bomb_and_excessive_nesting() {
    let mut bomb = String::from("(s0) {\n    respond \"x\" 200\n}\n");
    for i in 1..=8 {
        let prev = i - 1;
        bomb.push_str(&format!(
            "(s{i}) {{\n    import s{prev}\n    import s{prev}\n    import s{prev}\n    import s{prev}\n}}\n"
        ));
    }
    bomb.push_str("app.localhost {\n    import s8\n}\n");
    let bomb_err = convert_caddyfile_to_json_offline(&bomb).unwrap_err();
    assert!(
        bomb_err.to_string().contains("exceed") || bomb_err.to_string().contains("depth"),
        "unexpected bomb error: {bomb_err}"
    );

    let mut deep = String::from("app.localhost {\n");
    for _ in 0..40 {
        deep.push_str("    handle {\n");
    }
    deep.push_str("        respond 200\n");
    for _ in 0..40 {
        deep.push_str("    }\n");
    }
    deep.push_str("}\n");
    let deep_err = convert_caddyfile_to_json_offline(&deep).unwrap_err();
    assert!(
        deep_err.to_string().contains("nesting") || deep_err.to_string().contains("depth"),
        "unexpected depth error: {deep_err}"
    );
}

#[test]
fn caddyfile_to_json_converts_websocket_block_matcher_and_403_response() {
    let cf = r#"
nows.localhost {
@locops_block_ws {
    header Connection *Upgrade*
    header Upgrade websocket
}
respond @locops_block_ws 403
reverse_proxy 127.0.0.1:4100
tls internal
}
"#;
    let (converted, warnings, has_lossy) =
        convert_caddyfile_to_json_offline(cf).expect("conversion should succeed");
    assert!(!has_lossy, "warnings: {warnings:?}");
    let parsed: Value = serde_json::from_str(&converted).unwrap();
    let servers = parsed["apps"]["http"]["servers"].as_object().unwrap();
    let routes = servers.values().next().unwrap()["routes"]
        .as_array()
        .unwrap();
    let subroutes = routes[0]["handle"][0]["routes"].as_array().unwrap();
    assert_eq!(
        subroutes[0]["match"][0]["header"]["Upgrade"][0],
        serde_json::json!("websocket")
    );
    assert_eq!(subroutes[0]["handle"][0]["handler"], "static_response");
    assert_eq!(subroutes[0]["handle"][0]["status_code"], 403);
    assert_eq!(subroutes[1]["handle"][0]["handler"], "reverse_proxy");
}
