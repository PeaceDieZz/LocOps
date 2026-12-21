use locops_core::domain::{
    ChangeOperation, ChangeRecord, DomainError, DomainName, HeaderDirection, HeaderRule, Project,
    ProjectId, Route, RouteId, RouteStatus, TlsMode, UpstreamTarget,
};

#[test]
fn test_valid_domain_names() {
    let valid_cases = [
        "localhost",
        "example.test",
        "api.localdev.me",
        "my-service.internal",
        "app-123.test.site",
    ];

    for domain in valid_cases {
        let parsed = DomainName::parse(domain);
        assert!(parsed.is_ok(), "expected '{domain}' to be valid");
        assert_eq!(parsed.unwrap().as_str(), domain);
    }
}

#[test]
fn test_domain_name_normalization() {
    let parsed = DomainName::parse("  MY-App.LocalDev.Me  ").expect("should parse");
    assert_eq!(parsed.as_str(), "my-app.localdev.me");
}

#[test]
fn test_invalid_domain_names() {
    let invalid_cases = [
        ("", "empty domain"),
        ("   ", "whitespace only"),
        ("app/path", "contains slash"),
        ("app\\path", "contains backslash"),
        ("*.test", "contains wildcard"),
        ("app test", "contains space"),
        ("app.test:8080", "contains port"),
        ("https://app.test", "contains protocol"),
        ("-start.test", "label starts with hyphen"),
        ("end-.test", "label ends with hyphen"),
        (".leading.dot", "leading dot"),
        ("trailing.dot.", "trailing dot"),
        ("double..dot", "empty label"),
    ];

    for (domain, reason) in invalid_cases {
        let result = DomainName::parse(domain);
        assert!(
            matches!(result, Err(DomainError::InvalidDomainName(_))),
            "expected '{domain}' to fail validation ({reason})"
        );
    }
}

#[test]
fn test_upstream_target_creation() {
    let target = UpstreamTarget::new("127.0.0.1", 3000).expect("valid target");
    assert_eq!(target.host(), "127.0.0.1");
    assert_eq!(target.port(), 3000);
    assert_eq!(target.address(), "127.0.0.1:3000");

    // Test 0.0.0.0 normalization to 127.0.0.1
    let normalized = UpstreamTarget::new("0.0.0.0", 8080).expect("should normalize");
    assert_eq!(normalized.host(), "127.0.0.1");
}

#[test]
fn test_invalid_upstream_targets() {
    assert!(matches!(
        UpstreamTarget::new("", 3000),
        Err(DomainError::InvalidUpstreamTarget(_))
    ));
    assert!(matches!(
        UpstreamTarget::new("localhost", 0),
        Err(DomainError::InvalidUpstreamTarget(_))
    ));
}

#[test]
fn test_project_entity_creation() {
    let project = Project::new("My Web App", Some("/var/www/app".to_string()), 1700000000)
        .expect("valid project");

    assert_eq!(project.name, "My Web App");
    assert_eq!(project.root_path.as_deref(), Some("/var/www/app"));
    assert_eq!(project.created_at_epoch_s, 1700000000);

    // Empty name should fail
    let err = Project::new("   ", None, 1700000000);
    assert!(matches!(err, Err(DomainError::Validation(_))));
}

#[test]
fn test_route_entity_creation() {
    let project_id = ProjectId::new();
    let domain = DomainName::parse("api.test").unwrap();
    let target = UpstreamTarget::new("127.0.0.1", 4000).unwrap();

    let route = Route::new(
        project_id,
        domain.clone(),
        target.clone(),
        TlsMode::InternalCa,
        1700000000,
    );

    assert_eq!(route.project_id, project_id);
    assert_eq!(route.domain, domain);
    assert_eq!(route.target, target);
    assert_eq!(route.tls_mode, TlsMode::InternalCa);
    assert_eq!(route.status, RouteStatus::Inactive);
}

#[test]
fn test_change_record_creation() {
    let route_id = RouteId::new();
    let record = ChangeRecord {
        operation: ChangeOperation::Create,
        route_id,
        baseline_route: None,
        candidate_route: None,
        timestamp_epoch_s: 1700000000,
    };

    assert_eq!(record.operation, ChangeOperation::Create);
    assert_eq!(record.route_id, route_id);
}

#[test]
fn test_upstream_target_rejects_injection_characters() {
    for valid_host in [
        "127.0.0.1",
        "localhost",
        "::1",
        "[::1]",
        "192.168.1.10",
        "backend-1",
        "api.local",
    ] {
        assert!(
            UpstreamTarget::new(valid_host, 3000).is_ok(),
            "expected '{valid_host}' to be accepted"
        );
    }

    for unsafe_host in [
        "127.0.0.1\nrespond 200",
        "127.0.0.1\r\n",
        "127.0.0.1 { respond 200 }",
        "127.0.0.1\"injected",
        "127.0.0.1;rm",
        "127.0.0.1\\bad",
        "127.0.0.1/path",
    ] {
        assert!(
            matches!(
                UpstreamTarget::new(unsafe_host, 3000),
                Err(DomainError::InvalidUpstreamTarget(_))
            ),
            "expected '{unsafe_host}' to be rejected"
        );
    }
}

#[test]
fn test_header_rule_rejects_injection_and_invalid_tokens() {
    let valid = HeaderRule::new("X-Custom-Token", "value-123", HeaderDirection::Request);
    assert!(valid.validate().is_ok());
    let caddy_plus = HeaderRule::new("+X-Forwarded-Proto", "https", HeaderDirection::Request);
    assert!(caddy_plus.validate().is_ok());

    for bad_name in [
        "",
        "X Bad Header",
        "X-Bad\nName",
        "X-Bad\n",
        "\nX-Bad",
        " X-Bad ",
        "+",
    ] {
        assert!(
            HeaderRule::new(bad_name, "ok", HeaderDirection::Request)
                .validate()
                .is_err(),
            "expected header name '{bad_name}' to fail"
        );
    }

    for bad_value in [
        "ok\n    respond \"pwned\" 200",
        "ok\r\nX-Injected: 1",
        "val\"quote",
        "val\\slash",
        "val{brace",
        "val}brace",
        "val\x00nul",
    ] {
        assert!(
            HeaderRule::new("X-Test", bad_value, HeaderDirection::Request)
                .validate()
                .is_err(),
            "expected header value '{bad_value}' to fail"
        );
    }
}
