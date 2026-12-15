//! Public RBAC domain contract: canonical keys, bounded metadata, API-key
//! invariants and deny-by-default evaluation.
#![cfg(feature = "domain")]

use chrono::{Duration, TimeZone as _, Utc};
use sdk_auth_authorization::{
    ApiKey, AuthorizationGrant, CredentialKind, MAX_DESCRIPTION_BYTES, MAX_NAME_CHARS,
    MAX_PERMISSION_KEY_BYTES, MAX_SCOPES_PER_API_KEY, PermissionDefinition, PermissionKey,
    PrincipalId, Role, RoleKey, ServiceAccount, is_allowed, normalize_permissions,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{ApiKeyId, PermissionId, RealmId, RoleId, ServiceAccountId, UserId};
use serde::Deserialize as _;
use serde::de::IntoDeserializer as _;
use serde::de::value::{Error as ValueError, StrDeserializer};

fn text(value: &str) -> StrDeserializer<'_, ValueError> {
    value.into_deserializer()
}

fn code_of<T>(result: Result<T, AuthError>) -> Option<ErrorCode> {
    result.err().map(|error| error.code())
}

fn permission(value: &str) -> Result<PermissionKey, AuthError> {
    PermissionKey::parse(value)
}

fn instant(hour: u32) -> Result<chrono::DateTime<Utc>, AuthError> {
    Utc.with_ymd_and_hms(2026, 12, 8, hour, 0, 0)
        .single()
        .ok_or_else(AuthError::invalid_input)
}

#[test]
fn permission_keys_are_one_lowercase_resource_action_pair() -> Result<(), AuthError> {
    let key = permission("billing.invoices:export-csv_v2")?;
    assert_eq!(key.as_str(), "billing.invoices:export-csv_v2");
    assert_eq!(key.to_string(), "billing.invoices:export-csv_v2");
    assert_eq!(
        format!("{key:?}"),
        "PermissionKey(\"billing.invoices:export-csv_v2\")"
    );
    let long = format!("{}:read", "r".repeat(MAX_PERMISSION_KEY_BYTES));
    for value in [
        "",
        "documents",
        ":read",
        "documents:",
        "1documents:read",
        "documents:Read",
        "documents:re ad",
        "documents:*",
        "*:*",
        "documents::read",
        long.as_str(),
    ] {
        assert_eq!(
            code_of(permission(value)),
            Some(ErrorCode::InvalidInput),
            "{value:?} must be refused"
        );
    }
    Ok(())
}

#[test]
fn role_keys_are_short_lowercase_segments() -> Result<(), AuthError> {
    let role = RoleKey::parse("billing-admin")?;
    assert_eq!(role.as_str(), "billing-admin");
    assert_eq!(role.to_string(), "billing-admin");
    assert_eq!(format!("{role:?}"), "RoleKey(\"billing-admin\")");
    assert!(RoleKey::parse("r".repeat(64)).is_ok());
    for value in [
        String::new(),
        "r".repeat(65),
        "Admin".to_owned(),
        "billing:admin".to_owned(),
        "-admin".to_owned(),
    ] {
        assert_eq!(
            code_of(RoleKey::parse(value.clone())),
            Some(ErrorCode::InvalidInput),
            "{value:?} must be refused"
        );
    }
    Ok(())
}

#[test]
fn deserialization_applies_the_same_validation() -> Result<(), AuthError> {
    let accepted = PermissionKey::deserialize(text("documents:read"))
        .map_err(|_| AuthError::invalid_input())?;
    assert_eq!(accepted.as_str(), "documents:read");
    let refused = PermissionKey::deserialize(text("documents:*"));
    assert!(
        refused
            .err()
            .is_some_and(|error| error.to_string().contains("invalid permission key"))
    );

    let role = RoleKey::deserialize(text("auditor")).map_err(|_| AuthError::invalid_input())?;
    assert_eq!(role.as_str(), "auditor");
    let refused = RoleKey::deserialize(text("Auditor"));
    assert!(
        refused
            .err()
            .is_some_and(|error| error.to_string().contains("invalid role key"))
    );
    Ok(())
}

/// Renders a value through serde's `fmt::Formatter` serializer, which only
/// accepts primitives: a key that serialized as a struct or map would fail.
struct Wire<'a, T>(&'a T);

impl<T: serde::Serialize> std::fmt::Display for Wire<'_, T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.serialize(formatter)
    }
}

fn wire<T: serde::Serialize>(value: &T) -> Result<String, AuthError> {
    use std::fmt::Write as _;
    let mut rendered = String::new();
    write!(rendered, "{}", Wire(value)).map_err(|_| AuthError::invalid_input())?;
    Ok(rendered)
}

#[test]
fn keys_serialize_as_their_bare_canonical_string() -> Result<(), AuthError> {
    assert_eq!(wire(&permission("documents:read")?)?, "documents:read");
    assert_eq!(wire(&RoleKey::parse("auditor")?)?, "auditor");
    Ok(())
}

#[test]
fn permission_definitions_trim_and_bound_their_description() -> Result<(), AuthError> {
    let realm_id = RealmId::new();
    let id = PermissionId::new();
    let created = instant(10)?;
    let updated = instant(11)?;
    let definition = PermissionDefinition::from_parts(
        realm_id,
        id,
        permission("documents:read")?,
        "  Read documents  ",
        true,
        created,
        updated,
    )?;
    assert_eq!(definition.realm_id(), realm_id);
    assert_eq!(definition.id(), id);
    assert_eq!(definition.key().as_str(), "documents:read");
    assert_eq!(definition.description(), "Read documents");
    assert!(definition.enabled());
    assert_eq!(definition.created_at(), created);
    assert_eq!(definition.updated_at(), updated);

    for description in [
        "d".repeat(MAX_DESCRIPTION_BYTES + 1),
        "line one\nline two".to_owned(),
    ] {
        assert_eq!(
            code_of(PermissionDefinition::from_parts(
                realm_id,
                id,
                permission("documents:read")?,
                description,
                true,
                created,
                updated,
            )),
            Some(ErrorCode::InvalidInput)
        );
    }
    Ok(())
}

#[test]
fn roles_need_a_bounded_printable_name() -> Result<(), AuthError> {
    let realm_id = RealmId::new();
    let id = RoleId::new();
    let created = instant(10)?;
    let role = Role::from_parts(
        realm_id,
        id,
        RoleKey::parse("owner")?,
        " Owner ",
        "",
        true,
        false,
        created,
        created,
    )?;
    assert_eq!(role.realm_id(), realm_id);
    assert_eq!(role.id(), id);
    assert_eq!(role.key().as_str(), "owner");
    assert_eq!(role.name(), "Owner");
    assert_eq!(role.description(), "");
    assert!(role.reserved());
    assert!(!role.enabled());
    assert_eq!(role.created_at(), created);
    assert_eq!(role.updated_at(), created);

    // Names count characters, not bytes.
    assert!(
        Role::from_parts(
            realm_id,
            id,
            RoleKey::parse("owner")?,
            "é".repeat(MAX_NAME_CHARS),
            "",
            false,
            true,
            created,
            created,
        )
        .is_ok()
    );
    for name in [
        String::new(),
        "   ".to_owned(),
        "n".repeat(MAX_NAME_CHARS + 1),
        "tab\tname".to_owned(),
    ] {
        assert_eq!(
            code_of(Role::from_parts(
                realm_id,
                id,
                RoleKey::parse("owner")?,
                name.clone(),
                "",
                false,
                true,
                created,
                created,
            )),
            Some(ErrorCode::InvalidInput),
            "{name:?} must be refused"
        );
    }
    assert_eq!(
        code_of(Role::from_parts(
            realm_id,
            id,
            RoleKey::parse("owner")?,
            "Owner",
            "bell\u{7}",
            false,
            true,
            created,
            created,
        )),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

#[test]
fn service_accounts_validate_name_and_description() -> Result<(), AuthError> {
    let realm_id = RealmId::new();
    let id = ServiceAccountId::new();
    let created = instant(9)?;
    let updated = instant(12)?;
    let account = ServiceAccount::from_parts(
        realm_id,
        id,
        "billing-worker",
        "Nightly exports",
        true,
        created,
        updated,
    )?;
    assert_eq!(account.realm_id(), realm_id);
    assert_eq!(account.id(), id);
    assert_eq!(account.name(), "billing-worker");
    assert_eq!(account.description(), "Nightly exports");
    assert!(account.enabled());
    assert_eq!(account.created_at(), created);
    assert_eq!(account.updated_at(), updated);

    assert_eq!(
        code_of(ServiceAccount::from_parts(
            realm_id, id, "", "", true, created, updated
        )),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code_of(ServiceAccount::from_parts(
            realm_id,
            id,
            "worker",
            "d".repeat(MAX_DESCRIPTION_BYTES + 1),
            true,
            created,
            updated,
        )),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

fn api_key(
    scopes: Vec<PermissionKey>,
    created: chrono::DateTime<Utc>,
    expires: chrono::DateTime<Utc>,
    grace: Option<chrono::DateTime<Utc>>,
) -> Result<ApiKey, AuthError> {
    ApiKey::from_parts(
        RealmId::new(),
        ApiKeyId::new(),
        PrincipalId::ServiceAccount(ServiceAccountId::new()),
        "exports",
        scopes,
        created,
        expires,
        grace,
        None,
    )
}

#[test]
fn api_key_scopes_are_deduplicated_sorted_and_required() -> Result<(), AuthError> {
    let created = instant(8)?;
    let expires = created + Duration::days(30);
    let (realm_id, id) = (RealmId::new(), ApiKeyId::new());
    let principal = PrincipalId::ServiceAccount(ServiceAccountId::new());
    let revoked = created + Duration::days(2);
    let key = ApiKey::from_parts(
        realm_id,
        id,
        principal,
        " exports ",
        vec![
            permission("reports:read")?,
            permission("documents:read")?,
            permission("reports:read")?,
        ],
        created,
        expires,
        Some(expires),
        Some(revoked),
    )?;
    let scopes: Vec<&str> = key.scopes().iter().map(PermissionKey::as_str).collect();
    assert_eq!(scopes, ["documents:read", "reports:read"]);
    assert_eq!(key.realm_id(), realm_id);
    assert_eq!(key.id(), id);
    assert_eq!(key.principal(), principal);
    assert_eq!(key.name(), "exports");
    assert_eq!(key.created_at(), created);
    assert_eq!(key.expires_at(), expires);
    assert_eq!(key.grace_expires_at(), Some(expires));
    assert_eq!(key.revoked_at(), Some(revoked));

    assert_eq!(
        code_of(api_key(Vec::new(), created, expires, None)),
        Some(ErrorCode::InvalidInput),
        "a key without scopes would have no ceiling"
    );
    assert_eq!(
        code_of(ApiKey::from_parts(
            realm_id,
            id,
            principal,
            "",
            vec![permission("documents:read")?],
            created,
            expires,
            None,
            None,
        )),
        Some(ErrorCode::InvalidInput)
    );
    Ok(())
}

#[test]
fn api_key_lifetimes_must_be_ordered() -> Result<(), AuthError> {
    let created = instant(8)?;
    let scopes = || permission("documents:read").map(|key| vec![key]);
    assert_eq!(
        code_of(api_key(scopes()?, created, created, None)),
        Some(ErrorCode::InvalidInput),
        "a key must not expire when it is created"
    );
    assert_eq!(
        code_of(api_key(
            scopes()?,
            created,
            created - Duration::hours(1),
            None
        )),
        Some(ErrorCode::InvalidInput)
    );
    let expires = created + Duration::days(1);
    assert_eq!(
        code_of(api_key(
            scopes()?,
            created,
            expires,
            Some(expires + Duration::seconds(1)),
        )),
        Some(ErrorCode::InvalidInput),
        "a rotation grace period cannot outlive the key"
    );
    Ok(())
}

#[test]
fn api_key_scope_lists_are_bounded() -> Result<(), AuthError> {
    let created = instant(8)?;
    let many = (0..=MAX_SCOPES_PER_API_KEY)
        .map(|index| permission(&format!("resource{index}:read")))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        code_of(api_key(many, created, created + Duration::days(1), None)),
        Some(ErrorCode::InvalidInput)
    );
    assert_eq!(
        code_of(normalize_permissions(
            vec![permission("a:read")?, permission("b:read")?],
            1
        )),
        Some(ErrorCode::InvalidInput)
    );
    let normalized = normalize_permissions(
        vec![
            permission("b:read")?,
            permission("a:read")?,
            permission("b:read")?,
        ],
        3,
    )?;
    let values: Vec<&str> = normalized.iter().map(PermissionKey::as_str).collect();
    assert_eq!(values, ["a:read", "b:read"]);
    Ok(())
}

#[test]
fn grants_record_the_credential_that_established_them() -> Result<(), AuthError> {
    let realm_id = RealmId::new();
    let user = PrincipalId::User(UserId::new());
    let read = permission("documents:read")?;
    let session = AuthorizationGrant::new(
        realm_id,
        user,
        read.clone(),
        CredentialKind::UserAccessToken,
        None,
    );
    assert_eq!(session.realm_id(), realm_id);
    assert_eq!(session.principal(), user);
    assert_eq!(session.permission(), &read);
    assert_eq!(session.credential_kind(), CredentialKind::UserAccessToken);
    assert_eq!(session.api_key_id(), None);

    let key_id = ApiKeyId::new();
    let machine = AuthorizationGrant::new(
        realm_id,
        PrincipalId::ServiceAccount(ServiceAccountId::new()),
        read,
        CredentialKind::ApiKey,
        Some(key_id),
    );
    assert_eq!(machine.credential_kind(), CredentialKind::ApiKey);
    assert_eq!(machine.api_key_id(), Some(key_id));
    assert_ne!(machine, session);
    Ok(())
}

#[test]
fn evaluation_denies_by_default() -> Result<(), AuthError> {
    let read = permission("documents:read")?;
    let write = permission("documents:write")?;
    let both = [write.clone(), read.clone()];
    let only_read = [read.clone()];
    assert!(!is_allowed(&[], None, &read), "no grant, no access");
    assert!(
        !is_allowed(&only_read, Some(&[][..]), &read),
        "an empty scope list grants nothing"
    );
    assert!(is_allowed(&both, Some(&only_read[..]), &read));
    assert!(!is_allowed(&both, Some(&only_read[..]), &write));
    Ok(())
}
