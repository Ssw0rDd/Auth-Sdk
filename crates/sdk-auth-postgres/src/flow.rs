use async_trait::async_trait;
use sdk_auth_core::{
    AuthFlow, AuthFlowIntent, AuthFlowMutation, AuthFlowSnapshot, AuthFlowStatus, AuthFlowStore,
    MutateAuthFlow,
};
use sdk_auth_error::{AuthError, ErrorCode};
use sdk_auth_types::{AuthFlowId, RealmId};
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::{PostgresAuthStore, mapping};

#[async_trait]
impl AuthFlowStore for PostgresAuthStore {
    async fn create_auth_flow(&self, flow: AuthFlow) -> Result<(), AuthError> {
        let snapshot = flow.snapshot();
        let steps =
            serde_json::to_value(&snapshot.steps).map_err(|_| AuthError::storage_unavailable())?;
        let inserted = sqlx::query(
            "INSERT INTO auth_flows(realm_id,id,intent,steps,completed_steps,revision,status,created_at,updated_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(snapshot.realm_id.as_uuid())
        .bind(snapshot.id.as_uuid())
        .bind(auth_flow_intent_name(snapshot.intent)?)
        .bind(steps)
        .bind(i32::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?)
        .bind(i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?)
        .bind(auth_flow_status_name(snapshot.status)?)
        .bind(snapshot.created_at)
        .bind(snapshot.updated_at)
        .bind(snapshot.expires_at)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(result) if result.rows_affected() == 1 => Ok(()),
            Ok(_) => Err(AuthError::storage_unavailable()),
            Err(error) if mapping::is_unique_violation(&error) => Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow already exists",
                false,
            )),
            Err(error) => Err(mapping::storage(error)),
        }
    }

    async fn find_auth_flow(
        &self,
        realm_id: RealmId,
        flow_id: AuthFlowId,
    ) -> Result<Option<AuthFlow>, AuthError> {
        let row = sqlx::query(
            "SELECT realm_id,id,intent,steps,completed_steps,revision,status,created_at,updated_at,expires_at FROM auth_flows WHERE realm_id=$1 AND id=$2",
        )
        .bind(realm_id.as_uuid())
        .bind(flow_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(mapping::storage)?;
        row.as_ref().map(stored_auth_flow).transpose()
    }

    async fn mutate_auth_flow(&self, command: MutateAuthFlow) -> Result<AuthFlow, AuthError> {
        let mut transaction = self.pool.begin().await.map_err(mapping::storage)?;
        let row = sqlx::query(
            "SELECT realm_id,id,intent,steps,completed_steps,revision,status,created_at,updated_at,expires_at FROM auth_flows WHERE realm_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(command.realm_id.as_uuid())
        .bind(command.flow_id.as_uuid())
        .fetch_optional(&mut *transaction)
        .await
        .map_err(mapping::storage)?;
        let mut flow = row
            .as_ref()
            .map(stored_auth_flow)
            .transpose()?
            .ok_or_else(invalid_auth_flow)?;
        #[allow(unreachable_patterns)]
        match command.mutation {
            AuthFlowMutation::Advance(step) => {
                flow.advance(command.expected_revision, step, command.now)?;
            }
            AuthFlowMutation::Cancel => {
                flow.cancel(command.expected_revision, command.now)?;
            }
            _ => return Err(AuthError::invalid_input()),
        }
        let snapshot = flow.snapshot();
        let changed = sqlx::query(
            "UPDATE auth_flows SET completed_steps=$1,revision=$2,status=$3,updated_at=$4 WHERE realm_id=$5 AND id=$6 AND revision=$7",
        )
        .bind(i32::try_from(snapshot.completed_steps).map_err(|_| AuthError::storage_unavailable())?)
        .bind(i64::try_from(snapshot.revision).map_err(|_| AuthError::storage_unavailable())?)
        .bind(auth_flow_status_name(snapshot.status)?)
        .bind(snapshot.updated_at)
        .bind(snapshot.realm_id.as_uuid())
        .bind(snapshot.id.as_uuid())
        .bind(i64::try_from(command.expected_revision).map_err(|_| AuthError::storage_unavailable())?)
        .execute(&mut *transaction)
        .await
        .map_err(mapping::storage)?
        .rows_affected();
        if changed != 1 {
            return Err(AuthError::new(
                ErrorCode::Conflict,
                "authentication flow changed",
                true,
            ));
        }
        transaction.commit().await.map_err(mapping::storage)?;
        Ok(flow)
    }
}

pub(crate) fn stored_auth_flow(row: &PgRow) -> Result<AuthFlow, AuthError> {
    let steps: serde_json::Value = row.try_get("steps").map_err(mapping::storage)?;
    let completed_steps: i32 = row.try_get("completed_steps").map_err(mapping::storage)?;
    let revision: i64 = row.try_get("revision").map_err(mapping::storage)?;
    let snapshot = AuthFlowSnapshot {
        id: AuthFlowId::from_uuid(row.try_get::<Uuid, _>("id").map_err(mapping::storage)?),
        realm_id: RealmId::from_uuid(
            row.try_get::<Uuid, _>("realm_id")
                .map_err(mapping::storage)?,
        ),
        intent: parse_auth_flow_intent(
            &row.try_get::<String, _>("intent")
                .map_err(mapping::storage)?,
        )?,
        steps: serde_json::from_value(steps).map_err(|_| AuthError::schema_incompatible())?,
        completed_steps: usize::try_from(completed_steps)
            .map_err(|_| AuthError::schema_incompatible())?,
        revision: u64::try_from(revision).map_err(|_| AuthError::schema_incompatible())?,
        status: parse_auth_flow_status(
            &row.try_get::<String, _>("status")
                .map_err(mapping::storage)?,
        )?,
        created_at: row.try_get("created_at").map_err(mapping::storage)?,
        updated_at: row.try_get("updated_at").map_err(mapping::storage)?,
        expires_at: row.try_get("expires_at").map_err(mapping::storage)?,
    };
    AuthFlow::restore(snapshot).map_err(|_| AuthError::schema_incompatible())
}

fn invalid_auth_flow() -> AuthError {
    AuthError::new(
        ErrorCode::TokenInvalid,
        "authentication flow is invalid",
        false,
    )
}

fn auth_flow_intent_name(value: AuthFlowIntent) -> Result<&'static str, AuthError> {
    #[allow(unreachable_patterns)]
    Ok(match value {
        AuthFlowIntent::SignIn => "sign_in",
        AuthFlowIntent::SignUp => "sign_up",
        AuthFlowIntent::Recover => "recover",
        AuthFlowIntent::LinkIdentity => "link_identity",
        AuthFlowIntent::Reauthenticate => "reauthenticate",
        AuthFlowIntent::StepUp => "step_up",
        _ => return Err(AuthError::schema_incompatible()),
    })
}

fn parse_auth_flow_intent(value: &str) -> Result<AuthFlowIntent, AuthError> {
    match value {
        "sign_in" => Ok(AuthFlowIntent::SignIn),
        "sign_up" => Ok(AuthFlowIntent::SignUp),
        "recover" => Ok(AuthFlowIntent::Recover),
        "link_identity" => Ok(AuthFlowIntent::LinkIdentity),
        "reauthenticate" => Ok(AuthFlowIntent::Reauthenticate),
        "step_up" => Ok(AuthFlowIntent::StepUp),
        _ => Err(AuthError::schema_incompatible()),
    }
}

pub(crate) fn auth_flow_status_name(value: AuthFlowStatus) -> Result<&'static str, AuthError> {
    #[allow(unreachable_patterns)]
    Ok(match value {
        AuthFlowStatus::Pending => "pending",
        AuthFlowStatus::Completed => "completed",
        AuthFlowStatus::Cancelled => "cancelled",
        _ => return Err(AuthError::schema_incompatible()),
    })
}

fn parse_auth_flow_status(value: &str) -> Result<AuthFlowStatus, AuthError> {
    match value {
        "pending" => Ok(AuthFlowStatus::Pending),
        "completed" => Ok(AuthFlowStatus::Completed),
        "cancelled" => Ok(AuthFlowStatus::Cancelled),
        _ => Err(AuthError::schema_incompatible()),
    }
}
